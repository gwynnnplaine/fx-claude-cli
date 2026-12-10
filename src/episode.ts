/**
 * One Messages API request, served by a Claude CLI process: an "episode".
 *
 * The client owns the system prompt, the tools and the conversation; the CLI
 * contributes subscription authentication and model access and is a
 * disposable cache of the conversation. An episode:
 *
 * 1. takes the conversation's parked process when this request continues the
 *    history that process acknowledged, and otherwise launches one and
 *    imports the whole conversation;
 * 2. streams the model's events to the client (`src/reply.ts`);
 * 3. at a tool call, ends with `tool_use` while the CLI stays blocked on the
 *    in-band `tools/call`; the client runs the tool and its next request
 *    answers it on the same process;
 * 4. at `result`, parks the process for the conversation's next request.
 *
 * The episode succeeds, fails or is interrupted; the boundary
 * (`src/provider-runtime.ts`) turns that one exit into the reply's end.
 *
 * Ordering it depends on:
 *
 * - Taking a parked process and recording it as borrowed is one
 *   uninterruptible step, as is launching one: an abort between them would
 *   leave a process that is neither parked nor known to the episode.
 * - Tools are applied on `turn` and `handoff` (the model sees them from its
 *   next call on, after the tool results on a handoff); thinking only on
 *   `turn`, since the CLI reads it once per user turn.
 * - The CLI records each block before its `content_block_stop`, so the
 *   stream is checked against that record at `message_stop`.
 * - At a tool call nothing is written to the CLI, so its cached prefix stays
 *   intact while the client runs the tool.
 * - The process is parked before the reply ends, so it is there when the
 *   client's next request arrives; on failure it is retired without waiting.
 * - A limit status that arrived after the previous episode handed off is
 *   checked before this one sends anything.
 */

import { Clock, Crypto, Cause, Duration, Effect, Exit, Option, Queue, Ref } from "effect";
import { ClaudeProcessPool, type SessionLease } from "./claude-process-pool.ts";
import type { IClaudeProcess, ReportedRateLimit, RetireCause } from "./claude-process.ts";
import { cliMessageLabel, type ClaudeResultMessage } from "./cli-protocol.ts";
import { mcpToolResultOf } from "./cli-tool-result.ts";
import {
  checkpointOf,
  decideEpisodeMode,
  deltaOf,
  type EpisodeMode,
  type LaunchSignature,
  launchPrompt,
  type ParkedProcessFacts,
  replayFrames,
  type SpawnReason,
  toolResultsOf,
} from "./conversation.ts";
import {
  CliResultError,
  type EpisodeError,
  HistoryImportError,
  InactivityTimeout,
  StreamMismatchError,
  UsageCreditsChargeError,
} from "./errors.ts";
import { mcpToolDefinitions } from "./mcp-inband.ts";
import type { MessagesCall } from "./messages.ts";
import { ProviderConfig } from "./provider-config.ts";
import type { MessagesStreamEvent, Reply } from "./reply.ts";
import { RuntimeDirectory } from "./runtime-directory.ts";
import { recordSpanEvent } from "./tracing.ts";
import {
  isChargedToUsageCredits,
  usageCreditsAllowed,
  usageCreditsChargeMessage,
} from "./usage-credits.ts";

/** One request, and where its reply goes. */
export interface EpisodeInput {
  readonly call: MessagesCall;
  /** Builds the reply from the CLI's stream. */
  readonly reply: Reply;
  /** Receives the client's events as they come, the closing ones included. */
  readonly emit: (events: ReadonlyArray<MessagesStreamEvent>) => void;
}

/** How the CLI's turn left the episode. */
type TurnEnd =
  /** A tool call: the CLI is blocked on it and the client runs the tool. */
  | { readonly _tag: "HandedOff" }
  /** The `result` envelope arrived. */
  | { readonly _tag: "TurnEnded" };

const retireCauseForSpawn = (reason: SpawnReason): RetireCause => {
  if (reason === "thinking" || reason === "tools" || reason === "toolResultSize") return reason;
  return reason.startsWith("signature.") ? "signature" : "history";
};

const retireCauseForFailure = (cause: Cause.Cause<EpisodeError>): RetireCause => {
  if (Cause.hasInterruptsOnly(cause)) return "abort";
  return Option.exists(Cause.findErrorOption(cause), (error) => error._tag === "InactivityTimeout")
    ? "timeout"
    : "failure";
};

/** The error text of a failed `result`, as specific as the CLI was. */
const resultErrorMessage = (result: ClaudeResultMessage): Option.Option<string> => {
  const errors = (result.errors ?? []).map(String);
  const isFailed =
    result.subtype !== "success" ||
    result.is_error === true ||
    typeof result.error === "string" ||
    errors.length > 0;
  if (!isFailed) return Option.none();
  if (typeof result.error === "string") return Option.some(result.error);
  if (typeof result.result === "string" && result.is_error === true)
    return Option.some(result.result);
  if (errors.length > 0) return Option.some(errors.join("; "));
  return Option.some(`Claude CLI returned ${result.subtype ?? "non-success result"}`);
};

/**
 * Serve one request.
 *
 * @returns Once the reply has ended, or the `EpisodeError` that ended it. On
 *   any failure or interruption the process it was using is retired in the
 *   background, never parked.
 */
export const runEpisode = Effect.fn("episode", { root: true })(function* (input: EpisodeInput) {
  const config = yield* ProviderConfig;
  const pool = yield* ClaudeProcessPool;
  const directory = yield* RuntimeDirectory;
  const crypto = yield* Crypto.Crypto;
  const episodeSpan = yield* Effect.currentSpan.pipe(Effect.option);

  const { call, reply, emit } = input;
  const messages = call.messages;
  const isUsageCreditsAllowed = usageCreditsAllowed(process.env);
  const tools = mcpToolDefinitions(call.tools);
  const signature: LaunchSignature = { model: call.modelId, prompt: call.system };
  yield* Effect.annotateCurrentSpan({
    conversation: call.conversation,
    model: call.modelId,
    messages: messages.length,
    tools: tools.length,
    thinking: call.thinking.kind === "enabled" ? call.thinking.effort : "disabled",
  });

  /** The process this episode holds and has not yet parked or retired. */
  const borrowed = yield* Ref.make(Option.none<IClaudeProcess>());
  /** This request's claim on its conversation's place in the pool; none parks nothing. */
  let lease = Option.none<SessionLease>();

  /**
   * End the episode when the limit status says a model call was charged to
   * usage credits and the user has not allowed that. The call is paid for
   * already; ending here keeps the client's agent loop from making more.
   */
  const checkRateLimit = Effect.fnUntraced(function* ({ info }: ReportedRateLimit) {
    const isCharged = isChargedToUsageCredits(info);
    yield* Effect.annotateCurrentSpan({
      "rateLimit.status": info.status ?? "unknown",
      "rateLimit.usageCredits": isCharged,
    });
    if (isCharged && !isUsageCreditsAllowed)
      return yield* new UsageCreditsChargeError({ message: usageCreditsChargeMessage(info) });
  });

  /** Launch a process for this request; the episode holds it from then on. */
  const launchProcess = Effect.gen(function* () {
    const cliSessionId = yield* crypto.randomUUIDv4().pipe(Effect.orDie);
    const systemPromptFile = yield* directory.stageSystemPrompt(
      cliSessionId,
      launchPrompt(call.system),
    );
    return yield* pool
      .launch({
        cliSessionId,
        modelId: call.modelId,
        systemPromptFile,
        cwd: process.cwd(),
        thinking: call.thinking,
        signature,
        tools,
        traceRawWire: config.traceWireDetail === "raw",
        relay: config.relay,
        relayDump: config.relayDump,
      })
      .pipe(
        Effect.tap((launched) => Ref.set(borrowed, Option.some(launched))),
        Effect.uninterruptible,
      );
  });

  const factsOf = Effect.fnUntraced(function* (parked: IClaudeProcess) {
    const isTurnActive = yield* parked.isTurnActive;
    const answers = toolResultsOf(deltaOf(messages)).map((result) => result.tool_use_id);
    const facts: ParkedProcessFacts = {
      signature: parked.signature,
      acknowledged: yield* Ref.get(parked.acknowledged),
      turn: !isTurnActive
        ? "ended"
        : (yield* parked.awaitsToolCalls(answers))
          ? "awaitsTheseResults"
          : "awaitsOtherResults",
    };
    return facts;
  });

  const acquireProcess = Effect.gen(function* () {
    const parked = yield* pool.take(call.conversation).pipe(
      Effect.tap((taken) =>
        Effect.gen(function* () {
          yield* Ref.set(borrowed, taken.process);
          lease = taken.lease;
          if (Option.isSome(taken.lease)) {
            const held = taken.lease.value;
            yield* Effect.addFinalizer(() => pool.endLease(held));
          }
        }),
      ),
      Effect.map((taken) => taken.process),
      Effect.uninterruptible,
    );

    let decision: EpisodeMode = decideEpisodeMode(
      Option.isSome(parked) ? Option.some(yield* factsOf(parked.value)) : Option.none(),
      { signature, messages },
    );
    if (
      decision.mode !== "spawn" &&
      Option.isSome(parked) &&
      !(yield* parked.value.applyTools(tools))
    )
      decision = { mode: "spawn", reason: "tools" };
    if (
      decision.mode === "turn" &&
      Option.isSome(parked) &&
      !(yield* parked.value.applyThinking(call.thinking))
    )
      decision = { mode: "spawn", reason: "thinking" };

    if (decision.mode !== "spawn" && Option.isSome(parked)) {
      yield* Effect.annotateCurrentSpan({ mode: decision.mode });
      return { cli: parked.value, mode: decision };
    }

    const reason = decision.mode === "spawn" ? decision.reason : "noParked";
    yield* Effect.annotateCurrentSpan({ mode: "spawn", spawnReason: reason });
    if (Option.isSome(parked)) {
      yield* Ref.set(borrowed, Option.none());
      yield* pool.retireInBackground(parked.value, retireCauseForSpawn(reason));
    }
    const frames = replayFrames(messages);
    const launched = yield* launchProcess;
    yield* Effect.annotateCurrentSpan({ importFrames: frames.length });
    if (!(yield* launched.importHistory(frames)))
      return yield* new HistoryImportError({
        message: `The Claude CLI did not take the conversation's ${frames.length} messages as sent, so a fresh process could not continue it. Retry the request; if it fails again, run claude update.`,
      });
    return { cli: launched, mode: { mode: "spawn", reason } satisfies EpisodeMode };
  });

  const readTurn = Effect.fnUntraced(function* (cli: IClaudeProcess) {
    const startedAtMillis = yield* Clock.currentTimeMillis;
    const wireCounts = new Map<string, number>();
    let firstTokenMillis = Option.none<number>();

    const annotateWire = Effect.suspend(() =>
      Effect.annotateCurrentSpan({
        ...Object.fromEntries([...wireCounts].map(([label, count]) => [`wire.${label}`, count])),
        ...Option.match(firstTokenMillis, {
          onNone: () => ({}),
          onSome: (millis) => ({ ttftMs: millis }),
        }),
      }),
    );

    /**
     * The next message for this episode, or `InactivityTimeout` once the CLI
     * has written nothing to stdout for the idle timeout. Idleness is the
     * process's, not the inbox's: control traffic the reader answers itself
     * never reaches the inbox and still proves the CLI is alive.
     */
    const takeMessage = Effect.gen(function* () {
      const limitMillis = Duration.toMillis(config.inactivityTimeout);
      while (true) {
        const quietSince = Math.max(startedAtMillis, yield* cli.lastOutputAtMillis);
        const remainingMillis = limitMillis - ((yield* Clock.currentTimeMillis) - quietSince);
        if (remainingMillis <= 0)
          return yield* new InactivityTimeout({
            seconds: Duration.toSeconds(config.inactivityTimeout),
          });
        const taken = yield* Queue.take(cli.inbox).pipe(
          Effect.timeoutOption(Duration.millis(remainingMillis)),
        );
        if (Option.isSome(taken)) return taken.value;
      }
    });

    const read = Effect.gen(function* () {
      while (true) {
        const message = yield* takeMessage;
        const label = cliMessageLabel(message);
        wireCounts.set(label, (wireCounts.get(label) ?? 0) + 1);
        if (config.traceWireDetail !== "counts" && Option.isSome(episodeSpan))
          yield* recordSpanEvent(
            episodeSpan.value,
            `wire ${label}`,
            message._tag === "StreamEvent" ? { event: message.event.type } : {},
          );

        switch (message._tag) {
          case "StreamEvent": {
            const event = message.event;
            if (Option.isNone(firstTokenMillis))
              firstTokenMillis = Option.some((yield* Clock.currentTimeMillis) - startedAtMillis);
            yield* Effect.sync(() => emit(reply.onEvent(event)));
            if (event.type !== "message_stop") continue;
            const mismatch = reply.streamMismatch();
            if (Option.isSome(mismatch))
              return yield* new StreamMismatchError({
                message: `The Claude CLI's stream was inconsistent: ${mismatch.value}. Retry the request.`,
              });
            if (reply.hasToolCall()) return { _tag: "HandedOff" } satisfies TurnEnd;
            continue;
          }
          case "AssistantMessage": {
            const id = message.id;
            if (Option.isSome(id))
              yield* Effect.sync(() => reply.recordAssistantBlocks(id.value, message.content));
            continue;
          }
          case "RateLimit":
            yield* checkRateLimit({
              info: message.info,
              reportedAtMillis: yield* Clock.currentTimeMillis,
            });
            continue;
          case "Result": {
            const failure = resultErrorMessage(message.result);
            if (Option.isSome(failure))
              return yield* new CliResultError({ message: failure.value });
            return { _tag: "TurnEnded" } satisfies TurnEnd;
          }
          case "Other":
            continue;
        }
      }
    });
    return yield* read.pipe(Effect.ensuring(annotateWire));
  });

  const release = Effect.fnUntraced(function* (cli: IClaudeProcess, end: TurnEnd) {
    const checkpoint = checkpointOf([
      ...messages,
      { role: "assistant", content: reply.message().content },
    ]);
    yield* Ref.set(borrowed, Option.none());
    if (Option.isNone(lease)) return yield* pool.retireInBackground(cli, "concurrent");
    yield* Ref.set(cli.acknowledged, Option.some(checkpoint));
    if (end._tag === "HandedOff") return yield* pool.park(lease.value, cli, config.handoffWait);
    if (Option.isSome(config.keepalive))
      return yield* pool.park(lease.value, cli, config.keepalive.value);
    return yield* pool.retireInBackground(cli, "unparked");
  });

  const serve = Effect.gen(function* () {
    const { cli, mode } = yield* acquireProcess;
    yield* Effect.annotateCurrentSpan({ pid: cli.pid, cliSession: cli.cliSessionId });
    if (Option.isSome(episodeSpan))
      episodeSpan.value.addLinks([{ span: cli.span, attributes: {} }]);
    const earlierRateLimit = yield* cli.rateLimit;
    if (Option.isSome(earlierRateLimit)) yield* checkRateLimit(earlierRateLimit.value);

    if (mode.mode === "handoff")
      for (const result of mode.results)
        yield* cli.answerToolCall(result.tool_use_id, mcpToolResultOf(result));
    else if (mode.mode === "turn") yield* cli.writeUser(mode.content);

    const end = yield* readTurn(cli);
    yield* Effect.uninterruptible(release(cli, end));
    yield* Effect.sync(() => emit(reply.finish()));

    const { usage, stop_reason } = reply.message();
    yield* Effect.annotateCurrentSpan({
      outcome: end._tag === "HandedOff" ? "toolUse" : "done",
      stopReason: stop_reason,
      "usage.input": usage.input_tokens,
      "usage.output": usage.output_tokens,
      "usage.cacheRead": usage.cache_read_input_tokens,
      "usage.cacheWrite": usage.cache_creation_input_tokens,
    });
  });

  return yield* serve.pipe(
    Effect.scoped,
    Effect.onExit((exit) =>
      Effect.gen(function* () {
        if (Exit.isSuccess(exit)) return;
        yield* Effect.annotateCurrentSpan({
          outcome: Cause.hasInterruptsOnly(exit.cause) ? "aborted" : "error",
        });
        const held = yield* Ref.getAndSet(borrowed, Option.none());
        if (Option.isSome(held))
          yield* pool.retireInBackground(held.value, retireCauseForFailure(exit.cause));
      }),
    ),
  );
});
