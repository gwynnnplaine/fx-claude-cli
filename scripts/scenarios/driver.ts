/**
 * Scenario driver: runs one named sequence of Messages API calls against the
 * server, with the stub CLI first on PATH.
 *
 *   node scripts/scenarios/driver.ts <scenario>
 *
 * Run through `scripts/scenarios.ts`, which sets the environment, records the
 * trace and asserts on it. The driver itself only checks what a trace cannot
 * show: the reply the client received and files on disk.
 */

import * as NodeRuntime from "@effect/platform-node-shared/NodeRuntime";
import {
  Config,
  Console,
  Data,
  Duration,
  Effect,
  Fiber,
  FileSystem,
  Layer,
  Option,
  Path,
  Ref,
  Schedule,
  Schema,
  type Scope,
} from "effect";
import { MCP_MAX_RESULT_SIZE_CHARS } from "../../src/cli-tool-result.ts";
import type { AssistantBlock, Message, ToolDefinition } from "../../src/messages.ts";
import { nodeFileSystemLayer } from "../../src/node-platform.ts";
import { providerConfigLayerWith } from "../../src/provider-config.ts";
import {
  providerLayer,
  providerLayerWith,
  type ProviderRuntime,
  startProviderRuntime,
} from "../../src/provider-runtime.ts";
import type { CliEffortLevel } from "../../src/thinking-config.ts";
import type { MessagesStreamEvent, Usage } from "../../src/reply.ts";
import { startMessagesServer } from "../../src/server.ts";

/** The driver saw something other than what the scenario expects. */
class ScenarioExpectationFailed extends Data.TaggedError("ScenarioExpectationFailed")<{
  readonly message: string;
}> {}

const expect = (condition: boolean, message: string) =>
  condition ? Effect.void : Effect.fail(new ScenarioExpectationFailed({ message }));

const MODEL = "claude-haiku-4-5";

const tool = (name: string): ToolDefinition => ({
  name,
  description: `Stub ${name} tool`,
  inputSchema: { type: "object", properties: { path: { type: "string" } }, required: ["path"] },
});

interface Conversation {
  readonly system: string;
  readonly tools: ReadonlyArray<ToolDefinition>;
  readonly messages: ReadonlyArray<Message>;
}

/** What the client got back for one request. */
type Answer =
  | {
      readonly _tag: "Message";
      readonly id: string;
      readonly stopReason: string;
      readonly content: ReadonlyArray<AssistantBlock>;
      readonly usage: Usage;
    }
  /** An error response, or an `error` event after the stream started. */
  | {
      readonly _tag: "Error";
      readonly status: number;
      readonly type: string;
      readonly message: string;
      readonly content: ReadonlyArray<AssistantBlock>;
    }
  /** The client went away; `content` is what it had received. */
  | { readonly _tag: "Aborted"; readonly content: ReadonlyArray<AssistantBlock> };

/** One server-sent event, as `src/server.ts` writes it. */
type StreamEvent =
  | MessagesStreamEvent
  | { readonly type: "error"; readonly error: { readonly type: string; readonly message: string } };

/** Apply one delta to the block it extends; a tool call's input arrives as partial JSON. */
const extend = (
  block: AssistantBlock,
  delta: Extract<MessagesStreamEvent, { type: "content_block_delta" }>["delta"],
  json: string,
): [AssistantBlock, string] => {
  if (delta.type === "text_delta" && block.type === "text")
    return [{ ...block, text: block.text + delta.text }, json];
  if (delta.type === "thinking_delta" && block.type === "thinking")
    return [{ ...block, thinking: block.thinking + delta.thinking }, json];
  if (delta.type === "signature_delta" && block.type === "thinking")
    return [{ ...block, signature: block.signature + delta.signature }, json];
  if (delta.type === "input_json_delta") return [block, json + delta.partial_json];
  return [block, json];
};

/** Rebuild the message from its events, as a client does. */
function accumulate(events: ReadonlyArray<StreamEvent>) {
  const blocks: AssistantBlock[] = [];
  const json: string[] = [];
  let id = "";
  let stopReason = "";
  let usage: Usage = {
    input_tokens: 0,
    output_tokens: 0,
    cache_read_input_tokens: 0,
    cache_creation_input_tokens: 0,
  };
  for (const event of events) {
    switch (event.type) {
      case "message_start":
        id = event.message.id;
        usage = event.message.usage;
        break;
      case "content_block_start":
        blocks[event.index] = event.content_block;
        json[event.index] = "";
        break;
      case "content_block_delta": {
        const block = blocks[event.index];
        if (block === undefined) break;
        [blocks[event.index], json[event.index]] = extend(
          block,
          event.delta,
          json[event.index] ?? "",
        );
        break;
      }
      case "content_block_stop": {
        const block = blocks[event.index];
        const input = json[event.index] ?? "";
        if (block?.type === "tool_use" && input !== "")
          blocks[event.index] = { ...block, input: JSON.parse(input) };
        break;
      }
      case "message_delta":
        stopReason = event.delta.stop_reason;
        usage = event.usage;
        break;
      case "message_stop":
      case "error":
        break;
    }
  }
  return { id, stopReason, usage, content: blocks.filter((block) => block !== undefined) };
}

const textOf = (content: ReadonlyArray<AssistantBlock>): string =>
  content.flatMap((block) => (block.type === "text" ? [block.text] : [])).join("");

const describe = (answer: Answer): string => {
  switch (answer._tag) {
    case "Message":
      return `${answer.stopReason}: ${textOf(answer.content)}`;
    case "Error":
      return `${answer.status} ${answer.type}: ${answer.message}`;
    case "Aborted":
      return `aborted: ${textOf(answer.content)}`;
  }
};

/** Per-call options: what the client changes between requests. */
interface CallOptions {
  readonly effort?: CliEffortLevel;
  readonly signal?: AbortSignal;
  /** Sees each event as it arrives. */
  readonly onEvent?: (event: StreamEvent) => void;
}

/**
 * One server and one conversation, driven the way fx drives the API: it
 * hangs up as soon as it reads `message_stop`, without waiting for the
 * response to end.
 */
const scenarioSession = Effect.fn("ScenarioDriver.session")(function* (
  baseUrl: Ref.Ref<string>,
  system = "You are a scenario.",
) {
  const conversation = yield* Ref.make<Conversation>({
    system,
    tools: [tool("read"), tool("bash")],
    messages: [],
  });
  const append = (message: Message) =>
    Ref.update(conversation, (current) => ({
      ...current,
      messages: [...current.messages, message],
    }));

  const request = async (
    current: Conversation,
    url: string,
    options: CallOptions,
  ): Promise<Answer> => {
    const events: StreamEvent[] = [];
    const hangUp = new AbortController();
    try {
      const response = await fetch(`${url}/messages`, {
        method: "POST",
        headers: {
          "content-type": "application/json",
          "anthropic-version": "2023-06-01",
          authorization: `Bearer ${scenarioAccess.token}`,
        },
        signal:
          options.signal === undefined
            ? hangUp.signal
            : AbortSignal.any([options.signal, hangUp.signal]),
        body: JSON.stringify({
          model: MODEL,
          max_tokens: 16_000,
          stream: true,
          system: current.system,
          messages: current.messages,
          tools: current.tools.map((each) => ({
            name: each.name,
            description: each.description,
            input_schema: each.inputSchema,
          })),
          ...(options.effort === undefined ? {} : { output_config: { effort: options.effort } }),
        }),
      });
      if (!response.ok) {
        const body: unknown = await response.json();
        const error = Schema.decodeUnknownSync(
          Schema.Struct({ error: Schema.Struct({ type: Schema.String, message: Schema.String }) }),
        )(body).error;
        return { _tag: "Error", status: response.status, ...error, content: [] };
      }
      const decoder = new TextDecoder();
      let buffered = "";
      reading: for await (const chunk of response.body ?? []) {
        buffered += decoder.decode(chunk, { stream: true });
        let end = buffered.indexOf("\n\n");
        while (end !== -1) {
          const dataLine = buffered
            .slice(0, end)
            .split("\n")
            .find((line) => line.startsWith("data: "));
          buffered = buffered.slice(end + 2);
          end = buffered.indexOf("\n\n");
          if (dataLine === undefined) continue;
          const event: StreamEvent = JSON.parse(dataLine.slice("data: ".length));
          events.push(event);
          options.onEvent?.(event);
          if (event.type === "error")
            return {
              _tag: "Error",
              status: 200,
              ...event.error,
              content: accumulate(events).content,
            };
          if (event.type === "message_stop") break reading;
        }
      }
      return { _tag: "Message", ...accumulate(events) };
    } catch (cause) {
      if (options.signal?.aborted === true)
        return { _tag: "Aborted", content: accumulate(events).content };
      throw cause;
    } finally {
      hangUp.abort();
    }
  };

  /** One request over the current conversation; appends a completed answer. */
  const call = (options: CallOptions = {}) =>
    Effect.gen(function* () {
      const current = yield* Ref.get(conversation);
      const url = yield* Ref.get(baseUrl);
      const answer = yield* Effect.promise(() => request(current, url, options));
      if (answer._tag === "Message") yield* append({ role: "assistant", content: answer.content });
      yield* Console.log(`  ${describe(answer)}`);
      return answer;
    });

  const user = (text: string) => append({ role: "user", content: [{ type: "text", text }] });

  /** Say something and get the model's answer. */
  const say = (text: string, options?: CallOptions) => Effect.andThen(user(text), call(options));

  /** Answer every tool call of the latest assistant message, in one user message. */
  const answerToolCalls = (text: string | ((toolName: string) => string)) =>
    Effect.gen(function* () {
      const { messages } = yield* Ref.get(conversation);
      const latest = messages.at(-1);
      if (latest?.role !== "assistant") return;
      const results = latest.content.flatMap((block) =>
        block.type === "tool_use"
          ? [
              {
                type: "tool_result" as const,
                tool_use_id: block.id,
                content: [
                  {
                    type: "text" as const,
                    text: typeof text === "string" ? text : text(block.name),
                  },
                ],
              },
            ]
          : [],
      );
      yield* append({ role: "user", content: results });
    });

  return {
    /** Another conversation on the same server. */
    another: (otherSystem: string) => scenarioSession(baseUrl, otherSystem),
    say,
    call,
    user,
    append,
    answerToolCalls,
    update: (change: (current: Conversation) => Conversation) => Ref.update(conversation, change),
    messages: Effect.map(Ref.get(conversation), (current) => current.messages),
  };
});

type ScenarioSession = Effect.Success<ReturnType<typeof scenarioSession>>;

const expectDone = (answer: Answer, text: string) =>
  expect(
    answer._tag === "Message" &&
      answer.stopReason === "end_turn" &&
      textOf(answer.content).includes(text),
    `expected a completed answer containing "${text}", got ${describe(answer)}`,
  );

const expectError = (answer: Answer, type: string, text: string) =>
  expect(
    answer._tag === "Error" && answer.type === type && answer.message.includes(text),
    `expected ${type} mentioning "${text}", got ${describe(answer)}`,
  );

const toolCallNames = (answer: Answer): ReadonlyArray<string> =>
  answer._tag === "Aborted"
    ? []
    : answer.content.flatMap((block) => (block.type === "tool_use" ? [block.name] : []));

const expectToolCalls = (answer: Answer, names: ReadonlyArray<string>) =>
  expect(
    answer._tag === "Message" &&
      answer.stopReason === "tool_use" &&
      [...toolCallNames(answer)].sort().join() === [...names].sort().join(),
    `expected one message calling ${names.join(" and ")}, got ${toolCallNames(answer).join() || describe(answer)}`,
  );

/** Neither an error nor an abort. */
const expectAnswered = (answer: Answer) =>
  expect(answer._tag === "Message", `expected an answer, got ${describe(answer)}`);

const scenarioDirectory = Config.String("SCENARIO_TMP");

const readStubFile = (name: string) =>
  Effect.gen(function* () {
    const fs = yield* FileSystem.FileSystem;
    const path = yield* Path.Path;
    return yield* fs.readFileString(path.join(yield* scenarioDirectory, name));
  });

/** A finished exchange: a tool call, its result, and the answer. */
const finishedToolExchange = (session: ScenarioSession, round: number) =>
  Effect.gen(function* () {
    const id = `toolu_scenario_${round}`;
    yield* session.user("read the file");
    yield* session.append({
      role: "assistant",
      content: [{ type: "tool_use", id, name: "read", input: { path: "notes.txt" } }],
    });
    yield* session.append({
      role: "user",
      content: [
        { type: "tool_result", tool_use_id: id, content: [{ type: "text", text: "NOTES" }] },
      ],
    });
    yield* session.append({
      role: "assistant",
      content: [{ type: "text", text: "The file says NOTES." }],
    });
  });

const StdinFrame = Schema.Struct({
  type: Schema.String,
  held: Schema.Boolean,
  model: Schema.NullOr(Schema.String),
  content: Schema.Array(
    Schema.Struct({
      type: Schema.String,
      id: Schema.optional(Schema.String),
      name: Schema.optional(Schema.String),
      tool_use_id: Schema.optional(Schema.String),
      signature: Schema.optional(Schema.String),
      thinking: Schema.optional(Schema.String),
      text: Schema.optional(Schema.String),
      /** A `tool_result`'s: a string, or text and image blocks. */
      content: Schema.optional(
        Schema.Union([
          Schema.String,
          Schema.Array(
            Schema.Struct({ type: Schema.String, text: Schema.optional(Schema.String) }),
          ),
        ]),
      ),
    }),
  ),
});

/** Every user and assistant message the CLI processes read from stdin. */
const stdinFrames = Effect.gen(function* () {
  const lines = (yield* readStubFile("frames.jsonl")).trim().split("\n");
  return yield* Effect.forEach(lines, (line) =>
    Schema.decodeUnknownEffect(Schema.fromJsonString(StdinFrame))(line),
  );
});

const toolRoundTrip = (session: ScenarioSession) =>
  Effect.gen(function* () {
    yield* expectToolCalls(yield* session.say("please tool:read"), ["read"]);
    yield* session.answerToolCalls("FILE-CONTENT");
    return yield* session.call();
  });

/** What the CLI was told its tools are, one entry per `tools/list`. */
const expectToolLists = (expected: ReadonlyArray<ReadonlyArray<string>>) =>
  Effect.gen(function* () {
    const listed = (yield* readStubFile("tools.jsonl")).trim();
    const wanted = expected.map((names) => JSON.stringify(names)).join("\n");
    yield* expect(
      listed === wanted,
      `expected the CLI to list its tools as ${wanted}, got ${listed}`,
    );
  });

/** A turn, a different tool list, another turn. */
const changedToolsBetweenTurns = (session: ScenarioSession) =>
  Effect.gen(function* () {
    yield* session.say("hello");
    yield* session.update((current) => ({ ...current, tools: [tool("read")] }));
    yield* expectDone(yield* session.say("again"), "PORT-OK");
    yield* expectToolLists([["read", "bash"], ["read"]]);
  });

const scenarios: Record<
  string,
  (
    session: ScenarioSession,
  ) => Effect.Effect<void, unknown, FileSystem.FileSystem | Path.Path | Scope.Scope>
> = {
  "fresh-spawn": (session) =>
    Effect.gen(function* () {
      yield* expectDone(yield* session.say("hello"), "PORT-OK");
    }),

  "warm-turn": (session) =>
    Effect.gen(function* () {
      yield* expectDone(yield* session.say("hello"), "PORT-OK");
      yield* expectDone(yield* session.say("again"), "PORT-OK");
    }),

  "tool-handoff": (session) =>
    Effect.gen(function* () {
      yield* expectDone(yield* toolRoundTrip(session), "TOOL-DONE FILE-CONTENT");
      yield* expectToolLists([["read", "bash"]]);
    }),

  "tool-handoff-parallel": (session) =>
    Effect.gen(function* () {
      const asked = yield* session.say("please tools:read,bash");
      yield* expect(
        toolCallNames(asked).join() === "read,bash",
        `expected read and bash tool calls in one message, got ${describe(asked)}`,
      );
      yield* session.answerToolCalls((toolName) => `${toolName}-RESULT`);
      yield* expectDone(yield* session.call(), "TOOL-DONE read-RESULT|bash-RESULT");
    }),

  "tool-handoff-partial": (session) =>
    Effect.gen(function* () {
      yield* expectToolCalls(yield* session.say("please tools:read,bash"), ["read", "bash"]);
      yield* session.answerToolCalls((toolName) => `${toolName}-RESULT`);
      yield* session.update((current) => ({
        ...current,
        messages: current.messages.map((message, index) =>
          index === current.messages.length - 1 && message.role === "user"
            ? { ...message, content: message.content.slice(0, 1) }
            : message,
        ),
      }));
      yield* expectAnswered(yield* session.call());
    }),

  "tool-result-too-large": (session) =>
    Effect.gen(function* () {
      yield* expectToolCalls(yield* session.say("please tool:read"), ["read"]);
      const whole = `${"x".repeat(MCP_MAX_RESULT_SIZE_CHARS)}END`;
      yield* session.answerToolCalls(whole);
      yield* expectAnswered(yield* session.call());
      const imported = (yield* stdinFrames)
        .flatMap((frame) => frame.content)
        .find((block) => block.type === "tool_result");
      const content = imported?.content;
      const delivered =
        typeof content === "string"
          ? content
          : (content ?? []).map((block) => block.text ?? "").join("");
      yield* expect(
        delivered === whole,
        `expected the import to carry the whole result (${whole.length} characters), got ${delivered.length}`,
      );
    }),

  "tool-name-alias": (session) =>
    Effect.gen(function* () {
      yield* session.update((current) => ({ ...current, tools: [tool("deploy.prod")] }));
      yield* expectToolCalls(yield* session.say("please tool:deploy.prod"), ["deploy.prod"]);
      yield* session.answerToolCalls("DEPLOYED");
      yield* expectDone(yield* session.call(), "TOOL-DONE DEPLOYED");
    }),

  "concurrent-session": (session) =>
    Effect.gen(function* () {
      yield* expectDone(yield* session.say("hello"), "PORT-OK");
      yield* session.user("chatter");
      const first = yield* Effect.forkChild(session.call());
      yield* Effect.sleep("150 millis");
      yield* expectDone(yield* session.call(), "PORT-OK");
      yield* expectDone(yield* Fiber.join(first), "PORT-OK");
      yield* expectDone(yield* session.say("again"), "PORT-OK");
    }),

  "parked-cap": (session) =>
    Effect.gen(function* () {
      yield* expectDone(yield* session.say("hello"), "PORT-OK");
      const other = yield* session.another("You are another scenario.");
      yield* expectDone(yield* other.say("hello"), "PORT-OK");
      yield* expectDone(yield* session.say("again"), "PORT-OK");
    }),

  "tool-abandoned": (session) =>
    Effect.gen(function* () {
      yield* session.say("please tool:read");
      yield* expectDone(yield* session.say("never mind"), "PORT-OK");
      yield* Effect.sleep("300 millis");
    }),

  "changed-history": (session) =>
    Effect.gen(function* () {
      yield* session.say("hello");
      yield* session.say("again");
      yield* session.update((current) => ({
        ...current,
        messages: current.messages.map((message, index) =>
          index === 1 && message.role === "assistant"
            ? { ...message, content: [{ type: "text", text: "PORT-OK, edited" }] }
            : message,
        ),
      }));
      yield* expectDone(yield* session.say("once more"), "PORT-OK");
    }),

  "changed-prompt": (session) =>
    Effect.gen(function* () {
      yield* session.say("hello");
      yield* session.update((current) => ({ ...current, system: "You are a different scenario." }));
      yield* expectDone(yield* session.say("again"), "PORT-OK");
    }),

  "changed-tools": (session) => changedToolsBetweenTurns(session),
  "changed-tools-refused": (session) => changedToolsBetweenTurns(session),

  "changed-tools-handoff": (session) =>
    Effect.gen(function* () {
      yield* session.say("please tool:read");
      yield* session.update((current) => ({ ...current, tools: [...current.tools, tool("grep")] }));
      yield* session.answerToolCalls("FILE-CONTENT");
      yield* expectDone(yield* session.call(), "TOOL-DONE FILE-CONTENT");
      yield* expectToolLists([
        ["read", "bash"],
        ["read", "bash", "grep"],
      ]);
    }),

  "thinking-change": (session) =>
    Effect.gen(function* () {
      yield* session.say("hello");
      yield* expectDone(yield* session.say("think harder", { effort: "high" }), "PORT-OK");
    }),

  "thinking-refused": (session) =>
    Effect.gen(function* () {
      yield* session.say("hello");
      yield* expectDone(yield* session.say("think harder", { effort: "high" }), "PORT-OK");
    }),

  "abort-mid-stream": (session) =>
    Effect.gen(function* () {
      const controller = new AbortController();
      const answer = yield* session.say("hang", {
        signal: controller.signal,
        onEvent: (event) => {
          if (event.type === "content_block_delta" && event.delta.type === "text_delta")
            controller.abort();
        },
      });
      yield* expect(
        answer._tag === "Aborted" && textOf(answer.content).includes("PARTIAL"),
        `expected an abort after the first text, got ${describe(answer)}`,
      );
      yield* Effect.sleep("400 millis");
    }),

  "abort-during-launch": (session) =>
    Effect.gen(function* () {
      const fs = yield* FileSystem.FileSystem;
      const argvFile = process.env.CLAUDE_STUB_ARGV_FILE ?? "";
      const controller = new AbortController();
      yield* fs.exists(argvFile).pipe(
        Effect.repeat({
          until: (isStarted) => isStarted,
          schedule: Schedule.spaced("20 millis"),
        }),
        Effect.timeout("10 seconds"),
        Effect.andThen(Effect.sync(() => controller.abort())),
        Effect.forkChild,
      );
      const answer = yield* session.say("hello", { signal: controller.signal });
      yield* expect(answer._tag === "Aborted", `expected an abort, got ${describe(answer)}`);
    }),

  "already-aborted": (session) =>
    Effect.gen(function* () {
      const controller = new AbortController();
      controller.abort();
      const answer = yield* session.say("hello", { signal: controller.signal });
      yield* expect(answer._tag === "Aborted", `expected an abort, got ${describe(answer)}`);
    }),

  "inactivity-timeout": (session) =>
    Effect.gen(function* () {
      yield* expectError(yield* session.say("hang"), "timeout_error", "Claude CLI");
      yield* Effect.sleep("300 millis");
    }),

  "idle-control-traffic": (session) =>
    Effect.gen(function* () {
      yield* expectDone(yield* session.say("chatter"), "PORT-OK");
    }),

  "structured-import": (session) =>
    Effect.gen(function* () {
      yield* finishedToolExchange(session, 0);
      yield* expectDone(yield* session.say("and now?"), "PORT-OK");
      const imported = (yield* stdinFrames).slice(-5);
      yield* expect(
        imported.map((frame) => `${frame.type}${frame.held ? ":held" : ""}`).join(" ") ===
          "user:held assistant user:held assistant user",
        `expected the history as five ordered messages, got ${JSON.stringify(imported.map((frame) => [frame.type, frame.held]))}`,
      );
      const [, call, result] = imported;
      const toolUse = call?.content.find((block) => block.type === "tool_use");
      const toolResult = result?.content.find((block) => block.type === "tool_result");
      yield* expect(
        toolUse?.name === "mcp__custom-tools__read" &&
          toolUse.id === "toolu_scenario_0" &&
          toolResult?.tool_use_id === toolUse.id,
        `expected the tool call under its CLI name with the client's id on both sides, got ${JSON.stringify([toolUse, toolResult])}`,
      );
      yield* expect(
        call?.model === MODEL,
        `expected the replayed assistant message to name the process's model, got ${call?.model}`,
      );
    }),

  "structured-import-long": (session) =>
    Effect.gen(function* () {
      for (let round = 0; round < 20; round++) yield* finishedToolExchange(session, round);
      yield* expectDone(yield* session.say("and now?"), "PORT-OK");
    }),

  "signed-thinking-replay": (session) =>
    Effect.gen(function* () {
      yield* expectDone(yield* session.say("think about it"), "PORT-OK");
      yield* expectDone(yield* session.say("follow-up"), "PORT-OK");
      const replayed = (yield* stdinFrames).filter((frame) => frame.type === "assistant");
      yield* expect(
        replayed.length === 1 &&
          replayed[0]?.content[0]?.type === "thinking" &&
          replayed[0].content[0].thinking === "STUB-THOUGHT" &&
          replayed[0].content[0].signature === "STUB-SIGNATURE",
        `expected the thinking block replayed with its signature, got ${JSON.stringify(replayed)}`,
      );
    }),

  "structured-import-refused": (session) =>
    Effect.gen(function* () {
      yield* finishedToolExchange(session, 0);
      yield* expectError(
        yield* session.say("and now?"),
        "api_error",
        "did not take the conversation",
      );
      yield* Effect.sleep("300 millis");
    }),

  "process-dies": (session) =>
    Effect.gen(function* () {
      const answer = yield* session.say("die");
      yield* expectError(answer, "api_error", "simulated crash");
      yield* expectError(answer, "api_error", "code 3");
      yield* Effect.sleep("200 millis");
    }),

  "usage-credits-guard": (session) =>
    Effect.gen(function* () {
      yield* expectError(yield* session.say("overage"), "billing_error", "usage credits");
      yield* Effect.sleep("200 millis");
    }),

  "usage-credits-allowed": (session) =>
    Effect.gen(function* () {
      yield* expectDone(yield* session.say("overage"), "PORT-OK");
    }),

  "usage-credits-after-handoff": (session) =>
    Effect.gen(function* () {
      yield* expectToolCalls(yield* session.say("tool:read overage"), ["read"]);
      yield* session.answerToolCalls("CONTENT");
      const answer = yield* session.call();
      yield* expectError(answer, "billing_error", "usage credits");
      yield* expect(
        answer._tag === "Error" && answer.status === 402,
        `expected the error before the stream started, as a 402, got ${describe(answer)}`,
      );
      yield* Effect.sleep("200 millis");
    }),

  "model-refusal": (session) =>
    Effect.gen(function* () {
      const answer = yield* session.say("refuse");
      yield* expect(
        answer._tag === "Message" && answer.stopReason === "refusal",
        `expected the refusal as the stop reason, got ${describe(answer)}`,
      );
    }),

  "stream-mismatch": (session) =>
    Effect.gen(function* () {
      yield* expectError(yield* session.say("mismatch"), "api_error", "stream was inconsistent");
      yield* Effect.sleep("200 millis");
    }),

  "tool-unicode-escapes": (session) =>
    Effect.gen(function* () {
      const answer = yield* session.say("tool:read unicode-escapes");
      yield* expectToolCalls(answer, ["read"]);
      const call =
        answer._tag === "Message"
          ? answer.content.find((block) => block.type === "tool_use")
          : undefined;
      yield* expect(
        call?.type === "tool_use" &&
          call.input.path === String.raw`\u0041\u0000\uD800\uD83D\uDE00.txt`,
        `expected the client to receive all literal Unicode escapes from the stream, got ${JSON.stringify(call)}`,
      );
      yield* session.answerToolCalls("CONTENT");
      yield* expectDone(yield* session.call(), "TOOL-DONE CONTENT");
    }),

  "response-fields": (session) =>
    Effect.gen(function* () {
      const answer = yield* session.say("think");
      yield* expectDone(answer, "PORT-OK");
      yield* expect(
        answer._tag === "Message" && answer.id.startsWith("msg_stub_"),
        `expected the API message id, got ${describe(answer)}`,
      );
      const thinking = answer._tag === "Message" ? answer.content[0] : undefined;
      yield* expect(
        thinking?.type === "thinking" && thinking.signature === "STUB-SIGNATURE",
        `expected the signed thinking block first, got ${JSON.stringify(thinking)}`,
      );
      yield* expect(
        answer._tag === "Message" && answer.usage.output_tokens === 3,
        `expected the usage, got ${answer._tag === "Message" ? JSON.stringify(answer.usage) : describe(answer)}`,
      );
    }),

  "turn-fails": (session) =>
    Effect.gen(function* () {
      yield* expectError(yield* session.say("failturn"), "api_error", "stub: the turn failed");
      yield* Effect.sleep("200 millis");
    }),

  "idle-expiry": (session) =>
    Effect.gen(function* () {
      yield* session.say("hello");
      yield* Effect.sleep("900 millis");
      yield* expectDone(yield* session.say("again"), "PORT-OK");
    }),

  "launch-flags": (session) =>
    Effect.gen(function* () {
      yield* session.say("hello");
      const argv = yield* launchArgv;
      const after = (flag: string) => argv[argv.indexOf(flag) + 1];
      yield* expect(
        !argv.includes("--settings"),
        `expected no --settings: host settings come from managed policy only, got ${JSON.stringify(argv)}`,
      );
      yield* expect(
        after("--tools") === "" && after("--setting-sources") === "",
        `expected --tools "" and --setting-sources "", got ${JSON.stringify(argv)}`,
      );
      for (const forbidden of [
        "--bare",
        "--safe-mode",
        "--resume",
        "--dangerously-skip-permissions",
      ])
        yield* expect(!argv.includes(forbidden), `expected the launch never to use ${forbidden}`);
      yield* expect(
        argv.includes("--no-session-persistence") && argv.includes("--strict-mcp-config"),
        "expected session persistence off and a strict MCP config",
      );
      const seen = yield* readStubFile("env.json");
      yield* expect(
        seen.includes('"disableClaudeMds":"1"') &&
          seen.includes('"secureStorageDir":"/account/selected"'),
        `expected the child-only overrides and the host's account selection, got ${seen}`,
      );
    }),

  live: (session) =>
    Effect.gen(function* () {
      yield* expectToolCalls(
        yield* session.say(
          'Call the read tool once with path "a.txt". After its result, answer with the single word DONE.',
        ),
        ["read"],
      );
      yield* session.answerToolCalls("the file says: hello");
      yield* expectDone(yield* session.call(), "");
      yield* expectDone(yield* session.say("Answer with the single word OK."), "");
    }),

  "live-structured-import": (session) =>
    Effect.gen(function* () {
      yield* expectToolCalls(
        yield* session.say(
          'Think briefly, then call the read tool once with path "a.txt". After its result, answer with the single word DONE.',
          { effort: "low" },
        ),
        ["read"],
      );
      yield* session.answerToolCalls("the file says: hello");
      yield* restartServer;
      yield* expectDone(yield* session.call({ effort: "low" }), "");
      yield* restartServer;
      yield* expectDone(
        yield* session.say("Answer with the single word OK.", { effort: "low" }),
        "",
      );
    }),

  "live-parallel-tools": (session) =>
    Effect.gen(function* () {
      yield* expectToolCalls(
        yield* session.say(
          'In one response, call both tools in parallel: read with path "a.txt" and bash with path "b.txt". Do not wait for one result before making the other call. After both results, reply with exactly: read=<the read result> bash=<the bash result>',
        ),
        ["read", "bash"],
      );
      yield* session.answerToolCalls((toolName) => (toolName === "read" ? "ALPHA-17" : "BRAVO-42"));
      const answer = yield* session.call();
      yield* expectDone(answer, "read=ALPHA-17");
      yield* expectDone(answer, "bash=BRAVO-42");
    }),

  "live-tools-change": (session) =>
    Effect.gen(function* () {
      yield* expectDone(yield* session.say("Answer with the single word OK."), "");
      yield* session.update((current) => ({
        ...current,
        tools: [...current.tools, tool("lookup")],
      }));
      yield* expectToolCalls(
        yield* session.say(
          'Call the lookup tool with path "x". A tool named fetch becomes available once lookup has returned: call it then with path "y", or answer NO-SUCH-TOOL if you still have no such tool. After the fetch result, answer with the single word DONE.',
        ),
        ["lookup"],
      );
      yield* session.update((current) => ({
        ...current,
        tools: [...current.tools, tool("fetch")],
      }));
      yield* session.answerToolCalls("lookup-result");
      yield* expectToolCalls(yield* session.call(), ["fetch"]);
      yield* session.answerToolCalls("fetch-result");
      yield* expectDone(yield* session.call(), "DONE");
      yield* session.update((current) => ({
        ...current,
        tools: current.tools.filter((each) => each.name !== "fetch"),
      }));
      yield* expectDone(yield* session.say("Answer with the single word OK."), "OK");
    }),

  "cli-command": (session) =>
    Effect.gen(function* () {
      yield* expectDone(yield* session.say("hello"), "PORT-OK");
      const seen = yield* readStubFile("env.json");
      yield* expect(
        seen.includes('"command":"claude-alt"') &&
          seen.includes('"configDir":"/tmp/fx-claude-scenario-config"'),
        `expected claude-alt with the configured CLAUDE_CONFIG_DIR, got ${seen}`,
      );
    }),

  "env-stripping": (session) =>
    Effect.gen(function* () {
      yield* session.say("hello");
      const seen = yield* readStubFile("env.json");
      yield* expect(
        seen.includes('"anthropic":[]') && seen.includes('"relayBaseUrl":true'),
        `expected no inherited ANTHROPIC_* variables, only the relay's loopback base URL, got ${seen}`,
      );
      yield* expect(
        seen.includes('"mcpToolTimeout":"3600000"') &&
          seen.includes('"disableAutoCompact":"1"') &&
          seen.includes('"disableCompact":"1"'),
        `expected the child-only environment, got ${seen}`,
      );
      yield* expect(
        seen.includes('"maxRetries":"0"') &&
          seen.includes('"retryWatchdog":null') &&
          seen.includes('"disableNonessentialTraffic":"1"'),
        `expected no CLI retries and no non-essential traffic, got ${seen}`,
      );
      yield* expect(
        seen.includes('"providerSwitches":[]') &&
          seen.includes('"extraBody":null') &&
          seen.includes('"totalTokensReminder":"off"') &&
          seen.includes('"disableTelemetry":"1"') &&
          seen.includes('"disableErrorReporting":"1"'),
        `expected no provider switches, no extra body and no token reminder, got ${seen}`,
      );
    }),
};

/** The arguments the first CLI process was launched with. */
const launchArgv = Effect.gen(function* () {
  const first = (yield* readStubFile("argv.jsonl")).trim().split("\n")[0];
  return yield* Schema.decodeUnknownEffect(Schema.fromJsonString(Schema.Array(Schema.String)))(
    first,
  );
});

/** The private runtime directory, read from the path the CLI was launched with. */
const stagedPromptDirectory = Effect.gen(function* () {
  const path = yield* Path.Path;
  const argv = yield* launchArgv;
  return path.dirname(argv[argv.indexOf("--system-prompt-file") + 1] ?? "");
});

const noModels = { list: async () => [] };

/** The token the scenario client sends; the token file is not read in scenarios. */
const scenarioAccess = { token: "scenario-token", file: "the scenario driver" };

/** A runtime and a server on a free port over it; both end with the scope. */
const serve = (runtime: ProviderRuntime) =>
  Effect.acquireRelease(
    Effect.promise(() =>
      startMessagesServer(0, runtime, noModels, () => undefined, scenarioAccess),
    ),
    (server) => Effect.promise(() => server.close().then(() => runtime.dispose())),
  );

/** Where the session sends its requests; a restart points it at a new server. */
const scenarioBaseUrl = Ref.makeUnsafe("");

/** A server restart: every process ends, and the next call imports the conversation afresh. */
const restartServer = Effect.gen(function* () {
  const server = yield* serve(startProviderRuntime(providerLayerWith(yield* scenarioConfigLayer)));
  yield* Ref.set(scenarioBaseUrl, server.baseUrl);
});

/** Stopping the server ends the parked process and removes the directory. */
const shutdownScenario = Effect.gen(function* () {
  const fs = yield* FileSystem.FileSystem;
  const runtime = startProviderRuntime();
  const server = yield* Effect.promise(() =>
    startMessagesServer(0, runtime, noModels, () => undefined, scenarioAccess),
  );
  yield* Ref.set(scenarioBaseUrl, server.baseUrl);
  const session = yield* scenarioSession(scenarioBaseUrl);
  yield* expectDone(yield* session.say("hello"), "PORT-OK");
  const directory = yield* stagedPromptDirectory;
  yield* expect(
    yield* fs.exists(directory),
    `expected the runtime directory ${directory} to exist while the runtime is up`,
  );
  yield* Effect.promise(() => server.close().then(() => runtime.dispose()));
  yield* expect(
    !(yield* fs.exists(directory)),
    `expected the runtime directory ${directory} to be removed on dispose`,
  );
});

/** A layer that fails to build: every call still gets its error. */
const layerBuildFailureScenario = Effect.gen(function* () {
  const runtime = startProviderRuntime(
    providerLayer.pipe(
      Layer.provideMerge(
        Layer.effectDiscard(Effect.fail(new Error("scenario: the provider layer cannot build"))),
      ),
    ),
  );
  const server = yield* serve(runtime);
  yield* Ref.set(scenarioBaseUrl, server.baseUrl);
  const session = yield* scenarioSession(scenarioBaseUrl);
  for (const text of ["hello", "again"])
    yield* expectError(
      yield* session.say(text).pipe(
        Effect.timeoutOrElse({
          duration: "3 seconds",
          orElse: () =>
            Effect.fail(
              new ScenarioExpectationFailed({
                message: "the call hung instead of ending with an error",
              }),
            ),
        }),
      ),
      "api_error",
      "the provider layer cannot build",
    );
});

/**
 * The provider's fixed values a scenario changes, from the runner's
 * environment (`SCENARIO_KEEPALIVE_MS`, `SCENARIO_MAX_PARKED`,
 * `SCENARIO_TIMEOUT_MS`): the product reads none of these.
 */
const scenarioConfigLayer = Effect.gen(function* () {
  const millis = (name: string) =>
    Config.option(Config.Number(name)).pipe(Effect.orElseSucceed(() => Option.none<number>()));
  const keepalive = yield* millis("SCENARIO_KEEPALIVE_MS");
  const maxParked = yield* millis("SCENARIO_MAX_PARKED");
  const timeout = yield* millis("SCENARIO_TIMEOUT_MS");
  return providerConfigLayerWith({
    ...Option.match(keepalive, {
      onNone: () => ({}),
      onSome: (ms) => ({ keepalive: ms > 0 ? Option.some(Duration.millis(ms)) : Option.none() }),
    }),
    ...Option.match(maxParked, { onNone: () => ({}), onSome: (n) => ({ maxParked: n }) }),
    ...Option.match(timeout, {
      onNone: () => ({}),
      onSome: (ms) => ({ inactivityTimeout: Duration.millis(ms) }),
    }),
  });
});

const runScenario = (name: string) => {
  if (name === "session-shutdown") return shutdownScenario;
  if (name === "layer-build-failure") return layerBuildFailureScenario;
  const scenario = scenarios[name];
  if (scenario === undefined)
    return Effect.fail(
      new ScenarioExpectationFailed({
        message: `unknown scenario "${name}"; known: ${[...Object.keys(scenarios), "session-shutdown", "layer-build-failure"].join(", ")}`,
      }),
    );
  return Effect.gen(function* () {
    yield* restartServer;
    yield* scenario(yield* scenarioSession(scenarioBaseUrl));
  });
};

const main = Effect.gen(function* () {
  const name = process.argv[2] ?? "";
  yield* Console.log(`scenario ${name}`);
  yield* runScenario(name);
}).pipe(
  Effect.scoped,
  Effect.tapError((error) =>
    Console.error(`scenario FAILED: ${error instanceof Error ? error.message : String(error)}`),
  ),
  Effect.provide(nodeFileSystemLayer),
);

NodeRuntime.runMain(main, { disableErrorReporting: true });
