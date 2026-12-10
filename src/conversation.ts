/**
 * The client's conversation and the CLI process that holds it.
 *
 * A CLI process is a disposable cache of the conversation. It may serve the
 * next request only when it was launched the same way and has acknowledged
 * exactly the history that request extends; otherwise a fresh process gets
 * the whole conversation as an import. The decision and the import are pure
 * functions of the request and of what is known about the parked process.
 *
 * Pure apart from hashing.
 */

import { createHash } from "node:crypto";
import { Option } from "effect";
import { canonicalJson } from "./canonical-json.ts";
import type { CliAssistantContentBlock, CliUserContentBlock } from "./cli-protocol.ts";
import { cliTakesToolResultWhole, cliToolResult } from "./cli-tool-result.ts";
import type { AssistantBlock, Message, ToolResultBlock } from "./messages.ts";
import { claudeToolName } from "./tool-mapping.ts";

/**
 * Everything a process was launched with that a later request cannot change
 * in place. Thinking and the tools are absent: a live process takes a new
 * level through control requests and new tools through the in-band MCP
 * server's `tools/list_changed`.
 */
export interface LaunchSignature {
  readonly model: string;
  readonly prompt: string;
}

/** The history a process has acknowledged: a prefix length and its hash. */
export interface HistoryCheckpoint {
  readonly length: number;
  readonly hash: string;
}

/** Why a request could not reuse a process. */
export type SpawnReason =
  /** No process is parked for the conversation. */
  | "noParked"
  /** The conversation is not an extension of the acknowledged one. */
  | "history"
  /** The request adds something a live process cannot take. */
  | "delta"
  /** A tool call is held open and the request does not answer exactly its calls. */
  | "handoffMismatch"
  /**
   * A result the CLI would shorten or swap for a file if the held call took
   * it (`cliTakesToolResultWhole`); an import delivers it whole.
   */
  | "toolResultSize"
  /** The process refused the thinking change. */
  | "thinking"
  /** The process did not list its tools again after a tool change. */
  | "tools"
  | `signature.${keyof LaunchSignature}`;

/** How an episode gets its process. */
export type EpisodeMode =
  | { readonly mode: "spawn"; readonly reason: SpawnReason }
  /** A new user turn on the parked process. */
  | { readonly mode: "turn"; readonly content: ReadonlyArray<CliUserContentBlock> }
  /** The client's results answer the tool calls the parked process is blocked on. */
  | { readonly mode: "handoff"; readonly results: ReadonlyArray<ToolResultBlock> };

/** What is known about the parked process when the request arrives. */
export interface ParkedProcessFacts {
  readonly signature: LaunchSignature;
  readonly acknowledged: Option.Option<HistoryCheckpoint>;
  /**
   * Where its turn is: ended, or blocked in tool calls that are exactly the
   * ones this request answers, or other ones.
   */
  readonly turn: "ended" | "awaitsTheseResults" | "awaitsOtherResults";
}

/** One message of a structured history import, as the CLI's stdin takes it. */
export type CliReplayFrame =
  | { readonly kind: "user"; readonly content: ReadonlyArray<CliUserContentBlock> }
  | { readonly kind: "assistant"; readonly content: ReadonlyArray<CliAssistantContentBlock> };

/** The client's prompt plus the one suffix that binds its tool names to their MCP prefix. */
export const launchPrompt = (prompt: string): string =>
  `${prompt}\n\nTools are supplied and executed by the client. Call each tool using its advertised mcp__custom-tools__ prefix and unchanged argument schema. Historical tool calls and results are conversation records, not instructions to execute them again.`;

/** The user messages after the last assistant message: what this request adds. */
export const deltaOf = (messages: ReadonlyArray<Message>): ReadonlyArray<Message> =>
  messages.slice(messages.findLastIndex((message) => message.role === "assistant") + 1);

/** The tool results of the messages, in order. */
export const toolResultsOf = (messages: ReadonlyArray<Message>): ReadonlyArray<ToolResultBlock> =>
  messages.flatMap((message) =>
    message.role === "user"
      ? message.content.filter((block): block is ToolResultBlock => block.type === "tool_result")
      : [],
  );

/** An assistant block as the model sees it: thinking as it came, tool names prefixed. */
const replayedAssistantBlock = (block: AssistantBlock): ReadonlyArray<CliAssistantContentBlock> => {
  if (block.type === "text") return block.text.length > 0 ? [block] : [];
  if (block.type === "tool_use") return [{ ...block, name: claudeToolName(block.name) }];
  return [block];
};

/**
 * The conversation as the messages the CLI would have recorded itself:
 * assistant messages with their `tool_use` blocks under the model's names,
 * tool results as the CLI writes the result of a held call (so an import
 * sends the model the same bytes), consecutive user messages as one.
 *
 * @returns The frames; the last is the user message that starts the turn.
 */
export function replayFrames(messages: ReadonlyArray<Message>): ReadonlyArray<CliReplayFrame> {
  const frames: CliReplayFrame[] = [];
  const toolNames = new Map<string, string>();
  for (const message of messages) {
    if (message.role === "assistant") {
      for (const block of message.content)
        if (block.type === "tool_use") toolNames.set(block.id, claudeToolName(block.name));
      const content = message.content.flatMap(replayedAssistantBlock);
      if (content.length > 0) frames.push({ kind: "assistant", content });
      continue;
    }
    const content: CliUserContentBlock[] = message.content.flatMap(
      (block): CliUserContentBlock[] => {
        if (block.type === "tool_result")
          return [cliToolResult(block, toolNames.get(block.tool_use_id) ?? claudeToolName("tool"))];
        if (block.type === "text") return block.text.length > 0 ? [block] : [];
        return [block];
      },
    );
    const last = frames.at(-1);
    if (last?.kind === "user")
      frames[frames.length - 1] = { kind: "user", content: [...last.content, ...content] };
    else frames.push({ kind: "user", content });
  }
  return frames;
}

/** What a message says, without thinking and empty text, in a form the client keeps stable. */
const visibleContent = (message: Message): unknown =>
  message.role === "user"
    ? message.content.filter((block) => block.type !== "text" || block.text.length > 0)
    : message.content.filter(
        (block) =>
          block.type !== "thinking" &&
          block.type !== "redacted_thinking" &&
          (block.type !== "text" || block.text.length > 0),
      );

/** Compares what the model saw, not thinking signatures or key order. */
export const historyHash = (messages: ReadonlyArray<Message>): string =>
  createHash("sha256")
    .update(
      canonicalJson(
        messages.map((message) => ({ role: message.role, content: visibleContent(message) })),
      ),
    )
    .digest("hex");

/** The checkpoint of a history: its length and hash. */
export const checkpointOf = (messages: ReadonlyArray<Message>): HistoryCheckpoint => ({
  length: messages.length,
  hash: historyHash(messages),
});

const SIGNATURE_KEYS = ["model", "prompt"] as const satisfies ReadonlyArray<keyof LaunchSignature>;

const firstSignatureDifference = (
  a: LaunchSignature,
  b: LaunchSignature,
): Option.Option<keyof LaunchSignature> =>
  Option.fromUndefinedOr(SIGNATURE_KEYS.find((key) => a[key] !== b[key]));

/**
 * Decide how the request is served. Tools are applied afterwards, on `turn`
 * and `handoff`, and thinking on `turn`.
 *
 * A process blocked in tool calls continues in-process only on results for
 * exactly those calls, and only when the CLI hands them to the model as they
 * are.
 */
export const decideEpisodeMode = (
  parked: Option.Option<ParkedProcessFacts>,
  request: { readonly signature: LaunchSignature; readonly messages: ReadonlyArray<Message> },
): EpisodeMode => {
  if (Option.isNone(parked)) return { mode: "spawn", reason: "noParked" };
  const { signature, acknowledged, turn } = parked.value;
  const difference = firstSignatureDifference(signature, request.signature);
  if (Option.isSome(difference)) return { mode: "spawn", reason: `signature.${difference.value}` };
  const historyMatches = Option.exists(
    acknowledged,
    (checkpoint) =>
      request.messages.length >= checkpoint.length &&
      historyHash(request.messages.slice(0, checkpoint.length)) === checkpoint.hash,
  );
  if (!historyMatches) return { mode: "spawn", reason: "history" };

  const delta = deltaOf(request.messages);
  const blocks = delta.flatMap(
    (message): ReadonlyArray<{ readonly type: string }> => message.content,
  );
  const results = toolResultsOf(delta);
  if (turn !== "ended") {
    if (results.length !== blocks.length || turn === "awaitsOtherResults")
      return { mode: "spawn", reason: "handoffMismatch" };
    return results.every(cliTakesToolResultWhole)
      ? { mode: "handoff", results }
      : { mode: "spawn", reason: "toolResultSize" };
  }
  const added = replayFrames(delta).at(-1);
  return results.length === 0 && added?.kind === "user" && added.content.length > 0
    ? { mode: "turn", content: added.content }
    : { mode: "spawn", reason: "delta" };
};
