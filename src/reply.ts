/**
 * The CLI's model stream as the reply to the client's Messages API request.
 *
 * The CLI streams the API's own events (`--include-partial-messages`), so
 * the reply is those events with three changes:
 *
 * - A `tool_use` of a client tool gets back the client's name
 *   (`mcp__custom-tools__shell` → `shell`). Any other `tool_use` names a
 *   tool the CLI does not have; the CLI refuses it, and the client never
 *   sees it. Block indexes are renumbered over what the client sees.
 * - An episode is one API message for the client. When the CLI makes a
 *   second model call in the same turn (after refusing such a tool), its
 *   blocks continue the same message.
 * - `message_delta` and `message_stop` are held until the episode ends
 *   (`finish`): the stop reason and usage cover every call of the episode.
 *
 * Thinking passes as it came, signature included, so the client can send it
 * back and a fresh process can replay it.
 *
 * Pure.
 */

import { Option } from "effect";
import { canonicalJson } from "./canonical-json.ts";
import type { ClaudeApiEvent, ClaudeAssistantBlock } from "./cli-protocol.ts";
import type { AssistantBlock } from "./messages.ts";
import { isHandoffClaudeTool, type ToolNameMap } from "./tool-mapping.ts";

/** Why the model stopped, as the API reports it. */
export type StopReason =
  | "end_turn"
  | "max_tokens"
  | "stop_sequence"
  | "tool_use"
  | "pause_turn"
  | "refusal"
  | "model_context_window_exceeded";

const STOP_REASONS: ReadonlySet<string> = new Set<StopReason>([
  "end_turn",
  "max_tokens",
  "stop_sequence",
  "tool_use",
  "pause_turn",
  "refusal",
  "model_context_window_exceeded",
]);

const isStopReason = (value: string): value is StopReason => STOP_REASONS.has(value);

/** Token usage of a reply. */
export interface Usage {
  readonly input_tokens: number;
  readonly output_tokens: number;
  readonly cache_read_input_tokens: number;
  readonly cache_creation_input_tokens: number;
}

/** A content block as `content_block_start` opens it. */
type OpenedBlock =
  | { readonly type: "text"; readonly text: "" }
  | { readonly type: "thinking"; readonly thinking: ""; readonly signature: "" }
  | { readonly type: "redacted_thinking"; readonly data: string }
  | {
      readonly type: "tool_use";
      readonly id: string;
      readonly name: string;
      readonly input: Readonly<Record<string, never>>;
    };

type Delta =
  | { readonly type: "text_delta"; readonly text: string }
  | { readonly type: "thinking_delta"; readonly thinking: string }
  | { readonly type: "signature_delta"; readonly signature: string }
  | { readonly type: "input_json_delta"; readonly partial_json: string };

/** One server-sent event of the Messages API; its `type` is also the event name. */
export type MessagesStreamEvent =
  | {
      readonly type: "message_start";
      readonly message: {
        readonly id: string;
        readonly type: "message";
        readonly role: "assistant";
        readonly model: string;
        readonly content: readonly [];
        readonly stop_reason: null;
        readonly stop_sequence: null;
        readonly usage: Usage;
      };
    }
  | {
      readonly type: "content_block_start";
      readonly index: number;
      readonly content_block: OpenedBlock;
    }
  | { readonly type: "content_block_delta"; readonly index: number; readonly delta: Delta }
  | { readonly type: "content_block_stop"; readonly index: number }
  | {
      readonly type: "message_delta";
      readonly delta: { readonly stop_reason: StopReason; readonly stop_sequence: null };
      readonly usage: Usage;
    }
  | { readonly type: "message_stop" };

/** The reply to a request without `stream`: the whole message. */
export interface ReplyMessage {
  readonly id: string;
  readonly type: "message";
  readonly role: "assistant";
  readonly model: string;
  readonly content: ReadonlyArray<AssistantBlock>;
  readonly stop_reason: StopReason;
  readonly stop_sequence: null;
  readonly usage: Usage;
}

/** Builds one episode's reply from the CLI's stream. */
export interface Reply {
  /** The client's events for one event of the CLI's stream. */
  readonly onEvent: (event: ClaudeApiEvent) => ReadonlyArray<MessagesStreamEvent>;
  /** The CLI's own record of blocks of an API message, to check the stream against. */
  readonly recordAssistantBlocks: (
    messageId: string,
    content: ReadonlyArray<ClaudeAssistantBlock>,
  ) => void;
  /**
   * How the current API message as streamed differs from the CLI's record
   * of it. Asked at `message_stop`, by which time the CLI has recorded every
   * block. Text and client tool calls are compared; thinking is not.
   */
  readonly streamMismatch: () => Option.Option<string>;
  /** True once the current API message has streamed a client tool call. */
  readonly hasToolCall: () => boolean;
  /** The events that end the message: any still open blocks, `message_delta`, `message_stop`. */
  readonly finish: () => ReadonlyArray<MessagesStreamEvent>;
  /** The message as the client holds it once the reply has ended. */
  readonly message: () => ReplyMessage;
}

/** One block the client sees, as it accumulates. */
type Built =
  | { type: "text"; text: string }
  | { type: "thinking"; thinking: string; signature: string }
  | { type: "redacted_thinking"; data: string }
  | { type: "tool_use"; id: string; name: string; json: string };

const ZERO_USAGE: Usage = {
  input_tokens: 0,
  output_tokens: 0,
  cache_read_input_tokens: 0,
  cache_creation_input_tokens: 0,
};

const isArgumentObject = (value: unknown): value is Readonly<Record<string, unknown>> =>
  typeof value === "object" && value !== null && !Array.isArray(value);

/** A tool call's arguments: no deltas is `{}`, anything but a JSON object is none. */
const parsedInput = (json: string): Option.Option<Readonly<Record<string, unknown>>> => {
  if (json.trim() === "") return Option.some({});
  try {
    const parsed: unknown = JSON.parse(json);
    return isArgumentObject(parsed) ? Option.some(parsed) : Option.none();
  } catch {
    return Option.none();
  }
};

const hasVisibleText = (text: string): boolean => text.trim().length > 0;

/**
 * Start the reply of one episode.
 *
 * @param modelId - The model the process runs, named on `message_start`.
 * @param toolNames - Maps the model's tool names back to the client's.
 * @param fallbackId - The message id when the CLI streamed no `message_start`.
 */
export function createReply(modelId: string, toolNames: ToolNameMap, fallbackId: string): Reply {
  const built: Built[] = [];
  const open = new Set<number>();
  /** The client index of each block of the current API call, by the CLI's index. */
  let indexes = new Map<number, number>();
  /** The client index of the blocks of the current API call, for the mismatch check. */
  let callBlocks: number[] = [];
  let callMessageId: Option.Option<string> = Option.none();
  const recorded = new Map<string, ClaudeAssistantBlock[]>();
  let id: Option.Option<string> = Option.none();
  let hasStarted = false;
  let stopReason: StopReason = "end_turn";
  let promptUsage: Usage = ZERO_USAGE;
  let outputBefore = 0;
  let outputOfCall = 0;

  const usage = (): Usage => ({ ...promptUsage, output_tokens: outputBefore + outputOfCall });

  const start = (): MessagesStreamEvent => {
    hasStarted = true;
    return {
      type: "message_start",
      message: {
        id: Option.getOrElse(id, () => fallbackId),
        type: "message",
        role: "assistant",
        model: modelId,
        content: [],
        stop_reason: null,
        stop_sequence: null,
        usage: usage(),
      },
    };
  };

  const takeUsage = (event: ClaudeApiEvent["usage"]): void => {
    if (event === undefined || event === null) return;
    promptUsage = {
      input_tokens: event.input_tokens ?? promptUsage.input_tokens,
      output_tokens: 0,
      cache_read_input_tokens: event.cache_read_input_tokens ?? promptUsage.cache_read_input_tokens,
      cache_creation_input_tokens:
        event.cache_creation_input_tokens ?? promptUsage.cache_creation_input_tokens,
    };
    if (event.output_tokens !== undefined && event.output_tokens !== null)
      outputOfCall = event.output_tokens;
  };

  const openBlock = (event: ClaudeApiEvent): Option.Option<OpenedBlock> => {
    const block = event.content_block;
    switch (block?.type) {
      case "text":
        return Option.some({ type: "text", text: "" });
      case "thinking":
        return Option.some({ type: "thinking", thinking: "", signature: "" });
      case "redacted_thinking":
        return block.data === undefined
          ? Option.none()
          : Option.some({ type: "redacted_thinking", data: block.data });
      case "tool_use":
        return block.id === undefined ||
          block.name === undefined ||
          !isHandoffClaudeTool(block.name)
          ? Option.none()
          : Option.some({ type: "tool_use", id: block.id, name: toolNames(block.name), input: {} });
      default:
        return Option.none();
    }
  };

  const builtOf = (block: OpenedBlock): Built =>
    block.type === "tool_use"
      ? { type: "tool_use", id: block.id, name: block.name, json: "" }
      : { ...block };

  /** The delta as the client gets it, applied to the block it belongs to; none for one it does not know. */
  const applyDelta = (
    block: Built,
    delta: NonNullable<ClaudeApiEvent["delta"]>,
  ): Option.Option<Delta> => {
    if (delta.type === "text_delta" && block.type === "text" && delta.text !== undefined) {
      block.text += delta.text;
      return Option.some({ type: "text_delta", text: delta.text });
    }
    if (
      delta.type === "thinking_delta" &&
      block.type === "thinking" &&
      delta.thinking !== undefined
    ) {
      block.thinking += delta.thinking;
      return Option.some({ type: "thinking_delta", thinking: delta.thinking });
    }
    if (
      delta.type === "signature_delta" &&
      block.type === "thinking" &&
      delta.signature !== undefined
    ) {
      block.signature += delta.signature;
      return Option.some({ type: "signature_delta", signature: delta.signature });
    }
    if (
      delta.type === "input_json_delta" &&
      block.type === "tool_use" &&
      delta.partial_json !== undefined
    ) {
      block.json += delta.partial_json;
      return Option.some({ type: "input_json_delta", partial_json: delta.partial_json });
    }
    return Option.none();
  };

  const onEvent = (event: ClaudeApiEvent): ReadonlyArray<MessagesStreamEvent> => {
    switch (event.type) {
      case "message_start": {
        outputBefore += outputOfCall;
        outputOfCall = 0;
        indexes = new Map();
        callBlocks = [];
        callMessageId = Option.fromUndefinedOr(event.message?.id);
        if (Option.isNone(id)) id = callMessageId;
        takeUsage(event.message?.usage);
        return hasStarted ? [] : [start()];
      }
      case "content_block_start": {
        const opened = openBlock(event);
        if (Option.isNone(opened) || event.index === undefined) return [];
        const index = built.length;
        built.push(builtOf(opened.value));
        indexes.set(event.index, index);
        callBlocks.push(index);
        open.add(index);
        const prefix = hasStarted ? [] : [start()];
        return [...prefix, { type: "content_block_start", index, content_block: opened.value }];
      }
      case "content_block_delta": {
        const index = event.index === undefined ? undefined : indexes.get(event.index);
        const block = index === undefined ? undefined : built[index];
        if (index === undefined || block === undefined || event.delta === undefined) return [];
        return Option.match(applyDelta(block, event.delta), {
          onNone: () => [],
          onSome: (delta) => [{ type: "content_block_delta", index, delta }],
        });
      }
      case "content_block_stop": {
        const index = event.index === undefined ? undefined : indexes.get(event.index);
        if (index === undefined || !open.delete(index)) return [];
        return [{ type: "content_block_stop", index }];
      }
      case "message_delta": {
        const reason = event.delta?.stop_reason;
        if (reason !== undefined && reason !== null)
          stopReason = isStopReason(reason) ? reason : "end_turn";
        takeUsage(event.usage);
        return [];
      }
      default:
        return [];
    }
  };

  const hasClientToolCall = (): boolean => built.some((block) => block.type === "tool_use");

  const finish = (): ReadonlyArray<MessagesStreamEvent> => {
    const prefix: MessagesStreamEvent[] = hasStarted ? [] : [start()];
    const closing: MessagesStreamEvent[] = [...open].map((index) => ({
      type: "content_block_stop",
      index,
    }));
    open.clear();
    return [
      ...prefix,
      ...closing,
      {
        type: "message_delta",
        delta: { stop_reason: finalStopReason(), stop_sequence: null },
        usage: usage(),
      },
      { type: "message_stop" },
    ];
  };

  /** `tool_use` with no client tool call would send the client looking for a tool that is not there. */
  const finalStopReason = (): StopReason =>
    stopReason === "tool_use" && !hasClientToolCall() ? "end_turn" : stopReason;

  const contentBlock = (block: Built): AssistantBlock =>
    block.type === "tool_use"
      ? {
          type: "tool_use",
          id: block.id,
          name: block.name,
          input: Option.getOrElse(parsedInput(block.json), () => ({})),
        }
      : block;

  const streamMismatch = (): Option.Option<string> => {
    if (Option.isNone(callMessageId)) return Option.none();
    const expected = (recorded.get(callMessageId.value) ?? []).filter(
      (block) =>
        (block.type === "text" && hasVisibleText(block.text ?? "")) ||
        (block.type === "tool_use" && isHandoffClaudeTool(block.name ?? "")),
    );
    const streamed = callBlocks.flatMap((index) => {
      const block = built[index];
      return block !== undefined &&
        ((block.type === "text" && hasVisibleText(block.text)) || block.type === "tool_use")
        ? [block]
        : [];
    });
    if (expected.length > streamed.length)
      return Option.some(
        `the stream carried ${streamed.length} of the ${expected.length} blocks the Claude CLI recorded`,
      );
    for (const [position, record] of expected.entries()) {
      const actual = streamed[position];
      const differs = Option.some(
        `block ${position + 1} (${record.type}) of the stream differs from the Claude CLI's record of it`,
      );
      if (record.type === "text") {
        if (actual?.type !== "text" || actual.text.trim() !== (record.text ?? "").trim())
          return differs;
        continue;
      }
      if (
        actual?.type !== "tool_use" ||
        actual.id !== record.id ||
        actual.name !== toolNames(record.name ?? "")
      )
        return differs;
      const input = parsedInput(actual.json);
      if (Option.isNone(input))
        return Option.some(
          `the arguments of tool call ${actual.id} (${actual.name}) did not arrive as a JSON object`,
        );
      const recordedInput = canonicalJson(record.input ?? {});
      if (
        canonicalJson(input.value) !== recordedInput &&
        canonicalJson(input.value, true) !== recordedInput
      )
        return differs;
    }
    return Option.none();
  };

  return {
    onEvent,
    recordAssistantBlocks: (messageId, content) =>
      recorded.set(messageId, [...(recorded.get(messageId) ?? []), ...content]),
    streamMismatch,
    hasToolCall: () => callBlocks.some((index) => built[index]?.type === "tool_use"),
    finish,
    message: () => ({
      id: Option.getOrElse(id, () => fallbackId),
      type: "message",
      role: "assistant",
      model: modelId,
      content: built.map(contentBlock),
      stop_reason: finalStopReason(),
      stop_sequence: null,
      usage: usage(),
    }),
  };
}
