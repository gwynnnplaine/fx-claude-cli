/**
 * pi's assistant stream as the Messages API's reply: server-sent events, or
 * one message for a request without `stream`.
 *
 * Thinking is the one place pi's content and the API's differ. pi shows
 * thinking with text; the API also returns encrypted thinking (a signature
 * and no text) and redacted thinking, which the event bridge keeps only in
 * the message's signed-thinking metadata. The client must send every block
 * back unchanged for a later process to import it, so each one is emitted:
 * thinking with text as pi streams it, with its signature at its end, and
 * the others whole, before the block that follows them. Their place comes
 * from the order of the signed list, never from when the encoder sees them:
 * pi's `partial` is the live message, so a reader behind the bridge already
 * finds blocks there that come later.
 *
 * Pure.
 */

import type { AssistantMessage, AssistantMessageEvent, StopReason } from "@earendil-works/pi-ai";
import { isOverflowError } from "../overflow.ts";
import { readSignedThinking, type SignedThinking } from "../signed-thinking.ts";

type ContentBlock =
  | { readonly type: "text"; readonly text: string }
  | { readonly type: "thinking"; readonly thinking: string; readonly signature: string }
  | { readonly type: "redacted_thinking"; readonly data: string }
  | {
      readonly type: "tool_use";
      readonly id: string;
      readonly name: string;
      readonly input: unknown;
    };

type Delta =
  | { readonly type: "text_delta"; readonly text: string }
  | { readonly type: "thinking_delta"; readonly thinking: string }
  | { readonly type: "signature_delta"; readonly signature: string }
  | { readonly type: "input_json_delta"; readonly partial_json: string };

interface WireUsage {
  readonly input_tokens: number;
  readonly output_tokens: number;
  readonly cache_read_input_tokens: number;
  readonly cache_creation_input_tokens: number;
}

type WireStopReason = "end_turn" | "max_tokens" | "tool_use";

/** One Messages API error, with the HTTP status it is sent with before the stream starts. */
export interface MessagesError {
  readonly status: 400 | 500;
  readonly type: "invalid_request_error" | "api_error";
  readonly message: string;
}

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
        readonly usage: WireUsage;
      };
    }
  | {
      readonly type: "content_block_start";
      readonly index: number;
      readonly content_block: ContentBlock;
    }
  | { readonly type: "content_block_delta"; readonly index: number; readonly delta: Delta }
  | { readonly type: "content_block_stop"; readonly index: number }
  | {
      readonly type: "message_delta";
      readonly delta: { readonly stop_reason: WireStopReason; readonly stop_sequence: null };
      readonly usage: WireUsage;
    }
  | { readonly type: "message_stop" }
  | {
      readonly type: "error";
      readonly error: { readonly type: MessagesError["type"]; readonly message: string };
    };

/** The reply to a request without `stream`: the whole message. */
export interface MessagesReplyMessage {
  readonly id: string;
  readonly type: "message";
  readonly role: "assistant";
  readonly model: string;
  readonly content: ReadonlyArray<ContentBlock>;
  readonly stop_reason: WireStopReason;
  readonly stop_sequence: null;
  readonly usage: WireUsage;
}

const wireUsage = (usage: AssistantMessage["usage"]): WireUsage => ({
  input_tokens: usage.input,
  output_tokens: usage.output,
  cache_read_input_tokens: usage.cacheRead,
  cache_creation_input_tokens: usage.cacheWrite,
});

const wireStopReason = (reason: StopReason): WireStopReason =>
  reason === "length" ? "max_tokens" : reason === "toolUse" ? "tool_use" : "end_turn";

const messageId = (message: AssistantMessage, requestId: string): string =>
  message.responseId ?? `msg_${requestId}`;

/** A thinking block with text is streamed from pi's content; the rest only exist signed. */
const isStreamedThinking = (block: SignedThinking["blocks"][number]["block"]): boolean =>
  block.type === "thinking" && block.thinking.length > 0;

/**
 * The Messages API error for a failed pi message. A context overflow is the
 * API's own `prompt is too long` 400, so the client compacts and retries;
 * everything else is an `api_error`.
 */
export function messagesErrorOf(message: AssistantMessage): MessagesError {
  const text = message.errorMessage ?? "The Claude CLI ended the request without saying why.";
  return isOverflowError(text)
    ? { status: 400, type: "invalid_request_error", message: text }
    : { status: 500, type: "api_error", message: text };
}

/** The stateful translation of one pi stream into Messages API events. */
export interface MessagesStreamEncoder {
  /** The events to send for one pi event, in order; none for an aborted stream. */
  readonly encode: (event: AssistantMessageEvent) => ReadonlyArray<MessagesStreamEvent>;
}

/**
 * Start translating one pi stream.
 *
 * @param requestId - The HTTP request's id; the message id when the API gave none.
 */
export function createMessagesStreamEncoder(requestId: string): MessagesStreamEncoder {
  let nextIndex = 0;
  const indexOf = new Map<number, number>();
  /** Signed blocks sent whole, by their place in the message's signed list. */
  const sentSigned = new Set<number>();
  /** Thinking blocks with text that pi has started, and text and tool call blocks. */
  let thinkingStarted = 0;
  let visibleStarted = 0;

  const open = (contentIndex: number): number => {
    const index = nextIndex++;
    indexOf.set(contentIndex, index);
    return index;
  };

  /**
   * Send whole every encrypted or redacted block among the first `end` of
   * the message's signed list that has not been sent. The list is in the
   * order the API returned the blocks; `partial` may already hold blocks
   * that come after the event being encoded, so the caller bounds it.
   */
  const sendSignedBefore = (
    signed: SignedThinking["blocks"],
    end: number,
  ): MessagesStreamEvent[] => {
    const events: MessagesStreamEvent[] = [];
    for (const [position, { block }] of signed.slice(0, end).entries()) {
      if (sentSigned.has(position) || isStreamedThinking(block)) continue;
      sentSigned.add(position);
      const index = nextIndex++;
      if (block.type === "redacted_thinking")
        events.push({ type: "content_block_start", index, content_block: block });
      else {
        events.push({
          type: "content_block_start",
          index,
          content_block: { type: "thinking", thinking: "", signature: "" },
        });
        events.push({
          type: "content_block_delta",
          index,
          delta: { type: "signature_delta", signature: block.signature },
        });
      }
      events.push({ type: "content_block_stop", index });
    }
    return events;
  };

  const signedOf = (message: AssistantMessage) => readSignedThinking(message)?.blocks ?? [];

  /** What precedes the next thinking block with text: the signed blocks before its own entry. */
  const beforeThinking = (message: AssistantMessage): MessagesStreamEvent[] => {
    const signed = signedOf(message);
    const own = signed
      .map((entry, position) => ({ entry, position }))
      .filter(({ entry }) => isStreamedThinking(entry.block))[thinkingStarted]?.position;
    thinkingStarted += 1;
    return sendSignedBefore(signed, own ?? signed.length);
  };

  /** What precedes the next text or tool call block: the signed blocks placed before it. */
  const beforeVisible = (message: AssistantMessage): MessagesStreamEvent[] => {
    const signed = signedOf(message);
    const following = signed.findIndex((entry) => entry.at > visibleStarted);
    visibleStarted += 1;
    return sendSignedBefore(signed, following === -1 ? signed.length : following);
  };

  const encode = (event: AssistantMessageEvent): ReadonlyArray<MessagesStreamEvent> => {
    switch (event.type) {
      case "start":
        return [
          {
            type: "message_start",
            message: {
              id: messageId(event.partial, requestId),
              type: "message",
              role: "assistant",
              model: event.partial.model,
              content: [],
              stop_reason: null,
              stop_sequence: null,
              usage: wireUsage(event.partial.usage),
            },
          },
        ];
      case "text_start":
        return [
          ...beforeVisible(event.partial),
          {
            type: "content_block_start",
            index: open(event.contentIndex),
            content_block: { type: "text", text: "" },
          },
        ];
      case "thinking_start":
        return [
          ...beforeThinking(event.partial),
          {
            type: "content_block_start",
            index: open(event.contentIndex),
            content_block: { type: "thinking", thinking: "", signature: "" },
          },
        ];
      case "toolcall_start": {
        const block = event.partial.content[event.contentIndex];
        if (block?.type !== "toolCall") return [];
        return [
          ...beforeVisible(event.partial),
          {
            type: "content_block_start",
            index: open(event.contentIndex),
            content_block: { type: "tool_use", id: block.id, name: block.name, input: {} },
          },
        ];
      }
      case "text_delta":
      case "thinking_delta":
      case "toolcall_delta": {
        const index = indexOf.get(event.contentIndex);
        if (index === undefined) return [];
        const delta: Delta =
          event.type === "text_delta"
            ? { type: "text_delta", text: event.delta }
            : event.type === "thinking_delta"
              ? { type: "thinking_delta", thinking: event.delta }
              : { type: "input_json_delta", partial_json: event.delta };
        return [{ type: "content_block_delta", index, delta }];
      }
      case "thinking_end": {
        const index = indexOf.get(event.contentIndex);
        if (index === undefined) return [];
        const block = event.partial.content[event.contentIndex];
        const signature = block?.type === "thinking" ? (block.thinkingSignature ?? "") : "";
        return [
          ...(signature.length > 0
            ? [
                {
                  type: "content_block_delta",
                  index,
                  delta: { type: "signature_delta", signature },
                } satisfies MessagesStreamEvent,
              ]
            : []),
          { type: "content_block_stop", index },
        ];
      }
      case "text_end":
      case "toolcall_end": {
        const index = indexOf.get(event.contentIndex);
        return index === undefined ? [] : [{ type: "content_block_stop", index }];
      }
      case "done": {
        const signed = signedOf(event.message);
        return [
          ...sendSignedBefore(signed, signed.length),
          {
            type: "message_delta",
            delta: { stop_reason: wireStopReason(event.reason), stop_sequence: null },
            usage: wireUsage(event.message.usage),
          },
          { type: "message_stop" },
        ];
      }
      case "error": {
        if (event.reason === "aborted") return [];
        const error = messagesErrorOf(event.error);
        return [{ type: "error", error: { type: error.type, message: error.message } }];
      }
    }
  };

  return { encode };
}

/**
 * The whole reply for a request without `stream`: pi's text and tool calls
 * in order, with every signed thinking block at the position the bridge
 * recorded. Thinking without a signature cannot be sent back, so it is left out.
 */
export function messagesReplyMessage(
  message: AssistantMessage,
  requestId: string,
): MessagesReplyMessage {
  const signed = readSignedThinking(message)?.blocks ?? [];
  const content: ContentBlock[] = [];
  let visible = 0;
  const signedAt = (at: number) => {
    for (const entry of signed) if (entry.at === at) content.push(entry.block);
  };
  for (const block of message.content) {
    if (block.type === "thinking") continue;
    signedAt(visible);
    content.push(
      block.type === "text"
        ? { type: "text", text: block.text }
        : { type: "tool_use", id: block.id, name: block.name, input: block.arguments },
    );
    visible += 1;
  }
  signedAt(visible);
  return {
    id: messageId(message, requestId),
    type: "message",
    role: "assistant",
    model: message.model,
    content,
    stop_reason: wireStopReason(message.stopReason),
    stop_sequence: null,
    usage: wireUsage(message.usage),
  };
}
