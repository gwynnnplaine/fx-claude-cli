/**
 * An Anthropic Messages API request, decoded into the pi model call the
 * provider serves.
 *
 * The HTTP host (`src/http/messages-server.ts`) gives a client that speaks
 * the Messages API, such as fx, the same episodes pi gets. The request is
 * decoded once, here, into pi's `Context` and the call's settings; nothing
 * past this module sees the wire format.
 *
 * The Messages API is stateless, so everything the provider keeps on pi's
 * messages comes back in the request instead:
 *
 * - Signed thinking: the client returns each thinking block with its
 *   signature, as the encoder sent it. The blocks are stored on the decoded
 *   assistant message the way the event bridge stores them, so a fresh
 *   process can import them.
 * - The session: the request names none, so the pool's session key is a
 *   hash of what stays fixed for one conversation, the system prompt and the
 *   first message.
 *
 * Pure.
 */

import { createHash } from "node:crypto";
import type {
  AssistantMessage,
  Context,
  ImageContent,
  Message,
  TextContent,
  ThinkingLevel,
  Tool,
  ToolCall,
  ToolResultMessage,
  UserMessage,
} from "@earendil-works/pi-ai";
import { Result, Schema } from "effect";
import { PROVIDER_ID } from "../account-models.ts";
import {
  assistantContentFingerprint,
  type AssistantMessageWithMetadata,
  type SignedThinking,
  type SignedThinkingBlock,
  writeSignedThinking,
} from "../signed-thinking.ts";
import { PI_THINKING_BUDGETS } from "../thinking-config.ts";

const TextBlock = Schema.Struct({ type: Schema.Literal("text"), text: Schema.String });

const ImageBlock = Schema.Struct({
  type: Schema.Literal("image"),
  source: Schema.Struct({
    type: Schema.Literal("base64"),
    media_type: Schema.String,
    data: Schema.String,
  }),
});

const ToolResultBlock = Schema.Struct({
  type: Schema.Literal("tool_result"),
  tool_use_id: Schema.String,
  content: Schema.optional(
    Schema.Union([Schema.String, Schema.Array(Schema.Union([TextBlock, ImageBlock]))]),
  ),
  is_error: Schema.optional(Schema.Boolean),
});

const ThinkingBlock = Schema.Struct({
  type: Schema.Literal("thinking"),
  thinking: Schema.String,
  signature: Schema.optional(Schema.String),
});

const RedactedThinkingBlock = Schema.Struct({
  type: Schema.Literal("redacted_thinking"),
  data: Schema.String,
});

const ToolUseBlock = Schema.Struct({
  type: Schema.Literal("tool_use"),
  id: Schema.String,
  name: Schema.String,
  input: Schema.Record(Schema.String, Schema.Unknown),
});

const UserTurn = Schema.Struct({
  role: Schema.Literal("user"),
  content: Schema.Union([
    Schema.String,
    Schema.Array(Schema.Union([TextBlock, ImageBlock, ToolResultBlock])),
  ]),
});

const AssistantTurn = Schema.Struct({
  role: Schema.Literal("assistant"),
  content: Schema.Union([
    Schema.String,
    Schema.Array(Schema.Union([TextBlock, ThinkingBlock, RedactedThinkingBlock, ToolUseBlock])),
  ]),
});

const ThinkingLevelName = Schema.Literals(["minimal", "low", "medium", "high", "xhigh"]);

const MessagesRequestBody = Schema.Struct({
  model: Schema.String,
  /** Required by the API, and not used: the CLI sets the output limit of its own requests. */
  max_tokens: Schema.Number,
  stream: Schema.optional(Schema.Boolean),
  system: Schema.optional(Schema.Union([Schema.String, Schema.Array(TextBlock)])),
  messages: Schema.Array(Schema.Union([UserTurn, AssistantTurn])),
  tools: Schema.optional(
    Schema.Array(
      Schema.Struct({
        name: Schema.String,
        description: Schema.optional(Schema.String),
        input_schema: Schema.Record(Schema.String, Schema.Unknown),
      }),
    ),
  ),
  thinking: Schema.optional(
    Schema.Union([
      Schema.Struct({ type: Schema.Literal("enabled"), budget_tokens: Schema.Number }),
      Schema.Struct({ type: Schema.Literal("adaptive") }),
      Schema.Struct({ type: Schema.Literal("disabled") }),
    ]),
  ),
  /** pi's thinking level by name; how a client's effort setting reaches the CLI. */
  output_config: Schema.optional(Schema.Struct({ effort: Schema.optional(ThinkingLevelName) })),
});

type MessagesRequestBody = typeof MessagesRequestBody.Type;
type AssistantBlock = Exclude<(typeof AssistantTurn.Type)["content"], string>[number];
type UserBlock = Exclude<(typeof UserTurn.Type)["content"], string>[number];

const decodeBody = Schema.decodeUnknownResult(MessagesRequestBody);

/** One Messages API request as the pi model call that serves it. */
export interface MessagesCall {
  /** The model id the client asked for; the host resolves it in the catalogue. */
  readonly modelId: string;
  readonly context: Context;
  /** pi's thinking level for the call; `undefined` is pi's `off`. */
  readonly reasoning: ThinkingLevel | undefined;
  /** The pool's session key; equal for every request of one conversation. */
  readonly sessionId: string;
  /** How the client wants the reply: server-sent events, or one JSON message. */
  readonly reply: "events" | "message";
}

/** Why a request could not be served; the host answers 400 with the message. */
export interface InvalidMessagesRequest {
  readonly _tag: "InvalidMessagesRequest";
  readonly message: string;
}

const invalid = (message: string): InvalidMessagesRequest => ({
  _tag: "InvalidMessagesRequest",
  message,
});

/** The level whose budget the client's budget reaches; `high` past the ladder. */
const levelForBudget = (budget: number): ThinkingLevel => {
  if (budget >= PI_THINKING_BUDGETS.high) return "high";
  if (budget >= PI_THINKING_BUDGETS.medium) return "medium";
  if (budget >= PI_THINKING_BUDGETS.low) return "low";
  return "minimal";
};

/**
 * The call's thinking level: `output_config.effort` names it; otherwise an
 * enabled budget maps onto pi's budget ladder and adaptive thinking is
 * `high`, the API's default effort.
 */
const reasoningOf = (body: MessagesRequestBody): ThinkingLevel | undefined => {
  if (body.output_config?.effort !== undefined) return body.output_config.effort;
  switch (body.thinking?.type) {
    case "enabled":
      return levelForBudget(body.thinking.budget_tokens);
    case "adaptive":
      return "high";
    case "disabled":
    case undefined:
      return undefined;
  }
};

const systemPromptOf = (system: MessagesRequestBody["system"]): string =>
  system === undefined
    ? ""
    : typeof system === "string"
      ? system
      : system.map((block) => block.text).join("\n\n");

const sessionIdOf = (body: MessagesRequestBody): string =>
  `http-${createHash("sha256")
    .update(JSON.stringify([systemPromptOf(body.system), body.messages[0] ?? null]))
    .digest("hex")
    .slice(0, 32)}`;

const textOrImage = (
  block: typeof TextBlock.Type | typeof ImageBlock.Type,
): TextContent | ImageContent =>
  block.type === "text"
    ? { type: "text", text: block.text }
    : { type: "image", data: block.source.data, mimeType: block.source.media_type };

const toolResultContent = (
  content: (typeof ToolResultBlock.Type)["content"],
): Array<TextContent | ImageContent> =>
  content === undefined
    ? []
    : typeof content === "string"
      ? [{ type: "text", text: content }]
      : content.map(textOrImage);

/**
 * One user turn as pi's messages: a tool result per `tool_result` block, then
 * the turn's text and images as one user message. A result names its tool
 * by the `tool_use` it answers.
 */
const userMessages = (
  content: string | ReadonlyArray<UserBlock>,
  toolNames: ReadonlyMap<string, string>,
): Result.Result<Message[], InvalidMessagesRequest> => {
  if (typeof content === "string")
    return Result.succeed([{ role: "user", content, timestamp: 0 } satisfies UserMessage]);
  const messages: Message[] = [];
  const rest: Array<TextContent | ImageContent> = [];
  for (const block of content) {
    if (block.type !== "tool_result") {
      rest.push(textOrImage(block));
      continue;
    }
    const toolName = toolNames.get(block.tool_use_id);
    if (toolName === undefined)
      return Result.fail(
        invalid(
          `tool_result ${block.tool_use_id} answers no tool_use of an earlier assistant message. Send the assistant message with that tool_use before its result.`,
        ),
      );
    messages.push({
      role: "toolResult",
      toolCallId: block.tool_use_id,
      toolName,
      content: toolResultContent(block.content),
      isError: block.is_error === true,
      timestamp: 0,
    } satisfies ToolResultMessage);
  }
  if (rest.length > 0) messages.push({ role: "user", content: rest, timestamp: 0 });
  return Result.succeed(messages);
};

/**
 * One assistant turn as pi's message, with its signed thinking stored as the
 * event bridge stores it: each block at the count of text and tool call
 * blocks before it. Encrypted thinking (a signature and no text) and
 * redacted thinking have no place in pi's content and are kept only there.
 */
const assistantMessage = (
  content: string | ReadonlyArray<AssistantBlock>,
  modelId: string,
): AssistantMessage => {
  const blocks: AssistantMessage["content"] =
    typeof content === "string" ? [{ type: "text", text: content }] : [];
  const signed: Array<SignedThinking["blocks"][number]> = [];
  let visible = 0;
  for (const block of typeof content === "string" ? [] : content) {
    switch (block.type) {
      case "text":
        blocks.push({ type: "text", text: block.text });
        visible += 1;
        break;
      case "tool_use":
        blocks.push({
          type: "toolCall",
          id: block.id,
          name: block.name,
          // SAFETY: the body came from JSON.parse, so every value in it is JSON.
          arguments: block.input as ToolCall["arguments"],
        });
        visible += 1;
        break;
      case "thinking": {
        if (block.thinking.length > 0)
          blocks.push({
            type: "thinking",
            thinking: block.thinking,
            thinkingSignature: block.signature ?? "",
          });
        if (block.signature !== undefined && block.signature.length > 0) {
          const raw: SignedThinkingBlock = {
            type: "thinking",
            thinking: block.thinking,
            signature: block.signature,
          };
          signed.push({ at: visible, block: raw });
        }
        break;
      }
      case "redacted_thinking":
        signed.push({ at: visible, block: { type: "redacted_thinking", data: block.data } });
        break;
    }
  }
  const message: AssistantMessageWithMetadata = {
    role: "assistant",
    content: blocks,
    api: PROVIDER_ID,
    provider: PROVIDER_ID,
    model: modelId,
    usage: {
      input: 0,
      output: 0,
      cacheRead: 0,
      cacheWrite: 0,
      totalTokens: 0,
      cost: { input: 0, output: 0, cacheRead: 0, cacheWrite: 0, total: 0 },
    },
    stopReason: blocks.some((block) => block.type === "toolCall") ? "toolUse" : "stop",
    timestamp: 0,
  };
  writeSignedThinking(
    message,
    signed.length === 0
      ? undefined
      : { model: modelId, fingerprint: assistantContentFingerprint(blocks), blocks: signed },
  );
  return message;
};

const toolOf = (tool: NonNullable<MessagesRequestBody["tools"]>[number]): Tool => ({
  name: tool.name,
  description: tool.description ?? "",
  // SAFETY: a JSON Schema object, which is what pi's TypeBox schemas are on the wire;
  // the provider only hands it to the CLI's tools/list as it came.
  parameters: tool.input_schema,
});

/**
 * Decode a Messages API request body into the pi model call that serves it.
 *
 * @param body - The request body as JSON parsed it; unknown input.
 * @returns The call, or why the request cannot be served, worded for the client.
 */
export function decodeMessagesCall(
  body: unknown,
): Result.Result<MessagesCall, InvalidMessagesRequest> {
  const decoded = decodeBody(body);
  if (Result.isFailure(decoded))
    return Result.fail(
      invalid(`The request is not a Messages API request: ${decoded.failure.message}`),
    );
  const request = decoded.success;
  if (request.messages.length === 0)
    return Result.fail(invalid("messages is empty. Send at least one user message."));

  const toolNames = new Map<string, string>();
  const messages: Message[] = [];
  for (const turn of request.messages) {
    if (turn.role === "assistant") {
      const message = assistantMessage(turn.content, request.model);
      for (const block of message.content)
        if (block.type === "toolCall") toolNames.set(block.id, block.name);
      messages.push(message);
      continue;
    }
    const decodedTurn = userMessages(turn.content, toolNames);
    if (Result.isFailure(decodedTurn)) return Result.fail(decodedTurn.failure);
    messages.push(...decodedTurn.success);
  }

  return Result.succeed({
    modelId: request.model,
    context: {
      systemPrompt: systemPromptOf(request.system),
      messages,
      tools: (request.tools ?? []).map(toolOf),
    },
    reasoning: reasoningOf(request),
    sessionId: sessionIdOf(request),
    reply: request.stream === true ? "events" : "message",
  });
}
