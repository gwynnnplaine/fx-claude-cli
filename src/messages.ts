/**
 * The Anthropic Messages API, as far as this server serves it: the request a
 * client sends, decoded once into `MessagesCall`, and the content blocks the
 * rest of the server works in.
 *
 * The Messages API is the domain. A conversation's blocks go to the CLI as
 * the client sent them (thinking with its signature included) and come back
 * as the API streamed them, so nothing is translated twice.
 *
 * The API is stateless, so what a session needs comes from the request: the
 * pool's conversation key is a hash of what stays fixed for one
 * conversation, the system prompt and the first message.
 *
 * Pure.
 */

import { createHash } from "node:crypto";
import { Result, Schema } from "effect";
import { type CliEffortLevel, type CliThinking, THINKING_BUDGETS } from "./thinking-config.ts";

const TextBlock = Schema.Struct({ type: Schema.Literal("text"), text: Schema.String });

const ImageBlock = Schema.Struct({
  type: Schema.Literal("image"),
  source: Schema.Union([
    Schema.Struct({
      type: Schema.Literal("base64"),
      media_type: Schema.String,
      data: Schema.String,
    }),
    Schema.Struct({ type: Schema.Literal("url"), url: Schema.String }),
  ]),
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
  signature: Schema.String,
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

const EffortLevel = Schema.Literals(["low", "medium", "high", "xhigh", "max"]);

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
      Schema.Struct({
        type: Schema.Literal("enabled"),
        budget_tokens: Schema.Number,
        display: Schema.optional(Schema.Literals(["summarized", "omitted"])),
      }),
      Schema.Struct({
        type: Schema.Literal("adaptive"),
        display: Schema.optional(Schema.Literals(["summarized", "omitted"])),
      }),
      Schema.Struct({ type: Schema.Literal("disabled") }),
    ]),
  ),
  output_config: Schema.optional(Schema.Struct({ effort: Schema.optional(EffortLevel) })),
});

type MessagesRequestBody = typeof MessagesRequestBody.Type;

export type TextBlock = typeof TextBlock.Type;
export type ImageBlock = typeof ImageBlock.Type;
export type ToolResultBlock = typeof ToolResultBlock.Type;
export type ThinkingBlock = typeof ThinkingBlock.Type;
export type RedactedThinkingBlock = typeof RedactedThinkingBlock.Type;
export type ToolUseBlock = typeof ToolUseBlock.Type;

/** A block of a user message. */
export type UserBlock = TextBlock | ImageBlock | ToolResultBlock;
/** A block of an assistant message, thinking with its signature included. */
export type AssistantBlock = TextBlock | ThinkingBlock | RedactedThinkingBlock | ToolUseBlock;

/** One message of a conversation; a string content is read as one text block. */
export type Message =
  | { readonly role: "user"; readonly content: ReadonlyArray<UserBlock> }
  | { readonly role: "assistant"; readonly content: ReadonlyArray<AssistantBlock> };

/** A tool the client offers, with its JSON Schema as it came. */
export interface ToolDefinition {
  readonly name: string;
  readonly description: string;
  readonly inputSchema: Readonly<Record<string, unknown>>;
}

/** One Messages API request, as the episode that serves it needs it. */
export interface MessagesCall {
  /** The model id the client asked for, passed to the CLI as it is. */
  readonly modelId: string;
  readonly system: string;
  /** The conversation; the last message is the user's. */
  readonly messages: ReadonlyArray<Message>;
  readonly tools: ReadonlyArray<ToolDefinition>;
  readonly thinking: CliThinking;
  /** The pool's key: equal for every request of one conversation. */
  readonly conversation: string;
  /** How the client wants the reply: server-sent events, or one JSON message. */
  readonly reply: "events" | "message";
}

/** Why a request could not be served; the server answers 400 with the message. */
export interface InvalidMessagesRequest {
  readonly _tag: "InvalidMessagesRequest";
  readonly message: string;
}

const invalid = (message: string): InvalidMessagesRequest => ({
  _tag: "InvalidMessagesRequest",
  message,
});

const decodeBody = Schema.decodeUnknownResult(MessagesRequestBody);

/** The effort a budget reaches on the ladder the budgets are cut from. */
const effortForBudget = (budget: number): CliEffortLevel => {
  if (budget >= THINKING_BUDGETS.high) return "high";
  if (budget >= THINKING_BUDGETS.medium) return "medium";
  return "low";
};

/**
 * The thinking a request asks for. A budget runs budget models and its rung
 * on the effort ladder runs adaptive ones; `output_config.effort` names the
 * effort outright, and on its own turns thinking on at that rung's budget.
 * No thinking field and no effort is the API's default: no thinking.
 */
const thinkingOf = (body: MessagesRequestBody): CliThinking => {
  const effort = body.output_config?.effort;
  const thinking = body.thinking;
  if (thinking?.type === "disabled") return { kind: "disabled" };
  if (thinking === undefined && effort === undefined) return { kind: "disabled" };
  const display = thinking?.display;
  const budgetTokens =
    thinking?.type === "enabled"
      ? Math.max(THINKING_BUDGETS.minimum, Math.floor(thinking.budget_tokens))
      : THINKING_BUDGETS[
          effort === undefined || effort === "xhigh" || effort === "max" ? "high" : effort
        ];
  return {
    kind: "enabled",
    budgetTokens,
    effort: effort ?? (thinking?.type === "enabled" ? effortForBudget(budgetTokens) : "high"),
    display: display ?? "summarized",
  };
};

const systemOf = (system: MessagesRequestBody["system"]): string =>
  system === undefined
    ? ""
    : typeof system === "string"
      ? system
      : system.map((block) => block.text).join("\n\n");

const conversationOf = (system: string, first: MessagesRequestBody["messages"][number]): string =>
  `conversation-${createHash("sha256")
    .update(JSON.stringify([system, first]))
    .digest("hex")
    .slice(0, 32)}`;

const messageOf = (turn: MessagesRequestBody["messages"][number]): Message =>
  turn.role === "user"
    ? {
        role: "user",
        content:
          typeof turn.content === "string" ? [{ type: "text", text: turn.content }] : turn.content,
      }
    : {
        role: "assistant",
        content:
          typeof turn.content === "string" ? [{ type: "text", text: turn.content }] : turn.content,
      };

/** The first `tool_result` that answers no `tool_use` of the assistant message before it. */
const unansweredResult = (messages: ReadonlyArray<Message>): string | undefined => {
  let called = new Set<string>();
  for (const message of messages) {
    if (message.role === "assistant") {
      called = new Set(
        message.content.flatMap((block) => (block.type === "tool_use" ? [block.id] : [])),
      );
      continue;
    }
    for (const block of message.content)
      if (block.type === "tool_result" && !called.has(block.tool_use_id)) return block.tool_use_id;
  }
  return undefined;
};

/**
 * Decode a Messages API request body.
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
  const first = request.messages[0];
  if (first === undefined)
    return Result.fail(invalid("messages is empty. Send at least one user message."));
  const messages = request.messages.map(messageOf);
  if (messages.at(-1)?.role !== "user")
    return Result.fail(
      invalid(
        "The last message is the assistant's. Prefilling an assistant message is not supported; end with a user message.",
      ),
    );
  const stray = unansweredResult(messages);
  if (stray !== undefined)
    return Result.fail(
      invalid(
        `tool_result ${stray} answers no tool_use of the assistant message before it. Send the assistant message with that tool_use before its result.`,
      ),
    );
  const system = systemOf(request.system);
  return Result.succeed({
    modelId: request.model,
    system,
    messages,
    tools: (request.tools ?? []).map((tool) => ({
      name: tool.name,
      description: tool.description ?? "",
      inputSchema: tool.input_schema,
    })),
    thinking: thinkingOf(request),
    conversation: conversationOf(system, first),
    reply: request.stream === true ? "events" : "message",
  });
}
