import { describe, expect, it } from "vite-plus/test";
import { Result } from "effect";
import { decodeMessagesCall, type MessagesCall } from "../src/http/messages-request";
import { replayableSignedThinking } from "../src/signed-thinking";
import type { AssistantMessage } from "@earendil-works/pi-ai";

const MODEL = "claude-haiku-4-5";
const SYSTEM = "You are fx.";
const READ_FILE = {
  name: "read_file",
  description: "Read a file.",
  input_schema: { type: "object", properties: { path: { type: "string" } }, required: ["path"] },
};
const ASK = { role: "user", content: [{ type: "text", text: "list files here" }] };
const TOOL_TURN = {
  role: "assistant",
  content: [
    { type: "thinking", thinking: "I should look around.", signature: "SIG_PLAIN" },
    { type: "tool_use", id: "toolu_01", name: "read_file", input: { path: "." } },
  ],
};
const RESULT_TURN = {
  role: "user",
  content: [{ type: "tool_result", tool_use_id: "toolu_01", content: "a.txt", is_error: true }],
};

/** fx's request after one tool call, as recorded from fx 0.0.20. */
const fxToolRoundTrip = {
  model: MODEL,
  max_tokens: 16000,
  stream: true,
  system: SYSTEM,
  messages: [ASK, TOOL_TURN, RESULT_TURN],
  tools: [READ_FILE],
};

const decoded = (body: unknown): MessagesCall => {
  const call = decodeMessagesCall(body);
  if (Result.isFailure(call)) throw new Error(call.failure.message);
  return call.success;
};

const failure = (body: unknown): string => {
  const call = decodeMessagesCall(body);
  if (Result.isSuccess(call)) throw new Error("expected the request to be refused");
  return call.failure.message;
};

describe("decodeMessagesCall", () => {
  it("turns fx's tool round trip into pi's user, assistant and tool result messages", () => {
    const call = decoded(fxToolRoundTrip);

    expect(call.modelId).toBe(MODEL);
    expect(call.reply).toBe("events");
    expect(call.context.systemPrompt).toBe(SYSTEM);
    expect(call.context.tools).toEqual([
      { name: "read_file", description: "Read a file.", parameters: READ_FILE.input_schema },
    ]);
    expect(call.context.messages.map((message) => message.role)).toEqual([
      "user",
      "assistant",
      "toolResult",
    ]);
    expect(call.context.messages[2]).toMatchObject({
      toolCallId: "toolu_01",
      toolName: "read_file",
      content: [{ type: "text", text: "a.txt" }],
      isError: true,
    });
  });

  it("gives the provider back the signed thinking of an assistant turn, replayable to its model", () => {
    const assistant = decoded(fxToolRoundTrip).context.messages[1] as AssistantMessage;

    expect(assistant.content).toEqual([
      { type: "thinking", thinking: "I should look around.", thinkingSignature: "SIG_PLAIN" },
      { type: "toolCall", id: "toolu_01", name: "read_file", arguments: { path: "." } },
    ]);
    expect(replayableSignedThinking(assistant, MODEL)?.blocks).toEqual([
      {
        at: 0,
        block: { type: "thinking", thinking: "I should look around.", signature: "SIG_PLAIN" },
      },
    ]);
    expect(replayableSignedThinking(assistant, "claude-opus-5-5")).toBeUndefined();
  });

  it("keeps encrypted and redacted thinking out of pi's content and in the signed blocks, in place", () => {
    const body = {
      ...fxToolRoundTrip,
      messages: [
        ASK,
        {
          role: "assistant",
          content: [
            { type: "text", text: "Looking." },
            { type: "thinking", thinking: "", signature: "SIG_ENCRYPTED" },
            { type: "redacted_thinking", data: "REDACTED" },
            { type: "tool_use", id: "toolu_01", name: "read_file", input: { path: "." } },
          ],
        },
        RESULT_TURN,
      ],
    };
    const assistant = decoded(body).context.messages[1] as AssistantMessage;

    expect(assistant.content.map((block) => block.type)).toEqual(["text", "toolCall"]);
    expect(replayableSignedThinking(assistant, MODEL)?.blocks).toEqual([
      { at: 1, block: { type: "thinking", thinking: "", signature: "SIG_ENCRYPTED" } },
      { at: 1, block: { type: "redacted_thinking", data: "REDACTED" } },
    ]);
  });

  it("keys every request of one conversation to one session, and another conversation to another", () => {
    const first = decoded({ ...fxToolRoundTrip, messages: [ASK] }).sessionId;
    const later = decoded(fxToolRoundTrip).sessionId;
    const other = decoded({
      ...fxToolRoundTrip,
      messages: [{ role: "user", content: "something else" }],
    }).sessionId;

    expect(later).toBe(first);
    expect(other).not.toBe(first);
  });

  it.each([
    [{ output_config: { effort: "xhigh" } }, "xhigh"],
    [
      { output_config: { effort: "low" }, thinking: { type: "enabled", budget_tokens: 16384 } },
      "low",
    ],
    [{ thinking: { type: "enabled", budget_tokens: 8192 } }, "medium"],
    [{ thinking: { type: "enabled", budget_tokens: 50000 } }, "high"],
    [{ thinking: { type: "enabled", budget_tokens: 1024 } }, "minimal"],
    [{ thinking: { type: "adaptive" } }, "high"],
    [{ thinking: { type: "disabled" } }, undefined],
    [{}, undefined],
  ])("reads the thinking level from %j as %s", (fields, level) => {
    expect(decoded({ ...fxToolRoundTrip, ...fields }).reasoning).toBe(level);
  });

  it("answers a request without stream with one message", () => {
    expect(decoded({ ...fxToolRoundTrip, stream: false }).reply).toBe("message");
    expect(decoded({ ...fxToolRoundTrip, stream: undefined }).reply).toBe("message");
  });

  it("refuses a tool result that answers no earlier tool call, naming its id", () => {
    expect(failure({ ...fxToolRoundTrip, messages: [ASK, RESULT_TURN] })).toContain("toolu_01");
  });

  it("refuses a body that is not a Messages API request, and an empty conversation", () => {
    expect(failure({ model: MODEL })).toContain("not a Messages API request");
    expect(failure({ ...fxToolRoundTrip, messages: [] })).toContain("messages is empty");
  });
});
