import { Result } from "effect";
import { describe, expect, it } from "vite-plus/test";
import { decodeMessagesCall, type MessagesCall } from "../src/messages";

const request = (overrides: Readonly<Record<string, unknown>> = {}): Record<string, unknown> => ({
  model: "claude-haiku-4-5",
  max_tokens: 16000,
  system: "You are a coding agent.",
  messages: [{ role: "user", content: "hello" }],
  ...overrides,
});

const decoded = (body: unknown): MessagesCall => {
  const result = decodeMessagesCall(body);
  if (Result.isFailure(result)) throw new Error(result.failure.message);
  return result.success;
};

const refusal = (body: unknown): string => {
  const result = decodeMessagesCall(body);
  if (Result.isSuccess(result)) throw new Error("expected the request to be refused");
  return result.failure.message;
};

describe("decodeMessagesCall", () => {
  it("reads string content as one text block and keeps the model id as sent", () => {
    const call = decoded(request());
    expect(call.modelId).toBe("claude-haiku-4-5");
    expect(call.system).toBe("You are a coding agent.");
    expect(call.messages).toEqual([{ role: "user", content: [{ type: "text", text: "hello" }] }]);
    expect(call.tools).toEqual([]);
  });

  it("joins a system given as text blocks", () => {
    const call = decoded(
      request({
        system: [
          { type: "text", text: "first" },
          { type: "text", text: "second" },
        ],
      }),
    );
    expect(call.system).toBe("first\n\nsecond");
  });

  it("replies as events only when the client asks for a stream", () => {
    expect(decoded(request({ stream: true })).reply).toBe("events");
    expect(decoded(request({ stream: false })).reply).toBe("message");
    expect(decoded(request()).reply).toBe("message");
  });

  it("keeps a tool's schema as it came and defaults its description", () => {
    const schema = { type: "object", properties: { path: { type: "string" } } };
    const call = decoded(request({ tools: [{ name: "read", input_schema: schema }] }));
    expect(call.tools).toEqual([{ name: "read", description: "", inputSchema: schema }]);
  });

  it("gives every request of one conversation the same key, and another conversation another", () => {
    const first = decoded(request());
    const later = decoded(
      request({
        messages: [
          { role: "user", content: "hello" },
          { role: "assistant", content: "hi" },
          { role: "user", content: "and then?" },
        ],
      }),
    );
    expect(later.conversation).toBe(first.conversation);
    expect(first.conversation).toMatch(/^conversation-[0-9a-f]{32}$/);
    expect(decoded(request({ system: "Another agent." })).conversation).not.toBe(
      first.conversation,
    );
    expect(
      decoded(request({ messages: [{ role: "user", content: "bye" }] })).conversation,
    ).not.toBe(first.conversation);
  });

  it("refuses a body that is not a Messages API request", () => {
    expect(refusal({ model: "claude-haiku-4-5" })).toMatch(/not a Messages API request/);
    expect(refusal("hello")).toMatch(/not a Messages API request/);
  });

  it("refuses an empty conversation", () => {
    expect(refusal(request({ messages: [] }))).toMatch(/messages is empty/);
  });

  it("refuses an assistant prefill", () => {
    expect(
      refusal(
        request({
          messages: [
            { role: "user", content: "hello" },
            { role: "assistant", content: "Sure," },
          ],
        }),
      ),
    ).toMatch(/Prefilling an assistant message is not supported/);
  });

  it("refuses a tool result that answers no call of the assistant message before it", () => {
    expect(
      refusal(
        request({
          messages: [
            { role: "user", content: "hello" },
            {
              role: "assistant",
              content: [{ type: "tool_use", id: "toolu_a", name: "read", input: {} }],
            },
            {
              role: "user",
              content: [{ type: "tool_result", tool_use_id: "toolu_b", content: "x" }],
            },
          ],
        }),
      ),
    ).toMatch(/tool_result toolu_b answers no tool_use/);
  });
});

describe("the thinking a request asks for", () => {
  it("is off when the request names neither thinking nor effort", () => {
    expect(decoded(request()).thinking).toEqual({ kind: "disabled" });
  });

  it("is off when thinking is disabled, whatever the effort", () => {
    expect(
      decoded(request({ thinking: { type: "disabled" }, output_config: { effort: "high" } }))
        .thinking,
    ).toEqual({ kind: "disabled" });
  });

  it("runs a budget at its rung of the effort ladder", () => {
    expect(
      decoded(request({ thinking: { type: "enabled", budget_tokens: 8192 } })).thinking,
    ).toEqual({ kind: "enabled", budgetTokens: 8192, effort: "medium", display: "summarized" });
    expect(
      decoded(request({ thinking: { type: "enabled", budget_tokens: 3000 } })).thinking,
    ).toMatchObject({ budgetTokens: 3000, effort: "low" });
    expect(
      decoded(request({ thinking: { type: "enabled", budget_tokens: 32000 } })).thinking,
    ).toMatchObject({ budgetTokens: 32000, effort: "high" });
  });

  it("raises a budget under the API's minimum to it", () => {
    expect(
      decoded(request({ thinking: { type: "enabled", budget_tokens: 100 } })).thinking,
    ).toMatchObject({ budgetTokens: 1024 });
  });

  it("turns on at an effort's budget when only the effort is named", () => {
    expect(decoded(request({ output_config: { effort: "low" } })).thinking).toEqual({
      kind: "enabled",
      budgetTokens: 2048,
      effort: "low",
      display: "summarized",
    });
    expect(decoded(request({ output_config: { effort: "max" } })).thinking).toMatchObject({
      budgetTokens: 16384,
      effort: "max",
    });
  });

  it("runs adaptive thinking at high unless an effort is named, with the display asked for", () => {
    expect(
      decoded(request({ thinking: { type: "adaptive", display: "omitted" } })).thinking,
    ).toEqual({ kind: "enabled", budgetTokens: 16384, effort: "high", display: "omitted" });
    expect(
      decoded(request({ thinking: { type: "adaptive" }, output_config: { effort: "medium" } }))
        .thinking,
    ).toMatchObject({ budgetTokens: 8192, effort: "medium" });
  });
});
