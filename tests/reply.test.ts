import { Option } from "effect";
import { describe, expect, it } from "vite-plus/test";
import type { ClaudeApiEvent } from "../src/cli-protocol";
import { createReply } from "../src/reply";
import { claudeToolName, createToolNameMap } from "../src/tool-mapping";

const MY_TOOL = claudeToolName("my.tool");

const MODEL = "claude-haiku-4-5";
const FALLBACK_ID = "msg_fallback";
const reply = () => createReply(MODEL, createToolNameMap(["read", "my.tool"]), FALLBACK_ID);

const messageStart = (id: string, input = 10): ClaudeApiEvent => ({
  type: "message_start",
  message: {
    id,
    usage: {
      input_tokens: input,
      output_tokens: 1,
      cache_read_input_tokens: 100,
      cache_creation_input_tokens: 5,
    },
  },
});
const blockStart = (index: number, block: NonNullable<ClaudeApiEvent["content_block"]>) => ({
  type: "content_block_start",
  index,
  content_block: block,
});
const delta = (index: number, value: NonNullable<ClaudeApiEvent["delta"]>): ClaudeApiEvent => ({
  type: "content_block_delta",
  index,
  delta: value,
});
const blockStop = (index: number): ClaudeApiEvent => ({ type: "content_block_stop", index });
const messageDelta = (stopReason: string, output: number): ClaudeApiEvent => ({
  type: "message_delta",
  delta: { stop_reason: stopReason },
  usage: { output_tokens: output },
});

/** One API call: thinking, text, then a call of the client's `my.tool`. */
const toolCallStream: ReadonlyArray<ClaudeApiEvent> = [
  messageStart("msg_api_1"),
  blockStart(0, { type: "thinking" }),
  delta(0, { type: "thinking_delta", thinking: "plan" }),
  delta(0, { type: "signature_delta", signature: "sig" }),
  blockStop(0),
  blockStart(1, { type: "text", text: "" }),
  delta(1, { type: "text_delta", text: "Reading." }),
  blockStop(1),
  blockStart(2, { type: "tool_use", id: "toolu_a", name: MY_TOOL }),
  delta(2, { type: "input_json_delta", partial_json: '{"path":' }),
  delta(2, { type: "input_json_delta", partial_json: '"a.ts"}' }),
  blockStop(2),
  messageDelta("tool_use", 42),
];

describe("createReply", () => {
  it("relays the API's events under the client's tool names, and builds the same message", () => {
    const built = reply();
    const events = toolCallStream.flatMap(built.onEvent);
    expect(events[0]).toMatchObject({
      type: "message_start",
      message: { id: "msg_api_1", model: MODEL, usage: { input_tokens: 10 } },
    });
    expect(events).toContainEqual({
      type: "content_block_start",
      index: 2,
      content_block: { type: "tool_use", id: "toolu_a", name: "my.tool", input: {} },
    });
    expect(built.hasToolCall()).toBe(true);
    expect(built.finish().slice(-2)).toEqual([
      {
        type: "message_delta",
        delta: { stop_reason: "tool_use", stop_sequence: null },
        usage: {
          input_tokens: 10,
          output_tokens: 42,
          cache_read_input_tokens: 100,
          cache_creation_input_tokens: 5,
        },
      },
      { type: "message_stop" },
    ]);
    expect(built.message()).toMatchObject({
      id: "msg_api_1",
      stop_reason: "tool_use",
      content: [
        { type: "thinking", thinking: "plan", signature: "sig" },
        { type: "text", text: "Reading." },
        { type: "tool_use", id: "toolu_a", name: "my.tool", input: { path: "a.ts" } },
      ],
    });
  });

  it("sums the output of every API call of a turn and keeps the first message id", () => {
    const built = reply();
    built.onEvent(messageStart("msg_api_1"));
    built.onEvent(messageDelta("end_turn", 7));
    expect(built.onEvent(messageStart("msg_api_2", 20))).toEqual([]);
    built.onEvent(messageDelta("end_turn", 3));
    expect(built.message()).toMatchObject({
      id: "msg_api_1",
      usage: { input_tokens: 20, output_tokens: 10 },
    });
  });

  it("keeps the CLI's own tools from the client", () => {
    const built = reply();
    const events = [
      messageStart("msg_api_1"),
      blockStart(0, { type: "tool_use", id: "toolu_t", name: "ToolSearch" }),
      delta(0, { type: "input_json_delta", partial_json: "{}" }),
      blockStop(0),
      messageDelta("tool_use", 1),
    ].flatMap(built.onEvent);
    expect(events.map((event) => event.type)).toEqual(["message_start"]);
    expect(built.hasToolCall()).toBe(false);
    expect(built.message().stop_reason).toBe("end_turn");
  });

  it("opens and closes a whole message when the CLI streamed nothing", () => {
    const built = reply();
    expect(built.finish().map((event) => event.type)).toEqual([
      "message_start",
      "message_delta",
      "message_stop",
    ]);
    expect(built.message()).toMatchObject({
      id: FALLBACK_ID,
      content: [],
      stop_reason: "end_turn",
    });
  });

  it("closes a block the stream left open", () => {
    const built = reply();
    built.onEvent(messageStart("msg_api_1"));
    built.onEvent(blockStart(0, { type: "text" }));
    expect(built.finish()[0]).toEqual({ type: "content_block_stop", index: 0 });
  });

  it("passes an unknown stop reason on as end_turn and a refusal as it is", () => {
    const unknown = reply();
    unknown.onEvent(messageDelta("novel_reason", 1));
    expect(unknown.message().stop_reason).toBe("end_turn");
    const refused = reply();
    refused.onEvent(messageDelta("refusal", 1));
    expect(refused.message().stop_reason).toBe("refusal");
  });

  describe("streamMismatch", () => {
    const streamed = () => {
      const built = reply();
      toolCallStream.forEach(built.onEvent);
      return built;
    };

    it("is none when the stream matches the CLI's record", () => {
      const built = streamed();
      built.recordAssistantBlocks("msg_api_1", [
        { type: "thinking" },
        { type: "text", text: "Reading." },
      ]);
      built.recordAssistantBlocks("msg_api_1", [
        {
          type: "tool_use",
          id: "toolu_a",
          name: MY_TOOL,
          input: { path: "a.ts" },
        },
      ]);
      expect(built.streamMismatch()).toEqual(Option.none());
    });

    it("names a block the stream lost", () => {
      const built = streamed();
      built.recordAssistantBlocks("msg_api_1", [
        { type: "text", text: "Reading." },
        { type: "tool_use", id: "toolu_a", name: MY_TOOL, input: {} },
        { type: "text", text: "and more" },
      ]);
      expect(Option.getOrThrow(built.streamMismatch())).toMatch(/carried 2 of the 3 blocks/);
    });

    it("names a block whose text or arguments differ", () => {
      const text = streamed();
      text.recordAssistantBlocks("msg_api_1", [{ type: "text", text: "Writing." }]);
      expect(Option.getOrThrow(text.streamMismatch())).toMatch(/block 1 \(text\)/);
      const input = streamed();
      input.recordAssistantBlocks("msg_api_1", [
        { type: "text", text: "Reading." },
        {
          type: "tool_use",
          id: "toolu_a",
          name: MY_TOOL,
          input: { path: "b.ts" },
        },
      ]);
      expect(Option.getOrThrow(input.streamMismatch())).toMatch(/block 2 \(tool_use\)/);
    });

    it("matches arguments the CLI recorded with their unicode escapes decoded", () => {
      const built = reply();
      [
        messageStart("msg_api_1"),
        blockStart(0, { type: "tool_use", id: "toolu_a", name: "mcp__custom-tools__read" }),
        delta(0, { type: "input_json_delta", partial_json: '{"path":"caf\\\\u00e9"}' }),
        blockStop(0),
      ].forEach(built.onEvent);
      built.recordAssistantBlocks("msg_api_1", [
        {
          type: "tool_use",
          id: "toolu_a",
          name: "mcp__custom-tools__read",
          input: { path: "café" },
        },
      ]);
      expect(built.streamMismatch()).toEqual(Option.none());
    });

    it("names arguments that are not a JSON object", () => {
      const built = reply();
      [
        messageStart("msg_api_1"),
        blockStart(0, { type: "tool_use", id: "toolu_a", name: "mcp__custom-tools__read" }),
        delta(0, { type: "input_json_delta", partial_json: "[1" }),
        blockStop(0),
      ].forEach(built.onEvent);
      built.recordAssistantBlocks("msg_api_1", [
        { type: "tool_use", id: "toolu_a", name: "mcp__custom-tools__read", input: {} },
      ]);
      expect(Option.getOrThrow(built.streamMismatch())).toMatch(/did not arrive as a JSON object/);
    });
  });
});
