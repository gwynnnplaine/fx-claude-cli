import { describe, expect, it } from "vite-plus/test";
import { Result } from "effect";
import {
  type AssistantMessage,
  type AssistantMessageEvent,
  createAssistantMessageEventStream,
} from "@earendil-works/pi-ai";
import { piModel, builtinProviderModels } from "../src/account-models";
import type { ClaudeApiEvent } from "../src/cli-protocol";
import { createEventBridge } from "../src/event-bridge";
import { decodeMessagesCall } from "../src/http/messages-request";
import {
  createMessagesStreamEncoder,
  type MessagesStreamEvent,
  messagesErrorOf,
  messagesReplyMessage,
} from "../src/http/messages-reply";
import { readSignedThinking, replayableSignedThinking } from "../src/signed-thinking";
import { endStreamWithDone, endStreamWithError } from "../src/terminal-event";
import { claudeToolName, createToolNameMap } from "../src/tool-mapping";
import { catalogueModel } from "./model-fixtures";

const MODEL = piModel(builtinProviderModels([catalogueModel("claude-haiku-4-5")])[0]);
const REQUEST_ID = "req_test";
const PLAIN_SIGNATURE = "SIG_PLAIN";
const ENCRYPTED_SIGNATURE = "SIG_ENCRYPTED";

/** Every event of an ended pi stream, as a consumer reads them. */
const eventsOf = async (stream: AsyncIterable<AssistantMessageEvent>) => {
  const events: AssistantMessageEvent[] = [];
  for await (const event of stream) events.push(event);
  return events;
};

/**
 * One API message as the CLI streams it: plaintext thinking, encrypted
 * thinking, text, then a call of pi's `read_file`.
 */
const cliToolTurn: ClaudeApiEvent[] = [
  { type: "message_start", message: { id: "msg_api", usage: { input_tokens: 7 } } },
  { type: "content_block_start", index: 0, content_block: { type: "thinking" } },
  { type: "content_block_delta", index: 0, delta: { type: "thinking_delta", thinking: "Plan." } },
  {
    type: "content_block_delta",
    index: 0,
    delta: { type: "signature_delta", signature: PLAIN_SIGNATURE },
  },
  { type: "content_block_stop", index: 0 },
  { type: "content_block_start", index: 1, content_block: { type: "thinking" } },
  {
    type: "content_block_delta",
    index: 1,
    delta: { type: "signature_delta", signature: ENCRYPTED_SIGNATURE },
  },
  { type: "content_block_stop", index: 1 },
  { type: "content_block_start", index: 2, content_block: { type: "text", text: "" } },
  { type: "content_block_delta", index: 2, delta: { type: "text_delta", text: "Reading." } },
  { type: "content_block_stop", index: 2 },
  {
    type: "content_block_start",
    index: 3,
    content_block: { type: "tool_use", id: "toolu_01", name: claudeToolName("read_file") },
  },
  {
    type: "content_block_delta",
    index: 3,
    delta: { type: "input_json_delta", partial_json: '{"path":"a.txt"}' },
  },
  { type: "content_block_stop", index: 3 },
  { type: "message_delta", delta: { stop_reason: "tool_use" }, usage: { output_tokens: 9 } },
  { type: "message_stop" },
];

/** The provider's pi events for `cli`, ended as the runtime ends a tool-use episode. */
const piEventsFor = (cli: ReadonlyArray<ClaudeApiEvent>) => {
  const stream = createAssistantMessageEventStream();
  const bridge = createEventBridge(stream, MODEL, createToolNameMap(["read_file"]));
  for (const event of cli) bridge.handleEvent(event);
  endStreamWithDone(stream, bridge.getOutput(), "toolUse");
  return eventsOf(stream);
};

/** The pi events of a call that fails with `errorMessage` before the model starts. */
const failedEvents = (reason: "error" | "aborted", errorMessage: string) => {
  const stream = createAssistantMessageEventStream();
  endStreamWithError(stream, createEventBridge(stream, MODEL).getOutput(), reason, errorMessage);
  return eventsOf(stream);
};

const encodeAll = (events: ReadonlyArray<AssistantMessageEvent>): MessagesStreamEvent[] => {
  const encoder = createMessagesStreamEncoder(REQUEST_ID);
  return events.flatMap((event) => encoder.encode(event));
};

/** The assistant turn a Messages API client builds from the events, as fx does. */
const clientAssistantTurn = (wire: ReadonlyArray<MessagesStreamEvent>) => {
  const blocks: Array<Record<string, unknown>> = [];
  const json: string[] = [];
  for (const event of wire) {
    if (event.type === "content_block_start") {
      blocks[event.index] = { ...event.content_block };
      json[event.index] = "";
    }
    if (event.type === "content_block_delta") {
      const block = blocks[event.index];
      const delta = event.delta;
      if (delta.type === "text_delta") block.text = `${block.text as string}${delta.text}`;
      if (delta.type === "thinking_delta")
        block.thinking = `${block.thinking as string}${delta.thinking}`;
      if (delta.type === "signature_delta")
        block.signature = `${block.signature as string}${delta.signature}`;
      if (delta.type === "input_json_delta") json[event.index] += delta.partial_json;
    }
    if (event.type === "content_block_stop" && blocks[event.index].type === "tool_use")
      blocks[event.index].input = JSON.parse(json[event.index]);
  }
  return { role: "assistant", content: blocks };
};

describe("createMessagesStreamEncoder", async () => {
  const piEvents = await piEventsFor(cliToolTurn);
  const wire = encodeAll(piEvents);

  it("streams a tool turn as the Messages API does, every thinking block in its place", () => {
    expect(wire.map((event) => event.type)).toEqual([
      "message_start",
      "content_block_start", // thinking with text
      "content_block_delta",
      "content_block_delta", // its signature
      "content_block_stop",
      "content_block_start", // encrypted thinking, whole
      "content_block_delta",
      "content_block_stop",
      "content_block_start", // text
      "content_block_delta",
      "content_block_stop",
      "content_block_start", // tool_use
      "content_block_delta",
      "content_block_stop",
      "message_delta",
      "message_stop",
    ]);
    expect(clientAssistantTurn(wire).content).toEqual([
      { type: "thinking", thinking: "Plan.", signature: PLAIN_SIGNATURE },
      { type: "thinking", thinking: "", signature: ENCRYPTED_SIGNATURE },
      { type: "text", text: "Reading." },
      { type: "tool_use", id: "toolu_01", name: "read_file", input: { path: "a.txt" } },
    ]);
    expect(wire.at(-2)).toMatchObject({
      type: "message_delta",
      delta: { stop_reason: "tool_use" },
      usage: { output_tokens: 9 },
    });
  });

  it("sends the same events when the reader keeps up with the bridge as when it lags", async () => {
    const stream = createAssistantMessageEventStream();
    const bridge = createEventBridge(stream, MODEL, createToolNameMap(["read_file"]));
    const encoder = createMessagesStreamEncoder(REQUEST_ID);
    const live: MessagesStreamEvent[] = [];
    const reading = (async () => {
      for await (const event of stream) live.push(...encoder.encode(event));
    })();
    for (const event of cliToolTurn) {
      bridge.handleEvent(event);
      await new Promise((resolve) => setImmediate(resolve));
    }
    endStreamWithDone(stream, bridge.getOutput(), "toolUse");
    await reading;

    expect(live.slice(1)).toEqual(wire.slice(1));
  });

  it("round-trips the signed thinking: the next request gives the provider what the bridge stored", () => {
    const stored = readSignedThinking((piEvents.at(-1) as { message: AssistantMessage }).message);
    const nextRequest = {
      model: MODEL.id,
      max_tokens: 1000,
      messages: [
        { role: "user", content: "read a.txt" },
        clientAssistantTurn(wire),
        {
          role: "user",
          content: [{ type: "tool_result", tool_use_id: "toolu_01", content: "hi" }],
        },
      ],
    };
    const call = decodeMessagesCall(nextRequest);
    if (Result.isFailure(call)) throw new Error(call.failure.message);
    const assistant = call.success.context.messages[1] as AssistantMessage;

    expect(stored?.blocks).toHaveLength(2);
    expect(replayableSignedThinking(assistant, MODEL.id)).toEqual(stored);
  });

  it("answers a request without stream with the same blocks in one message", () => {
    const done = piEvents.at(-1) as { message: AssistantMessage };

    expect(messagesReplyMessage(done.message, REQUEST_ID)).toMatchObject({
      id: "msg_api",
      stop_reason: "tool_use",
      content: clientAssistantTurn(wire).content,
    });
  });

  it("sends a context overflow as the API's 400, so the client compacts", async () => {
    const events = await failedEvents(
      "error",
      "prompt is too long: 210000 tokens > 200000 maximum",
    );

    const error = events[0] as { error: AssistantMessage };
    expect(messagesErrorOf(error.error)).toMatchObject({
      status: 400,
      type: "invalid_request_error",
    });
    expect(encodeAll(events)).toEqual([
      {
        type: "error",
        error: {
          type: "invalid_request_error",
          message: "prompt is too long: 210000 tokens > 200000 maximum",
        },
      },
    ]);
  });

  it("sends nothing for an aborted call: the client has gone", async () => {
    expect(encodeAll(await failedEvents("aborted", "Request aborted"))).toEqual([]);
  });
});
