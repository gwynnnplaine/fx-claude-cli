import { Option } from "effect";
import { describe, expect, it } from "vite-plus/test";
import { MCP_MAX_RESULT_SIZE_CHARS } from "../src/cli-tool-result";
import {
  type LaunchSignature,
  type ParkedProcessFacts,
  checkpointOf,
  decideEpisodeMode,
  deltaOf,
  historyHash,
  replayFrames,
  toolResultsOf,
} from "../src/conversation";
import type { Message, ToolResultBlock } from "../src/messages";

const signature: LaunchSignature = { model: "claude-haiku-4-5", prompt: "You are an agent." };

const user = (text: string): Message => ({ role: "user", content: [{ type: "text", text }] });
const assistant = (text: string): Message => ({
  role: "assistant",
  content: [{ type: "text", text }],
});
const toolCall = (id: string, name = "read"): Message => ({
  role: "assistant",
  content: [
    { type: "thinking", thinking: "look first", signature: "sig" },
    { type: "tool_use", id, name, input: { path: "a.ts" } },
  ],
});
const toolResult = (id: string, content = "file body"): ToolResultBlock => ({
  type: "tool_result",
  tool_use_id: id,
  content,
});
const results = (...blocks: ReadonlyArray<ToolResultBlock>): Message => ({
  role: "user",
  content: blocks,
});

const parked = (
  acknowledged: ReadonlyArray<Message>,
  turn: ParkedProcessFacts["turn"] = "ended",
): Option.Option<ParkedProcessFacts> =>
  Option.some({ signature, acknowledged: Option.some(checkpointOf(acknowledged)), turn });

describe("decideEpisodeMode", () => {
  const first = [user("hello"), assistant("hi")];

  it("spawns when no process is parked", () => {
    expect(decideEpisodeMode(Option.none(), { signature, messages: [user("hello")] })).toEqual({
      mode: "spawn",
      reason: "noParked",
    });
  });

  it("spawns when the process runs another model or prompt", () => {
    expect(
      decideEpisodeMode(parked(first), {
        signature: { ...signature, model: "claude-opus-5" },
        messages: [...first, user("more")],
      }),
    ).toEqual({ mode: "spawn", reason: "signature.model" });
    expect(
      decideEpisodeMode(parked(first), {
        signature: { ...signature, prompt: "Another." },
        messages: [...first, user("more")],
      }),
    ).toEqual({ mode: "spawn", reason: "signature.prompt" });
  });

  it("continues on the parked process with the user's new message", () => {
    expect(
      decideEpisodeMode(parked(first), { signature, messages: [...first, user("more")] }),
    ).toEqual({ mode: "turn", content: [{ type: "text", text: "more" }] });
  });

  it("ignores thinking and empty text when matching the history", () => {
    const echoed: Message = {
      role: "assistant",
      content: [
        { type: "thinking", thinking: "other summary", signature: "other" },
        { type: "text", text: "" },
        { type: "text", text: "hi" },
      ],
    };
    expect(
      decideEpisodeMode(parked(first), { signature, messages: [user("hello"), echoed, user("x")] }),
    ).toMatchObject({ mode: "turn" });
  });

  it("spawns when the history is not the one the process acknowledged", () => {
    expect(
      decideEpisodeMode(parked(first), {
        signature,
        messages: [user("hello"), assistant("edited"), user("more")],
      }),
    ).toEqual({ mode: "spawn", reason: "history" });
    expect(decideEpisodeMode(parked(first), { signature, messages: [user("hello")] })).toEqual({
      mode: "spawn",
      reason: "history",
    });
    expect(
      decideEpisodeMode(Option.some({ signature, acknowledged: Option.none(), turn: "ended" }), {
        signature,
        messages: [...first, user("more")],
      }),
    ).toEqual({ mode: "spawn", reason: "history" });
  });

  it("spawns when a turn adds tool results the process never asked for", () => {
    expect(
      decideEpisodeMode(parked(first), {
        signature,
        messages: [...first, results(toolResult("toolu_x"))],
      }),
    ).toEqual({ mode: "spawn", reason: "delta" });
  });

  it("hands the results to a process blocked on exactly those calls", () => {
    const held = [user("read it"), toolCall("toolu_a")];
    const answer = toolResult("toolu_a");
    expect(
      decideEpisodeMode(parked(held, "awaitsTheseResults"), {
        signature,
        messages: [...held, results(answer)],
      }),
    ).toEqual({ mode: "handoff", results: [answer] });
  });

  it("spawns when a held call is answered with something else", () => {
    const held = [user("read it"), toolCall("toolu_a")];
    expect(
      decideEpisodeMode(parked(held, "awaitsOtherResults"), {
        signature,
        messages: [...held, results(toolResult("toolu_a"))],
      }),
    ).toEqual({ mode: "spawn", reason: "handoffMismatch" });
    expect(
      decideEpisodeMode(parked(held, "awaitsTheseResults"), {
        signature,
        messages: [
          ...held,
          { role: "user", content: [toolResult("toolu_a"), { type: "text", text: "also" }] },
        ],
      }),
    ).toEqual({ mode: "spawn", reason: "handoffMismatch" });
  });

  it("spawns when the CLI would shorten a held call's result", () => {
    const held = [user("read it"), toolCall("toolu_a")];
    expect(
      decideEpisodeMode(parked(held, "awaitsTheseResults"), {
        signature,
        messages: [
          ...held,
          results(toolResult("toolu_a", "x".repeat(MCP_MAX_RESULT_SIZE_CHARS + 1))),
        ],
      }),
    ).toEqual({ mode: "spawn", reason: "toolResultSize" });
  });
});

describe("replayFrames", () => {
  it("names tool calls as the model sees them and keeps thinking as it came", () => {
    const frames = replayFrames([
      user("read it"),
      toolCall("toolu_a"),
      results(toolResult("toolu_a")),
    ]);
    expect(frames.map((frame) => frame.kind)).toEqual(["user", "assistant", "user"]);
    expect(frames[1]?.content).toEqual([
      { type: "thinking", thinking: "look first", signature: "sig" },
      { type: "tool_use", id: "toolu_a", name: "mcp__custom-tools__read", input: { path: "a.ts" } },
    ]);
    expect(frames[2]?.content).toMatchObject([{ type: "tool_result", tool_use_id: "toolu_a" }]);
  });

  it("merges consecutive user messages and drops empty text", () => {
    const frames = replayFrames([user("one"), user(""), user("two")]);
    expect(frames).toEqual([
      {
        kind: "user",
        content: [
          { type: "text", text: "one" },
          { type: "text", text: "two" },
        ],
      },
    ]);
  });

  it("drops an assistant message with nothing the model said", () => {
    expect(replayFrames([user("hi"), assistant(""), user("again")])).toEqual([
      {
        kind: "user",
        content: [
          { type: "text", text: "hi" },
          { type: "text", text: "again" },
        ],
      },
    ]);
  });
});

describe("deltaOf and toolResultsOf", () => {
  it("take what the request adds after the last assistant message", () => {
    const answer = toolResult("toolu_a");
    const messages = [user("read it"), toolCall("toolu_a"), results(answer), user("thanks")];
    expect(deltaOf(messages)).toEqual([results(answer), user("thanks")]);
    expect(toolResultsOf(deltaOf(messages))).toEqual([answer]);
    expect(deltaOf([user("only")])).toEqual([user("only")]);
  });
});

describe("historyHash", () => {
  it("does not depend on key order", () => {
    const reordered: Message = {
      role: "assistant",
      content: [{ input: { path: "a.ts" }, name: "read", id: "toolu_a", type: "tool_use" }],
    };
    const original: Message = {
      role: "assistant",
      content: [{ type: "tool_use", id: "toolu_a", name: "read", input: { path: "a.ts" } }],
    };
    expect(historyHash([reordered])).toBe(historyHash([original]));
  });
});
