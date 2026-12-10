import { describe, expect, it } from "vite-plus/test";
import {
  type CliEffortLevel,
  type CliThinking,
  type ThinkingDisplay,
  sameThinking,
  thinkingControls,
  thinkingSpawnArgs,
} from "../src/thinking-config";

const enabled = (
  budgetTokens: number,
  effort: CliEffortLevel,
  display: ThinkingDisplay = "summarized",
): CliThinking => ({ kind: "enabled", budgetTokens, effort, display });
const disabled: CliThinking = { kind: "disabled" };

describe("thinkingSpawnArgs", () => {
  it("spells each kind with the CLI's flags", () => {
    expect(thinkingSpawnArgs(disabled)).toEqual(["--thinking", "disabled"]);
    expect(thinkingSpawnArgs(enabled(8192, "medium"))).toEqual([
      "--max-thinking-tokens",
      "8192",
      "--effort",
      "medium",
      "--thinking-display",
      "summarized",
    ]);
  });
});

describe("thinkingControls", () => {
  const setBudget = (n: number, display: ThinkingDisplay = "summarized") => ({
    subtype: "set_max_thinking_tokens",
    max_thinking_tokens: n,
    thinking_display: display,
  });
  const setEffort = (effortLevel: CliEffortLevel) => ({
    subtype: "apply_flag_settings",
    settings: { effortLevel },
  });

  it("sends nothing when the thinking is unchanged", () => {
    expect(thinkingControls(enabled(8192, "medium"), enabled(8192, "medium"))).toEqual([]);
    expect(thinkingControls(disabled, disabled)).toEqual([]);
    expect(sameThinking(disabled, disabled)).toBe(true);
  });

  it("turns thinking off with an explicit zero budget", () => {
    expect(thinkingControls(enabled(8192, "medium"), disabled)).toEqual([
      { subtype: "set_max_thinking_tokens", max_thinking_tokens: 0 },
    ]);
  });

  it("changes only what differs between two enabled settings", () => {
    expect(thinkingControls(enabled(8192, "medium"), enabled(16384, "high"))).toEqual([
      setBudget(16384),
      setEffort("high"),
    ]);
    expect(thinkingControls(enabled(16384, "high"), enabled(16384, "xhigh"))).toEqual([
      setEffort("xhigh"),
    ]);
    expect(thinkingControls(enabled(8192, "medium"), enabled(8192, "medium", "omitted"))).toEqual([
      setBudget(8192, "omitted"),
    ]);
  });

  it("re-enables with budget and display first, then effort", () => {
    expect(thinkingControls(disabled, enabled(2048, "low"))).toEqual([
      setBudget(2048),
      setEffort("low"),
    ]);
  });
});
