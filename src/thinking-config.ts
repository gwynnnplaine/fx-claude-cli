/**
 * The thinking a request asks for, as Claude Code sends it to the model.
 *
 * Claude Code exposes two ways to set it, both verified on the wire through
 * a logging proxy on claude 2.1.283 and present since 2.1.263:
 *
 * - spawn flags: `--thinking disabled`, `--max-thinking-tokens N`,
 *   `--effort X`, `--thinking-display D` (all hidden from `--help`);
 * - control requests on a live process: `set_max_thinking_tokens` and
 *   `apply_flag_settings {effortLevel}`. Each applies from the next user turn.
 *
 * One flag set serves every model. Budget-thinking models (Haiku 4.5, Opus
 * 4.5, Sonnet 4.5) read `--max-thinking-tokens` and ignore the effort;
 * adaptive models read the effort and treat any positive budget as "on". So
 * nothing here needs to know which kind a model is.
 */

/** Effort levels the CLI accepts, for `--effort` and `effortLevel`. */
export type CliEffortLevel = "low" | "medium" | "high" | "xhigh" | "max";

/** What the API returns for a thinking block: a summary, or nothing. */
export type ThinkingDisplay = "summarized" | "omitted";

/**
 * The thinking a CLI process runs with: off, or a budget for budget models
 * and an effort for adaptive ones.
 */
export type CliThinking =
  | { readonly kind: "disabled" }
  | {
      readonly kind: "enabled";
      readonly budgetTokens: number;
      readonly effort: CliEffortLevel;
      readonly display: ThinkingDisplay;
    };

/**
 * The budget of each effort rung, for a request that names an effort and no
 * budget; `minimum` is the least the API accepts. `xhigh` and `max` take
 * `high`'s budget: they are efforts of adaptive models, which read no budget.
 */
export const THINKING_BUDGETS = {
  minimum: 1024,
  low: 2048,
  medium: 8192,
  high: 16384,
} as const;

/** CLI flags for a spawn that should start with `thinking`. */
export function thinkingSpawnArgs(thinking: CliThinking): string[] {
  switch (thinking.kind) {
    case "disabled":
      return ["--thinking", "disabled"];
    case "enabled":
      return [
        "--max-thinking-tokens",
        String(thinking.budgetTokens),
        "--effort",
        thinking.effort,
        "--thinking-display",
        thinking.display,
      ];
  }
}

/** True when both run the model the same way. */
export function sameThinking(a: CliThinking, b: CliThinking): boolean {
  if (a.kind !== b.kind) return false;
  if (a.kind !== "enabled" || b.kind !== "enabled") return true;
  return a.budgetTokens === b.budgetTokens && a.effort === b.effort && a.display === b.display;
}

/** The body of one control request (`request` in the CLI's envelope). */
export type ThinkingControl =
  | {
      subtype: "set_max_thinking_tokens";
      max_thinking_tokens: number;
      thinking_display?: ThinkingDisplay;
    }
  | {
      subtype: "apply_flag_settings";
      settings: { effortLevel: CliEffortLevel };
    };

/**
 * Control requests that move a live process from `applied` to `desired`, in
 * order.
 *
 * `max_thinking_tokens` is always sent as a number: on 2.1.263 an omitted
 * value resets the budget to the spawn default, on 2.1.283 it leaves it as
 * is. The display rides on every re-enable because a process spawned with
 * thinking disabled has no display of its own to fall back to.
 */
export function thinkingControls(applied: CliThinking, desired: CliThinking): ThinkingControl[] {
  if (sameThinking(applied, desired)) return [];
  if (desired.kind === "disabled") {
    return [{ subtype: "set_max_thinking_tokens", max_thinking_tokens: 0 }];
  }
  const controls: ThinkingControl[] = [];
  const wasEnabled = applied.kind === "enabled";
  if (
    !wasEnabled ||
    applied.budgetTokens !== desired.budgetTokens ||
    applied.display !== desired.display
  ) {
    controls.push({
      subtype: "set_max_thinking_tokens",
      max_thinking_tokens: desired.budgetTokens,
      thinking_display: desired.display,
    });
  }
  if (!wasEnabled || applied.effort !== desired.effort) {
    controls.push({
      subtype: "apply_flag_settings",
      settings: { effortLevel: desired.effort },
    });
  }
  return controls;
}
