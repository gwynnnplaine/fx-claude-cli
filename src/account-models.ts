/**
 * The models the Claude account offers, as `GET /v1/models` lists them.
 *
 * Claude Code reports the account's models in the response to an
 * `initialize` control request (`models[]`: a picker value, the id it
 * resolves to and a display name); `src/model-probe.ts` asks for it.
 *
 * Pure.
 */

/** One entry of `models[]` in the CLI's `initialize` response. */
export interface CliAccountModel {
  /** What the CLI's picker passes to `--model`: an alias or a model id. */
  readonly value: string;
  /** The model id the value resolves to for this account. */
  readonly resolvedModel?: string | undefined;
  readonly displayName?: string | undefined;
  readonly supportsEffort?: boolean | undefined;
  readonly supportsAdaptiveThinking?: boolean | undefined;
}

/** Claude Code's context-window marker on a model id: `claude-fable-5-1[1m]`. */
const CONTEXT_MARKER = /\[([^\]]*)\]$/;

const withoutContextMarker = (id: string): string => id.replace(CONTEXT_MARKER, "");

/** The model id one picker entry stands for, or undefined for a bare alias. */
function accountModelId(model: CliAccountModel): string | undefined {
  const id = withoutContextMarker(model.resolvedModel ?? model.value).trim();
  return id.startsWith("claude-") ? id : undefined;
}

/** The distinct model ids the account offers, in the CLI's order. */
function accountModelIds(account: ReadonlyArray<CliAccountModel>): string[] {
  const ids = new Set<string>();
  for (const model of account) {
    const id = accountModelId(model);
    if (id !== undefined) ids.add(id);
  }
  return [...ids];
}

/** One model of the account, as the Models API lists it. */
export interface AccountModel {
  readonly id: string;
  readonly displayName: string;
}

/** The account's models, one per model id, in the CLI's order. */
export function accountModels(
  account: ReadonlyArray<CliAccountModel>,
): ReadonlyArray<AccountModel> {
  return accountModelIds(account).map((id) => {
    const entry = account.find((model) => accountModelId(model) === id);
    const isAlias = entry === undefined || withoutContextMarker(entry.value) !== id;
    return { id, displayName: isAlias || entry.displayName === undefined ? id : entry.displayName };
  });
}
