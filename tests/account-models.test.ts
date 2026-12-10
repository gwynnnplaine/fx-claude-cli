import { Option } from "effect";
import { describe, expect, it } from "vite-plus/test";
import { type CliAccountModel, accountModels } from "../src/account-models";
import { accountModelsFromLine, initializeRequestLine, probeEnvironment } from "../src/model-probe";

/** The shape Claude Code 2.1.292 answers `initialize` with. */
const account: CliAccountModel[] = [
  {
    value: "default",
    resolvedModel: "claude-opus-5-5",
    displayName: "Default (recommended)",
    supportsEffort: true,
  },
  { value: "opus", resolvedModel: "claude-opus-5-5", displayName: "Opus" },
  { value: "haiku", resolvedModel: "claude-haiku-4-5-20251001", displayName: "Haiku" },
  { value: "claude-sonnet-5", resolvedModel: "claude-sonnet-5", displayName: "Sonnet 5" },
];

describe("accountModels", () => {
  it("resolves aliases to model ids, once each, in the CLI's order", () => {
    expect(accountModels(account)).toEqual([
      { id: "claude-opus-5-5", displayName: "claude-opus-5-5" },
      { id: "claude-haiku-4-5-20251001", displayName: "claude-haiku-4-5-20251001" },
      { id: "claude-sonnet-5", displayName: "Sonnet 5" },
    ]);
  });

  it("drops Claude Code's context-window marker", () => {
    expect(
      accountModels([
        { value: "claude-fable-5-1[1m]", resolvedModel: "claude-fable-5-1" },
        { value: "claude-fable-5[1m]", displayName: "Fable 5" },
      ]),
    ).toEqual([
      { id: "claude-fable-5-1", displayName: "claude-fable-5-1" },
      { id: "claude-fable-5", displayName: "Fable 5" },
    ]);
  });

  it("ignores an alias the CLI did not resolve", () => {
    expect(accountModels([{ value: "opus" }, { value: "default" }])).toEqual([]);
  });
});

describe("the model probe's protocol", () => {
  it("asks with one initialize control request", () => {
    expect(JSON.parse(initializeRequestLine())).toEqual({
      type: "control_request",
      request_id: "pcc-models",
      request: { subtype: "initialize" },
    });
    expect(initializeRequestLine().endsWith("\n")).toBe(true);
  });

  it("reads the models from the matching response", () => {
    const line = JSON.stringify({
      type: "control_response",
      response: {
        subtype: "success",
        request_id: "pcc-models",
        response: {
          account: { subscriptionType: "Claude Max" },
          models: [
            {
              value: "default",
              resolvedModel: "claude-opus-5-5",
              displayName: "Default (recommended)",
              supportsEffort: true,
              supportedEffortLevels: ["low", "high"],
            },
          ],
        },
      },
    });
    expect(Option.getOrThrow(accountModelsFromLine(line))).toEqual([
      {
        value: "default",
        resolvedModel: "claude-opus-5-5",
        displayName: "Default (recommended)",
        supportsEffort: true,
      },
    ]);
  });

  it("ignores every other line", () => {
    const other = (response: object) => JSON.stringify({ type: "control_response", response });
    expect(Option.isNone(accountModelsFromLine("not json"))).toBe(true);
    expect(Option.isNone(accountModelsFromLine('{"type":"system","subtype":"init"}'))).toBe(true);
    expect(
      Option.isNone(
        accountModelsFromLine(other({ subtype: "success", request_id: "someone-else" })),
      ),
    ).toBe(true);
  });

  it("reads a refusal or a response without models as no models", () => {
    const refused = JSON.stringify({
      type: "control_response",
      response: { subtype: "error", request_id: "pcc-models", error: "no" },
    });
    const bare = JSON.stringify({
      type: "control_response",
      response: { subtype: "success", request_id: "pcc-models", response: {} },
    });
    expect(Option.getOrThrow(accountModelsFromLine(refused))).toEqual([]);
    expect(Option.getOrThrow(accountModelsFromLine(bare))).toEqual([]);
  });

  it("keeps the subscription login and leaves feature flags on", () => {
    const env = probeEnvironment();
    for (const name of ["ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN", "ANTHROPIC_BASE_URL"]) {
      expect(name in env).toBe(true);
      expect(env[name]).toBeUndefined();
    }
    expect("CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC" in env).toBe(false);
  });
});
