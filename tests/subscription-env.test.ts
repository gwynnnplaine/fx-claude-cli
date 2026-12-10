import { describe, expect, it } from "vite-plus/test";
import {
  claudeCommand,
  claudeConfigEnvironment,
  claudeInstallationKey,
} from "../src/subscription-env";

describe("the Claude Code installation", () => {
  it("is claude on PATH with its own config by default", () => {
    expect(claudeCommand({})).toBe("claude");
    expect(claudeConfigEnvironment({})).toEqual({});
    expect(claudeInstallationKey({})).toBeUndefined();
    expect(claudeCommand({ FX_CLAUDE_CLI_COMMAND: "  " })).toBe("claude");
  });

  it("follows FX_CLAUDE_CLI_COMMAND and FX_CLAUDE_CLI_CONFIG_DIR", () => {
    const env = { FX_CLAUDE_CLI_COMMAND: "/opt/claude", FX_CLAUDE_CLI_CONFIG_DIR: "/cfg" };
    expect(claudeCommand(env)).toBe("/opt/claude");
    expect(claudeConfigEnvironment(env)).toEqual({ CLAUDE_CONFIG_DIR: "/cfg" });
    expect(claudeInstallationKey(env)).toBeDefined();
  });
});
