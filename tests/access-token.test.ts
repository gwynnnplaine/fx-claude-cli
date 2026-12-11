import { mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { accessTokenPath, isAuthorized, loadAccessToken } from "../src/access-token";
import { afterEach, beforeEach, describe, expect, it } from "vite-plus/test";

const TOKEN = "a".repeat(64);

describe("accessTokenPath", () => {
  it("lives under XDG_STATE_HOME when it is set", () => {
    expect(accessTokenPath({ XDG_STATE_HOME: "/state" })).toBe("/state/fx-claude-cli/access-token");
  });

  it("falls back to ~/.local/state when XDG_STATE_HOME is unset or empty", () => {
    expect(accessTokenPath({ XDG_STATE_HOME: "" })).toMatch(
      /\/\.local\/state\/fx-claude-cli\/access-token$/,
    );
  });
});

describe("loadAccessToken", () => {
  let directory = "";
  beforeEach(() => {
    directory = mkdtempSync(path.join(tmpdir(), "fx-claude-token-"));
  });
  afterEach(() => rmSync(directory, { recursive: true, force: true }));

  it("creates an owner-only token in an owner-only directory on first use", () => {
    const file = path.join(directory, "state", "access-token");
    const token = loadAccessToken(file);
    expect(token).toMatch(/^[0-9a-f]{64}$/);
    expect(statSync(file).mode & 0o777).toBe(0o600);
    expect(statSync(path.dirname(file)).mode & 0o777).toBe(0o700);
  });

  it("returns the same token on every later load", () => {
    const file = path.join(directory, "access-token");
    expect(loadAccessToken(file)).toBe(loadAccessToken(file));
  });

  it("keeps a token that is already there", () => {
    const file = path.join(directory, "access-token");
    writeFileSync(file, `${TOKEN}\n`);
    expect(loadAccessToken(file)).toBe(TOKEN);
    expect(readFileSync(file, "utf8")).toBe(`${TOKEN}\n`);
  });
});

describe("isAuthorized", () => {
  it("accepts the bearer token", () => {
    expect(isAuthorized(`Bearer ${TOKEN}`, TOKEN)).toBe(true);
  });

  it.each([
    ["no header", undefined],
    ["an empty header", ""],
    ["another token", `Bearer ${"b".repeat(64)}`],
    ["the token without the scheme", TOKEN],
    ["a prefix of the token", `Bearer ${TOKEN.slice(1)}`],
  ])("refuses %s", (_name, header) => {
    expect(isAuthorized(header, TOKEN)).toBe(false);
  });
});
