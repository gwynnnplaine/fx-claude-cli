/**
 * The secret a client presents to the server as `Authorization: Bearer <token>`.
 *
 * One token per user, kept in an owner-only file beside the traces. The
 * server and fx's auth command (`src/fx-auth.ts`) both read it from there,
 * so a server restart keeps the token fx already holds.
 */

import { randomBytes, timingSafeEqual } from "node:crypto";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import path from "node:path";

/** Owner-only modes for the state directory and the token file. */
const DIRECTORY_MODE = 0o700;
const FILE_MODE = 0o600;

/** The server's state directory: `$XDG_STATE_HOME/fx-claude-cli`, or `~/.local/state/fx-claude-cli`. */
export const stateDirectory = (env: NodeJS.ProcessEnv): string =>
  path.join(env.XDG_STATE_HOME || path.join(homedir(), ".local", "state"), "fx-claude-cli");

/** Where the token lives. */
export const accessTokenPath = (env: NodeJS.ProcessEnv): string =>
  path.join(stateDirectory(env), "access-token");

const isMissing = (cause: unknown): boolean =>
  cause instanceof Error && "code" in cause && cause.code === "ENOENT";

const isTaken = (cause: unknown): boolean =>
  cause instanceof Error && "code" in cause && cause.code === "EEXIST";

/**
 * The token at `file`, created on first use. Two processes creating it at
 * once agree: only one write succeeds, and the other reads that one.
 */
export function loadAccessToken(file: string): string {
  try {
    return readFileSync(file, "utf8").trim();
  } catch (cause) {
    if (!isMissing(cause)) throw cause;
  }
  mkdirSync(path.dirname(file), { recursive: true, mode: DIRECTORY_MODE });
  try {
    writeFileSync(file, randomBytes(32).toString("hex"), { flag: "wx", mode: FILE_MODE });
  } catch (cause) {
    if (!isTaken(cause)) throw cause;
  }
  return readFileSync(file, "utf8").trim();
}

/** Whether an `Authorization` header carries `token`, compared in constant time. */
export function isAuthorized(header: string | undefined, token: string): boolean {
  const presented = Buffer.from(header ?? "");
  const expected = Buffer.from(`Bearer ${token}`);
  return presented.length === expected.length && timingSafeEqual(presented, expected);
}
