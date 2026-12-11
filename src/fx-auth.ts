/**
 * fx's auth command for the claude-cli mod: `node fx-claude-cli.mjs fx-auth <port>`.
 *
 * fx runs it before a model request whenever it holds no fresh token
 * (`"auth": {"type": "command"}` in `mod/mod.json`), with the mod folder as
 * its working directory and 30 seconds to answer. It makes sure a server
 * listens on the port, starting one detached when none does, and prints the
 * access token as `{"token", "expires_at"}`.
 *
 * The short expiry is what keeps the server up: fx asks again every few
 * minutes, and a server that died since is started again. A 401 also makes
 * fx ask again at once.
 */

import { spawn } from "node:child_process";
import { closeSync, mkdirSync, openSync } from "node:fs";
import { connect } from "node:net";
import path from "node:path";
import { accessTokenPath, loadAccessToken, stateDirectory } from "./access-token.ts";

/** How long fx keeps a token before it runs this command again. */
const TOKEN_LIFETIME_S = 5 * 60;
/** How long a started server has to listen; fx gives the whole command 30s. */
const READY_TIMEOUT_MS = 15_000;
const READY_POLL_MS = 100;
const CONNECT_TIMEOUT_MS = 1_000;

/** What fx reads from the command's standard output. */
export interface FxToken {
  readonly token: string;
  readonly expires_at: number;
}

const isListening = (port: number): Promise<boolean> =>
  new Promise((resolve) => {
    const socket = connect({ host: "127.0.0.1", port, timeout: CONNECT_TIMEOUT_MS });
    socket.once("connect", () => {
      socket.destroy();
      resolve(true);
    });
    const down = () => {
      socket.destroy();
      resolve(false);
    };
    socket.once("error", down);
    socket.once("timeout", down);
  });

const pause = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms));

/**
 * Start `node <entry> <port>` in its own session, logging to `logFile`, and
 * wait until something listens on the port. A server that exits first lost
 * the port to another one started at the same moment, which counts as up.
 */
async function startServer(entry: string, port: number, logFile: string): Promise<void> {
  mkdirSync(path.dirname(logFile), { recursive: true, mode: 0o700 });
  const log = openSync(logFile, "a", 0o600);
  const server = spawn(process.execPath, [entry, String(port)], {
    detached: true,
    stdio: ["ignore", log, log],
  });
  closeSync(log);
  let hasExited = false;
  server.once("exit", () => {
    hasExited = true;
  });
  server.once("error", () => {
    hasExited = true;
  });
  server.unref();

  const deadline = Date.now() + READY_TIMEOUT_MS;
  while (Date.now() < deadline) {
    if (await isListening(port)) return;
    if (hasExited) break;
    await pause(READY_POLL_MS);
  }
  if (await isListening(port)) return;
  throw new Error(
    `fx-claude-cli: the server on 127.0.0.1:${port} did not start${hasExited ? " (it exited)" : ` within ${READY_TIMEOUT_MS / 1000}s`}. Its log is ${logFile}.`,
  );
}

/**
 * Make sure the server listens on `port`, then return the token for fx.
 *
 * @param entry - The script that serves when run as `node <entry> <port>`.
 * @param now - Seconds since the epoch, for the token's expiry.
 */
export async function fxAuth(
  entry: string,
  port: number,
  env: NodeJS.ProcessEnv,
  now: number,
): Promise<FxToken> {
  const token = loadAccessToken(accessTokenPath(env));
  if (!(await isListening(port))) {
    await startServer(entry, port, path.join(stateDirectory(env), "server.log"));
  }
  return { token, expires_at: now + TOKEN_LIFETIME_S };
}
