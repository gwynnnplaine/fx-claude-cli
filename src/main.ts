/**
 * The one entry point, run from source as `node src/main.ts` or from the mod
 * as `node fx-claude-cli.mjs`:
 *
 * | Arguments       | Runs                                                  |
 * | --------------- | ----------------------------------------------------- |
 * | `[port]`        | The server, on 127.0.0.1 (default 7878)               |
 * | `fx-auth <port>`| fx's auth command (`src/fx-auth.ts`), for that port   |
 *
 * The model list is Claude Code's list for the account, asked on the first
 * `GET /v1/models` and kept once it names a model. Restart the server after
 * `claude update` to list a newer CLI's models.
 */

import { accessTokenPath, loadAccessToken } from "./access-token.ts";
import { type AccountModel, accountModels } from "./account-models.ts";
import { fxAuth } from "./fx-auth.ts";
import { probeAccountModels } from "./model-probe.ts";
import { startProviderRuntime } from "./provider-runtime.ts";
import { type ModelCatalogue, startMessagesServer } from "./server.ts";

const DEFAULT_PORT = 7878;
/** How long one model list waits for Claude Code. */
const PROBE_TIMEOUT_MS = 30_000;

type Command =
  | { readonly _tag: "Serve"; readonly port: number }
  | { readonly _tag: "FxAuth"; readonly port: number };

const USAGE = "usage: node src/main.ts [port] | node src/main.ts fx-auth <port>";

const decodePort = (text: string): number | undefined => {
  const port = Number(text);
  return Number.isInteger(port) && port >= 0 && port <= 65_535 ? port : undefined;
};

const decodeCommand = (args: ReadonlyArray<string>): Command | string => {
  const [first, second, ...rest] = args;
  if (first === "fx-auth") {
    const port = second === undefined ? undefined : decodePort(second);
    if (port === undefined || port === 0 || rest.length > 0) {
      return `fx-claude-cli: fx-auth takes the port the mod's base_url names, from 1 to 65535. ${USAGE}`;
    }
    return { _tag: "FxAuth", port };
  }
  if (first === undefined) return { _tag: "Serve", port: DEFAULT_PORT };
  const port = decodePort(first);
  if (port === undefined || second !== undefined) {
    return `fx-claude-cli: the port must be a whole number from 0 to 65535, not ${first}. ${USAGE}`;
  }
  return { _tag: "Serve", port };
};

async function serve(port: number): Promise<void> {
  let listed: ReadonlyArray<AccountModel> = [];
  const models: ModelCatalogue = {
    list: async () => {
      if (listed.length > 0) return listed;
      listed = accountModels(await probeAccountModels(AbortSignal.timeout(PROBE_TIMEOUT_MS)));
      return listed;
    },
  };

  const file = accessTokenPath(process.env);
  const access = { token: loadAccessToken(file), file };
  const runtime = startProviderRuntime();
  const log = (line: string) => process.stderr.write(`${new Date().toISOString()} ${line}\n`);
  const server = await startMessagesServer(port, runtime, models, log, access).catch(
    async (cause: unknown) => {
      await runtime.dispose();
      const reason = cause instanceof Error ? cause.message : String(cause);
      log(`fx-claude-cli could not listen on 127.0.0.1:${port}: ${reason}`);
      process.exit(1);
    },
  );
  log(`fx-claude-cli serving the Messages API at ${server.baseUrl}`);

  const shutdown = async () => {
    await server.close();
    await runtime.dispose();
    process.exit(0);
  };
  process.once("SIGINT", () => void shutdown());
  process.once("SIGTERM", () => void shutdown());
}

const command = decodeCommand(process.argv.slice(2));
if (typeof command === "string") {
  process.stderr.write(`${command}\n`);
  process.exit(2);
}
switch (command._tag) {
  case "Serve":
    await serve(command.port);
    break;
  case "FxAuth":
    try {
      const token = await fxAuth(
        process.argv[1],
        command.port,
        process.env,
        Math.floor(Date.now() / 1000),
      );
      process.stdout.write(`${JSON.stringify(token)}\n`);
    } catch (cause) {
      process.stderr.write(`${cause instanceof Error ? cause.message : String(cause)}\n`);
      process.exit(1);
    }
    break;
}
