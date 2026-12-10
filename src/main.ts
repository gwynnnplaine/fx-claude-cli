/**
 * Run the server: `node src/main.ts [port]` (default 7878).
 *
 * The model list is Claude Code's list for the account, asked on the first
 * `GET /v1/models` and kept once it names a model. Restart the server after
 * `claude update` to list a newer CLI's models.
 */

import { type AccountModel, accountModels } from "./account-models.ts";
import { probeAccountModels } from "./model-probe.ts";
import { startProviderRuntime } from "./provider-runtime.ts";
import { type ModelCatalogue, startMessagesServer } from "./server.ts";

const DEFAULT_PORT = 7878;
/** How long one model list waits for Claude Code. */
const PROBE_TIMEOUT_MS = 30_000;

const port = process.argv[2] === undefined ? DEFAULT_PORT : Number(process.argv[2]);
if (!Number.isInteger(port) || port < 0 || port > 65_535) {
  process.stderr.write(
    `fx-claude-cli: the port must be a whole number from 0 to 65535, not ${process.argv[2]}.\n`,
  );
  process.exit(2);
}

let listed: ReadonlyArray<AccountModel> = [];
const models: ModelCatalogue = {
  list: async () => {
    if (listed.length > 0) return listed;
    listed = accountModels(await probeAccountModels(AbortSignal.timeout(PROBE_TIMEOUT_MS)));
    return listed;
  },
};

const runtime = startProviderRuntime();
const log = (line: string) => process.stderr.write(`${new Date().toISOString()} ${line}\n`);
const server = await startMessagesServer(port, runtime, models, log);
log(`fx-claude-cli serving the Messages API at ${server.baseUrl}`);

const shutdown = async () => {
  await server.close();
  await runtime.dispose();
  process.exit(0);
};
process.once("SIGINT", () => void shutdown());
process.once("SIGTERM", () => void shutdown());
