/**
 * Run the Messages API server: `node src/http/main.ts [port]` (default 7878).
 *
 * The model list is the one pi gets: Claude Code's models for the account,
 * joined with pi's Anthropic catalogue, asked once on the first request that
 * needs it; pi's whole catalogue when the CLI does not answer. Restart the
 * server after `claude update` to list a newer CLI's models.
 */

import type { Api, Model } from "@earendil-works/pi-ai";
import { getBuiltinModels } from "@earendil-works/pi-ai/providers/all";
import { builtinProviderModels, piModel, providerModelsForAccount } from "../account-models.ts";
import { probeAccountModels } from "../model-probe.ts";
import { startProviderRuntime } from "../provider-runtime.ts";
import { type ModelCatalogue, startMessagesServer } from "./messages-server.ts";

const DEFAULT_PORT = 7878;
/** How long the first model list waits for Claude Code before using pi's catalogue. */
const PROBE_TIMEOUT_MS = 30_000;

const port = process.argv[2] === undefined ? DEFAULT_PORT : Number(process.argv[2]);
if (!Number.isInteger(port) || port < 0 || port > 65_535) {
  process.stderr.write(
    `pi-claude-cli: the port must be a whole number from 0 to 65535, not ${process.argv[2]}.\n`,
  );
  process.exit(2);
}

const catalogue = getBuiltinModels("anthropic");
let accountModels: Promise<ReadonlyArray<Model<Api>>> | undefined;
const models: ModelCatalogue = {
  list: () =>
    (accountModels ??= probeAccountModels(AbortSignal.timeout(PROBE_TIMEOUT_MS))
      .then((account) => providerModelsForAccount(catalogue, account))
      .catch(() => undefined)
      .then((offered) => (offered ?? builtinProviderModels(catalogue)).map(piModel))),
};

const runtime = startProviderRuntime();
const log = (line: string) => process.stderr.write(`${new Date().toISOString()} ${line}\n`);
const server = await startMessagesServer(port, runtime, models, log);
log(`pi-claude-cli serving the Messages API at ${server.baseUrl}`);

const shutdown = async () => {
  await server.close();
  await runtime.dispose();
  process.exit(0);
};
process.once("SIGINT", () => void shutdown());
process.once("SIGTERM", () => void shutdown());
