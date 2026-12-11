# fx-claude-cli

A local Anthropic Messages API server (loopback only, bearer token) that serves each request through the official Claude Code CLI, so [fx](https://fx.sh) can use a Claude subscription. It ships as an fx mod (`mod/`): `mod.json` declares the connection, and its auth command starts the server. In development Node runs the TypeScript directly (`node src/main.ts`). The mod runs one bundle, `mod/fx-claude-cli.mjs`, built by `vp run mod` with every dependency inside, since `fx mod add` installs no packages.

It began as a fork of `dmmulroy/pi-claude-cli` (remote `upstream`), a pi provider. The pi provider and every pi type are gone: the Messages API is the domain type end to end, and upstream changes do not merge.

Read [README.md](README.md), [docs/internals.md](docs/internals.md), [docs/CONTEXT-POLICY.md](docs/CONTEXT-POLICY.md) and [docs/coding-standards.md](docs/coding-standards.md) before changing behavior. [effect-rewrite.md](effect-rewrite.md) is the design record of the Effect core from the pi era: why each Effect primitive was chosen, what was tested, and where the plan was wrong. Its pi-specific parts are history.

## Commands

```bash
vp install                # pnpm, through Vite+
vp check                  # oxfmt + oxlint (type-aware) + type check
vp check --fix            # format and apply lint fixes
vp test                   # unit tests
vp run test:coverage      # unit tests of the pure modules, with coverage floors
vp run test:scenarios     # the gate for the Effect services: the real server, a stub CLI, trace assertions
vp run mod                # bundle the server into mod/fx-claude-cli.mjs
vp run test:e2e           # the bundled mod from a copy outside the repo: auth command, 401, curl, stub CLI
vp run ready              # all of the above
node scripts/scenarios.ts --live   # spends subscription tokens
```

CI (`.github/workflows/mod.yml`) runs `vp run ready` on every push and pull request; on `main` it then commits `mod/mod.json`, the bundle and `LICENSE` to the `mod` branch, which is what `fx mod add https://github.com/gwynnnplaine/fx-claude-cli@mod` installs. Never commit to `mod` by hand.

Coverage floors: 92% lines/functions/statements, 85% branches, over the pure modules listed under `test.coverage` in `vite.config.ts`. The services have no unit tests; `test:scenarios` is their gate.

## Traces are the feedback loop

Every service operation is a span, and the server writes spans as NDJSON by default (`~/.local/state/fx-claude-cli/traces/<date>.ndjson`; `FX_CLAUDE_CLI_TRACE=<path>` redirects, `=off` disables). Debug and verify by running something and reading its trace, in preference to adding tests.

```bash
vp run trace -- tree --last                  # the most recent trace
vp run trace -- run -- <command>             # run with a fresh trace file, print the tree
vp run trace -- tree --run                   # the last `run` again
vp run trace -- assert --run --name episode --attr mode=turn --count 1
vp run trace -- open --run                   # spans that never ended: a leak
vp run trace -- cache                        # prompt cache misses, with the first message that differed
node scripts/scenarios.ts --keep warm-turn    # one scenario; keeps its trace file
```

`scripts/scenarios.ts` holds every scenario as data: what to run, its environment, and its `trace assert` arguments. `scripts/scenarios/driver.ts` runs each one against the real HTTP server, as a client would. A behavior change means changing or adding a scenario there; extend the stub (`tests/e2e/claude-stub.cjs`) or the trace CLI when one cannot express what you need. `FX_CLAUDE_CLI_TRACE_WIRE=1` adds one event per wire message; `=raw` records raw stdout lines, content included, for protocol debugging only.

## Architecture

- `src/main.ts`: the one entry, decoded into `Serve [port]` or `FxAuth <port>`. Serving: the access token, the model list for `GET /v1/models` (probed once, kept once non-empty), SIGINT/SIGTERM.
- `src/fx-auth.ts`: fx's auth command (`mod/mod.json`). Starts the server detached when nothing listens on the port, then prints the token with a 5-minute `expires_at`, so fx reruns it and revives a dead server.
- `src/access-token.ts`: the per-user bearer token in `$XDG_STATE_HOME/fx-claude-cli/access-token` (0600), shared by the server and the auth command; `isAuthorized` compares in constant time.
- `src/server.ts`: the HTTP boundary. Access token (401 first), body limit, JSON, `decodeMessagesCall`, SSE framing (headers on the first event), error bodies and `x-should-retry`, one log line per request. A closed connection aborts the episode.
- `src/messages.ts`: the Messages API request, decoded once into `MessagesCall` (model, system, messages, tools, thinking, conversation key, reply form). What the server cannot serve is refused here with a 400. Pure.
- `src/provider-runtime.ts`: the `ManagedRuntime`, one per server. A request is one fiber; the client's abort interrupts it; its single exit becomes exactly one `EpisodeOutcome`: `Completed`, `Failed` (an `ApiError`) or `Aborted`. A layer build failure or a defect is a 500.
- `src/episode.ts`: one request. Take or launch a process, stream, hand tool calls to the client, park or retire.
- `src/conversation.ts`: pure decision between `spawn`, `turn` and `handoff`, the launch signature, history checkpoints, and the structured import (`replayFrames`).
- `src/reply.ts`: the CLI's API stream as the client's events and final message: tool names mapped back, the CLI's own tools hidden, usage summed over the turn's API calls, and the stream checked against the CLI's record at each `message_stop`. Pure.
- `src/api-error.ts`: every `EpisodeError` as the API's status, type and retry hint. Pure.
- `src/claude-process-pool.ts`: launches processes and parks one per conversation. Its scope is the parent of every process scope.
- `src/claude-process.ts`: one CLI process and everything it owns, in one scope. The stdout reader answers permission and MCP requests whether or not an episode is attached. `retire` closes the scope.
- `src/claude-cli.ts`: launch flags and environment, over Effect's Node `ChildProcessSpawner`. Replaces Claude Code's prompt, disables native tools and session persistence, preserves explicit host guards and OAuth. Never use `--bare`.
- `src/cli-tool-result.ts`: the client's tool results on the CLI's wire. How the CLI renders a held call's answer (`mcpToolResultOf`), the same block for an import (`cliToolResult`), and whether the CLI would hand a result over whole (`cliTakesToolResultWhole`); a result it would shorten is never handed to a held call, and the episode imports it into a fresh process instead (`spawnReason=toolResultSize`). Pure.
- `src/mcp-inband.ts`: the in-band (`"type": "sdk"`) MCP server that advertises the client's tools on the CLI's own control channel. No socket, no helper process, no secret. A `tools/call` is held open until the client's next request delivers the result, matched on the actual tool-use id and name. A changed tool list is announced with `notifications/tools/list_changed` and confirmed by the CLI's next `tools/list`.
- `src/tool-mapping.ts`: client tool names as MCP names (an alias for a name the API would reject) and back.
- `src/cli-protocol.ts`: lenient `Schema` decoding of the CLI's NDJSON; builders for stdin lines.
- `src/thinking-config.ts`: the request's thinking as CLI flags and live control requests.
- `src/usage-credits.ts`: the usage-credit guard's rule and messages.
- `src/subscription-env.ts`: the variables that would move the CLI off the subscription login, and the installation in use (`FX_CLAUDE_CLI_COMMAND`, `FX_CLAUDE_CLI_CONFIG_DIR`).
- `src/account-models.ts`, `src/model-probe.ts`: the model list. The probe asks a short-lived CLI process for the account's models (`initialize`), closes its stdin and lets it exit (killing a process that just answered dropped what it was still fetching for its caches); the first strips context markers and adds alias entries. Pure apart from the probe.
- `src/provider-config.ts`, `src/runtime-directory.ts`, `src/errors.ts`, `src/cli-requirements.ts`: configuration, the private temp directory, tagged errors, minimum CLI version. Scenarios change configuration with `providerLayerWith(providerConfigLayerWith(...))`, never through the environment.
- `src/turn-relay.ts`: the loopback relay between a CLI process and `api.anthropic.com` (`FX_CLAUDE_CLI_RELAY=shadow|rewrite`), in the process scope; records each request as a content-free `TurnRelay.request` span. It forwards the CLI's own authorization header and never records it.
- `src/relay-rewrite.ts`: pure request rewrite: Claude Code's session context back to message 0 (both 2.1.299 layouts). Fail closed: anything unrecognized is sent as it came.
- `src/tracing.ts`, `src/trace-location.ts`, `scripts/trace.ts`: the span sink and the trace CLI; `scripts/trace/trace-cache.ts` is `trace cache`, which chains each conversation's relayed requests across its processes and reports every request that read much less from the prompt cache than the one before left there.

## Invariants

1. The client owns the prompt, active tools, complete tool results and compaction. A Claude process is a disposable cache of the client's conversation, never a second ledger.
2. A warm process may continue only when its acknowledged conversation prefix and launch signature (model, prompt) match. Anything else retires it and imports the request's conversation into a fresh process. Thinking and the tool list are not in the signature: they are applied to the live process (`applyThinking`, `applyTools`), and only a change the CLI does not take retires it.
3. Tool calls reach the client as real `tool_use` blocks; the CLI waits for the matching `tool_result`. The CLI has no native tools.
4. The client gets only what the API would send: the model's output, its usage, its stop reason, signed thinking as the API returned it. Effect's console logger is replaced: logs are span events.
5. CLI sessions do not persist. No transcript, no resume. Trace files are not a transcript: they hold ids, names, sizes, counts and durations, never prompt text, tool arguments or tool results (unless `FX_CLAUDE_CLI_TRACE_WIRE=raw` is set on purpose).
6. Preserve host/managed guards and official subscription authentication. Never extract OAuth tokens. Never forward a variable of `SUBSCRIPTION_OVERRIDE_ENV_VARS` (`src/subscription-env.ts`: API keys and tokens, `ANTHROPIC_BASE_URL`, other model providers' switches) to the CLI; the only base URL it gets is its own relay's. A model call charged to usage credits ends the episode unless the user allowed it.
7. Every failure reaches the client as the API reports one (`src/api-error.ts`): before the stream starts as a status and error body, after it as an SSE `error` event. Only `src/server.ts` writes the response.
8. The server listens on loopback only and refuses every request without the access token. The mod's `base_url` port and its `fx-auth` port are the same number; change both together.

## Conventions

- Effect everywhere, including scripts, following `docs/coding-standards.md`. The exception is the stub CLI.
- Vite+ owns the tooling: `vite.config.ts` configures oxfmt, oxlint (type-aware, with type checking) and the tests. Import test APIs from `vite-plus/test`, never `vitest`.
- Layers never fail. A failed layer build is remembered for the life of the runtime; record the failure in the service and report it per episode instead.
- Never await a `retire` on a path that ends the client's response; use `pool.retireInBackground`.
- The package is an ES module and local TypeScript is imported with `.ts` specifiers, so `node scripts/x.ts` runs under Node's type stripping (Node 22.18+). That rules out enums, namespaces and parameter properties.
- Import `@effect/platform-node-shared` by narrow entrypoint, never its barrel.
- No `any` outside `tests/`; lint enforces it. Decode unknown input with `Schema` at the boundary (`src/messages.ts` for requests, `src/cli-protocol.ts` for the CLI) and keep the decoded types inside.
- Windows is not supported; do not add code for it.
- Tests live in `tests/`.
- `scripts/spikes/inband-mcp.ts` probes the real CLI's in-band MCP protocol. Rerun its `probe` mode (no tokens) when a new Claude Code version misbehaves.

## Running a change

`node src/main.ts [port]` runs the working tree (default port 7878). Stop any mod-started server on that port first (`lsof -t -iTCP:7878 -sTCP:LISTEN`), or fx's auth command keeps reviving it. To try a change in fx itself: `vp run mod && fx mod update --yes claude-cli`, then stop the server. Restart after `claude update` to list newer models.
