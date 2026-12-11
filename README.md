# fx-claude-cli

Use your Claude Pro or Max subscription in [fx](https://fx.sh). A local server speaks the Anthropic Messages API on `127.0.0.1` and serves each request through the official Claude Code CLI, which does the login and talks to the model. fx keeps everything else: the prompt, the tools, the conversation and compaction.

```mermaid
flowchart LR
    fx["fx<br/>prompt · tools · history · compaction"]
    server["fx-claude-cli<br/>127.0.0.1:7878/v1"]
    cli["claude CLI<br/>your subscription login"]
    api["Anthropic API"]
    fx -- "POST /v1/messages" --> server
    server -- "stdin / stdout (NDJSON)" --> cli
    cli --> api
    server -- "SSE: text, thinking, tool calls" --> fx
```

> [!NOTE]
> **AI-maintained.** This repository is written and maintained by AI coding agents (Claude), with a human reviewing and deciding. Read the code, and run the tests, before you trust it.

It began as a fork of [`dmmulroy/pi-claude-cli`](https://github.com/dmmulroy/pi-claude-cli), a [pi](https://github.com/earendil-works/pi) provider, and keeps its Claude process core. The pi provider is gone: the Messages API is the only interface, and this repository no longer follows upstream.

## Quick start

fx-claude-cli installs as an [fx mod](https://github.com/vercel-labs/fx): a folder with a `mod.json` that gives fx a `claude` model connection. You never start the server yourself. Before fx's first model call, it runs the mod's auth command, which starts the server if it is not running and hands fx the access token.

Mods are an fx experiment. First turn them on, and pick the connection, in `~/.fx/settings.json`:

```json
{
  "experimental": { "mods": true },
  "provider": "claude",
  "models": { "claude": "claude-sonnet-5" }
}
```

```bash
claude auth login            # Claude Code 2.1.292 or newer
fx mod add https://github.com/gwynnnplaine/fx-claude-cli@mod
```

The `mod` branch holds the built mod: `mod.json`, the bundled server and the license. CI (`.github/workflows/mod.yml`) commits it there after every change to `main` that passes `vp run ready`. Update with `fx mod update --yes claude-cli`.

To install your own working tree instead: `vp install && vp run mod && fx mod add --yes ./mod`.

Settings win over a mod: if `~/.fx/settings.json` still has a `providers.claude` entry, fx uses that one and ignores the mod's.

After `fx mod update`, stop the running server (`kill $(lsof -t -iTCP:7878 -sTCP:LISTEN)`), and fx's next call starts the new one.

You need macOS or Linux, Node 22.18+ as `node` on your `PATH`, and `claude` on your `PATH`. Windows is not supported.

### How fx starts the server

[`mod/mod.json`](mod/mod.json) declares the connection: `anthropic-messages` at `http://127.0.0.1:7878/v1`, with `"auth": {"type": "command"}` running `node fx-claude-cli.mjs fx-auth 7878` in the mod folder (`src/fx-auth.ts`). That command:

1. reads the access token from `$XDG_STATE_HOME/fx-claude-cli/access-token` (default `~/.local/state/...`), and creates it (mode 0600) on first use;
2. if nothing listens on the port, starts `node fx-claude-cli.mjs 7878` in its own session, logging to `server.log` beside the token, and waits up to 15 s for it to listen;
3. prints `{"token": ..., "expires_at": now + 5 min}`.

The server refuses any request without `Authorization: Bearer <token>` (`401 authentication_error`). So only processes that can read your token file can spend the subscription through it. That rules out other users, and web pages posting to loopback.

The short expiry keeps the server alive: fx runs the command again every few minutes, and a server that died since is started again. A 401 also makes fx run it at once. The server keeps running after fx exits. Its idle cost is one Node process, since parked Claude processes end after an hour.

### Without the mod

`node src/main.ts [port]` runs the server from source in the foreground (default 7878), with the same token. A client other than fx sends `Authorization: Bearer $(cat ~/.local/state/fx-claude-cli/access-token)`.

## The server

| Route               | Does                                                                                  |
| ------------------- | ------------------------------------------------------------------------------------- |
| `POST /v1/messages` | one model call; streamed as SSE with `"stream": true`, else one JSON message          |
| `GET /v1/models`    | your account's models, as `claude` reports them (asked once, then kept until restart) |
| anything else       | `404 not_found_error`                                                                 |

Every route needs the access token; without it the answer is `401 authentication_error`. Failures are the API's own: the status, `{"type":"error","error":{type,message}}`, and `x-should-retry: false` where a retry cannot help. A failure after the stream has started is an SSE `error` event. Each request is one log line on stderr.

The request is decoded once (`src/messages.ts`). What the server does not support is refused with `400 invalid_request_error` rather than ignored: an assistant prefill, or a `tool_result` that answers no `tool_use` of the message before it. `max_tokens` is read and not used: the CLI sets the output limit of its own requests.

Thinking follows the request: `thinking.budget_tokens`, `thinking: {"type":"adaptive"}`, or `output_config.effort` alone (which turns thinking on at that effort). Signed thinking comes back with its signature, and fx sends it back unchanged, so a fresh process gets it as it came.

After `claude update`, restart the server to see newer models.

## Logging in

Claude Code owns the login. This server never reads, copies or refreshes your credentials: `claude auth login`, `claude auth logout` and `claude auth status` are the whole story.

## How a request works

Every request is one **episode**. It borrows a Claude process, streams the answer, and parks the process for the conversation's next request.

```text
runEpisode
  pool.take(conversation)         # the parked process, and this request's lease
  decide: turn | handoff | spawn
    turn     → write the new user message
    handoff  → answer the held tool calls with the client's results
    spawn    → launch a process, import the whole conversation
  read the CLI's stream → the client's events
  pool.park(lease, process)       # or retire it in the background
```

The Messages API is stateless, so a conversation is identified by what stays fixed in it: the system prompt and the first message (`conversation-` + a hash of both).

### Tool calls stay open

The CLI has no tools of its own. The client's tools are offered through an MCP server that runs inside the CLI's own control channel, with no socket and no extra process. When the model calls one, the CLI waits on it while the client runs the tool:

```mermaid
sequenceDiagram
    participant fx
    participant S as fx-claude-cli
    participant CLI as claude CLI
    fx->>S: POST /v1/messages
    S->>CLI: user message
    CLI-->>S: text, thinking
    CLI->>S: tools/call (held open)
    S-->>fx: tool_use, stop_reason tool_use
    fx->>fx: run the tool
    fx->>S: POST /v1/messages, with the tool_result
    S->>CLI: answer the held tools/call
    CLI-->>S: rest of the turn
    S-->>fx: end_turn
```

The next request continues the same process only when its results are exactly the calls the CLI is waiting on, each once. Anything else (a missing result, a new user message instead) retires the process and starts fresh.

### Warm or fresh

```text
on(request)
  if the parked process acknowledged exactly this conversation's prefix
     and its model and prompt match
    send only what is new                        # warm
  else
    retire it, launch a fresh process, import the conversation
```

Thinking and tool-list changes are applied to the live process; they don't force a fresh one. A fresh process gets the conversation **structured**: real messages, `tool_use` / `tool_result` blocks, and signed thinking as the client sent it back. A CLI that refuses the import fails the request with a retryable `500`.

### Who owns what

| The client owns | Here                                                                             |
| --------------- | -------------------------------------------------------------------------------- |
| the prompt      | the client's system prompt replaces Claude Code's. No CLAUDE.md, skills, memory. |
| the tools       | only this request's tools, all run by the client                                 |
| the history     | a Claude process is a disposable cache of it, never a second ledger              |
| compaction      | the CLI's auto-compaction and its own retries are off                            |
| storage         | `--no-session-persistence`: no transcript, no `--resume`                         |

## Processes and memory

Each parked process holds about 500 MB. The pool keeps one per conversation, for an hour (as long as the prompt cache lasts; 30 minutes inside a tool call), and at most four in total.

```text
on(park)
  if another request of this conversation holds the lease → retire this one
  keep it for the conversation
  while more than 4 are parked
    retire the longest-parked, preferring one not inside a tool call
```

A request that overlaps another of the same conversation runs on a process of its own, which is retired when it ends. A process silent for five minutes while a request is attached is killed, and the request ends with `504 timeout_error`. A client that disconnects aborts its episode.

## The turn relay

`FX_CLAUDE_CLI_RELAY` puts a small loopback HTTP relay between each CLI process and the API. The CLI keeps its own login: the relay forwards its authorization header to `https://api.anthropic.com`, nowhere else, and never stores or traces it.

```mermaid
flowchart LR
    cli["claude CLI"] -- "ANTHROPIC_BASE_URL=<br/>127.0.0.1:port/relay/random" --> relay["turn relay"]
    relay -- "request (rewritten?)" --> api["api.anthropic.com"]
    api -- "SSE" --> relay
    relay -- "SSE, unchanged" --> cli
    relay -. "TurnRelay.request span<br/>usage · timings · layout hashes" .-> trace[(trace)]
```

| Mode      | Does                                                                                     |
| --------- | ---------------------------------------------------------------------------------------- |
| `off`     | the CLI talks to the API itself                                                          |
| `shadow`  | records every request: status, timings, usage, and one hash per message and system block |
| `rewrite` | the default: records, and also moves Claude Code's session context back to message 0     |

If the relay cannot reach Anthropic, it returns a retryable 502 with the connection error codes. The same codes are in the `TurnRelay.request` span's `failure` field. Responses from Anthropic are forwarded unchanged.

**Why `rewrite`.** Claude Code attaches two reminders, your session context and today's date, to the first message it sends the model. On a first turn that is message 0. In a process that imported a history it is the _last_ message, so every fresh process diverges from the previous request and misses the prompt cache. `rewrite` puts them back where a first turn has them, byte for byte, and sends anything it doesn't recognise as it came.

It knows both layouts 2.1.299 uses:

```text
older models     first turn  m0 [env, model, context, date, prompt]
                 import      m0 [env, model, prompt] … last [… context, date]
system-message   first turn  m0 [context, prompt]  m1 system "env … date"
models           import      m0 [prompt]  m1 system "env" … last [context, …]  system "date"
                 import, tool results then a user message (2.1.312)
                             … last [tool_result, …, text, context]  system "date"
```

| Measured on 2.1.299      | Cache read on steady requests             |
| ------------------------ | ----------------------------------------- |
| warm process             | ~97%                                      |
| fresh process, `shadow`  | 0%                                        |
| fresh process, `rewrite` | 96–99% (Haiku 4.5, Sonnet 4.6, Haiku 5.5) |

A fresh process still pays for its launch and import, about 0.7 s at 50 tool rounds and 1.1 s at 200, so warm processes stay the main path and the relay makes the fresh ones (edits, compaction, restarts, evictions) cheap.

## Usage-credit guard

Claude Code reports your plan's limit status after every API call.

```text
on(limit status says "usage credits")
  if FX_CLAUDE_CLI_ALLOW_USAGE_CREDITS=1
    continue
  else
    end the request with 402 billing_error       # x-should-retry: false
    if a tool call is already with the client
      stop the next request before the result is sent
```

The charged call is already paid for; the guard stops the agent loop from making more. Anthropic refusing to serve a request on plan limits is reported the same way.

## Configuration

All optional, read from the server's environment.

| Variable                            | Default    | Purpose                                                 |
| ----------------------------------- | ---------- | ------------------------------------------------------- |
| `FX_CLAUDE_CLI_COMMAND`             | `claude`   | the Claude Code executable: a path, or a name on `PATH` |
| `FX_CLAUDE_CLI_CONFIG_DIR`          | unset      | Claude Code's config directory, as `CLAUDE_CONFIG_DIR`  |
| `FX_CLAUDE_CLI_ALLOW_USAGE_CREDITS` | unset      | `1` allows calls charged to usage credits               |
| `FX_CLAUDE_CLI_TRACE`               | daily file | trace file path, or `off`                               |

Everything else is fixed: a parked process waits an hour (30 minutes inside a tool call), at most four are parked, a CLI silent for five minutes is stopped.

### Debugging

| Variable                   | Default   | Purpose                                                                                              |
| -------------------------- | --------- | ---------------------------------------------------------------------------------------------------- |
| `FX_CLAUDE_CLI_RELAY`      | `rewrite` | `shadow` records without rewriting; `off` bypasses the relay; see [the turn relay](#the-turn-relay)  |
| `FX_CLAUDE_CLI_RELAY_DUMP` | unset     | directory for relayed request bodies, as sent (`.json`) and as the CLI wrote them (`.cli`); content! |
| `FX_CLAUDE_CLI_TRACE_WIRE` | counts    | `1`: one event per wire message; `raw`: raw lines, content included                                  |

**Never passed to the CLI**, because they would move it off your subscription: `ANTHROPIC_API_KEY`, `ANTHROPIC_AUTH_TOKEN`, `ANTHROPIC_BASE_URL` (except the relay's own), `ANTHROPIC_FOUNDRY_API_KEY`, `ANTHROPIC_FOUNDRY_AUTH_TOKEN`, `ANTHROPIC_AWS_API_KEY`, and `CLAUDE_CODE_USE_BEDROCK` / `_MANTLE` / `_VERTEX` / `_FOUNDRY` / `_ANTHROPIC_AWS`. A host's `CLAUDE_CODE_EXTRA_BODY` is dropped as well. Managed policy still applies.

## Traces

Every request, launch, process, tool call, relayed request and retirement is a span, written as NDJSON:

```text
~/.local/state/fx-claude-cli/traces/
└── <date>.ndjson        # 0600 files, pruned after 7 idle days
```

Traces hold ids, names, sizes, counts and durations: never prompt text, tool arguments or results (unless you set `FX_CLAUDE_CLI_TRACE_WIRE=raw`).

```bash
vp run trace -- tree --last      # the latest request as a span tree
vp run trace -- stats            # count and duration by span name
vp run trace -- open             # spans that never ended
```

## Development

```text
src/
├── main.ts                 the command: port, model list, signals
├── server.ts               HTTP: routes, decoding, SSE, error bodies
├── messages.ts             the Messages API request, decoded once (pure)
├── provider-runtime.ts     the Effect runtime: one fiber per request, one outcome
├── episode.ts              one request: take or launch, stream, hand off, park
├── conversation.ts         turn | handoff | spawn, and the import (pure)
├── reply.ts                CLI stream events → the client's events and message (pure)
├── api-error.ts            failures as the API's statuses and types (pure)
├── claude-process-pool.ts  launching, leases, parking, the cap
├── claude-process.ts       one CLI process and all it owns, in one scope
├── claude-cli.ts           launch flags and environment
├── mcp-inband.ts           the client's tools as an in-band MCP server
├── turn-relay.ts           the loopback relay and its records
├── relay-rewrite.ts        the session-context rewrite (pure)
└── tracing.ts              the span sink
scripts/scenarios.ts        every stub scenario and its trace assertions
tests/e2e/claude-stub.cjs   a deterministic stand-in for the CLI
```

```bash
vp install                 # pnpm via Vite+
vp run ready               # check, unit tests, scenarios, e2e
node scripts/scenarios.ts --live   # spends subscription tokens
```

Read [AGENTS.md](AGENTS.md) before changing behaviour, then [docs/CONTEXT-POLICY.md](docs/CONTEXT-POLICY.md) and [docs/coding-standards.md](docs/coding-standards.md).
