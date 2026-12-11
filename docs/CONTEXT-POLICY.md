# Client-owned context and execution

The client (fx) owns the prompt, the tools, the conversation and compaction. This server turns each Messages API request into Claude Code CLI traffic and back.

## Request contract

A request is decoded once, by `src/messages.ts`, into a `MessagesCall`. A system prompt given as text blocks is joined with blank lines; string content is one text block. A request the server cannot serve is refused with `400 invalid_request_error` instead of being half-served: an empty conversation, an assistant prefill (the last message must be the user's), or a `tool_result` that answers no `tool_use` of the assistant message before it.

The system prompt is passed through `--system-prompt-file`, without editing it or loading AGENTS/CLAUDE files independently. One short suffix binds the client's tool names to `mcp__custom-tools__<name>` with unchanged argument schemas.

Only tools in the request are exposed, through an MCP server the server hosts in-band: the CLI is launched with a `"type": "sdk"` server named `custom-tools`, sends its MCP requests as control requests on stdout, and reads the answers from stdin. There is no socket, helper process or shared secret. A `tools/call` must name a `tool_use` block the process streamed and the tool that block asked for; anything else is refused at once. No native-tool substitutions, schema translation, or default Claude agent tools. All execution happens in the client.

The Messages API is stateless and fx sends no session header, so a conversation is keyed by what stays fixed in it: `conversation-` plus a hash of the system prompt and the first message. A changed system prompt is therefore another conversation, on a process of its own.

## CLI launch

Every launch uses:

- `--system-prompt-file`, even for an empty prompt
- `--tools "" --no-session-persistence`
- `--strict-mcp-config --setting-sources "" --disable-slash-commands --no-chrome`
- `--mcp-config` declaring the in-band `custom-tools` server

Child-only environment disables independent CLAUDE.md/auto-memory discovery, claude.ai MCP connectors, tool search, all CLI compaction (`DISABLE_AUTO_COMPACT`, `DISABLE_COMPACT`), the CLI's own API retries (`CLAUDE_CODE_MAX_RETRIES=0`, and an inherited `CLAUDE_CODE_RETRY_WATCHDOG` is removed) its non-essential traffic (`CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC`: updates, telemetry, error reporting and feature-flag fetching) and its `<total_tokens>` countdown reminder (`CLAUDE_CODE_TOTAL_TOKENS_REMINDER=off`) and its silent-turn reminder (`CLAUDE_CODE_SILENT_TURN_REMINDER=0`: a mid-conversation system message only the warm process holds, so a history import would miss the prompt cache). An inherited `CLAUDE_CODE_EXTRA_BODY` is removed, as is every variable that would move the CLI off the subscription: API keys and tokens, `ANTHROPIC_BASE_URL`, and the Bedrock, Mantle, Vertex, Foundry and Claude Platform on AWS switches. Subscription OAuth/keychain access is retained. `--bare`, inherited simple mode and safe mode are not substitutes. Explicit host guards and managed policy still apply. Standalone Claude Code settings are never modified.

## Conversation synchronization

A CLI process is a disposable cache, not another source of truth. After each successful episode, the server records a hash and length of the conversation the process acknowledged, including the assistant message it produced. It hashes model-visible content, excluding thinking and empty text, with keys in canonical order.

Reuse requires an unchanged conversation prefix and launch signature (model and system prompt). A tool handoff must also contain exactly the awaited tool results: the CLI stays blocked on its `tools/call`, the client runs the tool, and its next request answers the same process. A changed history retires the process and imports the request's conversation in order. This covers edits, compaction, and restarts of the server. No CLI transcript is resumed. Thinking is not part of the launch signature: a new setting is applied to the live process through Claude Code's control requests before the next user turn, and only a refused change retires it. The tool surface is not part of it either: the request's tools are compared with the ones the process is serving, and a difference is sent as MCP `notifications/tools/list_changed` on the in-band server, between turns or while a tool call is open. The change counts only once the CLI has asked for `tools/list` again; a CLI that does not ask within three seconds is retired and the conversation imported into a fresh process.

A parked process waits one hour for its conversation's next request, as long as Claude Code's prompt cache lasts, or 30 minutes while it holds a tool call. With the turn relay (the default) a fresh process reads the same cache, so retiring sooner costs a launch and an import, not a cache write. Shutting the server down disposes the whole runtime, which ends every process and removes the private runtime directory.

The import is the messages themselves (Claude Code 2.1.292+). Each user message before the last is written with `shouldQuery: false`, which adds it to the CLI's conversation without a model call, and the server waits for the empty `result` that confirms it before writing the next line; each assistant message is written as an `assistant` message naming the process's model, with its `tool_use` blocks under the model's tool names and its thinking as the client sent it back; consecutive user messages become one; the last user message starts the turn. A tool result is imported as the CLI sent it when it answered the held `tools/call` (`src/cli-tool-result.ts`, checked against claude 2.1.332), so a fresh process sends the warm process's bytes and reads them from the prompt cache: an error is one string of its text blocks joined by newlines and trimmed, with no images (the CLI drops them), `Command failed with no output` when it has no text, and the CLI's key order; a result with no content is `(<tool> completed with no output)`; any other result keeps its blocks. The relay's session-context rewrite knows the string form too.

The client owns tool output: the CLI never shortens a result. Answering a held call, the CLI would cut an error longer than 11,024 characters to its first and last 5,000, and write a result without images whose text passes its limit to `~/.claude/projects`, sending the model a preview and a path it has no tool to read. Each tool asks for the highest limit the CLI allows (`_meta["anthropic/maxResultSizeChars"]` of 500,000), `MAX_MCP_OUTPUT_TOKENS=999999999` lifts its 25,000-token limit, and a result that would still be shortened is not handed to the held call: the blocked process is retired (`toolResultSize`) and the conversation imported into a fresh one, which receives the result whole.

Thinking follows the API's rule that a signed block is accepted only as it was returned. The server streams thinking with its signature, and the client sends it back unchanged in later requests; an import replays it as it came. The server stores no thinking. Traces do not contain signatures, except the raw wire lines of `FX_CLAUDE_CLI_TRACE_WIRE=raw`.

If the CLI answers a held message with a model turn, or does not confirm it within twenty seconds, the import has failed: the process is retired and the request ends with a retryable `500 api_error`. Neither `shouldQuery` nor assistant messages on stdin are documented by Claude Code; the live scenarios (`node scripts/scenarios.ts --live`) check them against the real API and are the thing to rerun when a new Claude Code version misbehaves.

Claude Code's own `--resume` would need its transcript, which would make the CLI a second conversation ledger. Rebuilding gains no prompt-cache reuse on its own: Claude Code adds its startup reminders to the first user message it sends the model, which in a fresh process is the latest one; the turn relay's rewrite moves them back (measured on 2.1.299).

## Compaction and failure

The client owns compaction and retry: the CLI is launched with its own retries at zero, so a failed API request reaches the client at once, with the API's status and error type (`src/api-error.ts`), and its backoff decides what happens next. A context overflow is `400 invalid_request_error` with the API's wording, so the client compacts. A compacted history invalidates the parked process before the next request.

A refusal reaches the client as the API reports it: `stop_reason: "refusal"`. When the CLI reports that a model call was charged to usage credits, the episode ends with `402 billing_error` and `x-should-retry: false`, unless `FX_CLAUDE_CLI_ALLOW_USAGE_CREDITS=1`; the status can arrive after a tool call was handed off, and then the next request stops before the tool result is sent. Anthropic's refusal to serve a request on plan limits is reported the same way. At each `message_stop` the streamed text and tool calls are compared with the CLI's own `assistant` record of the message, which it writes before each block's `content_block_stop`; a difference ends the episode with an error rather than hand the client a tool call whose arguments did not arrive as sent. One known CLI transformation is allowed in that comparison: Claude Code decodes literal `\uXXXX` escapes in recorded tool-argument strings, although the stream preserves them. Claude Code 2.1.331 leaves escapes for C0 and C1 controls (including DEL) literal. Claude Code 2.1.332 also leaves lone surrogate escapes literal, but decodes adjacent high–low surrogate pairs. The comparison accepts either the exact arguments or a single decoding pass that preserves control escapes, lone surrogate escapes, and escaped backslash pairs, but always hands the client the original streamed arguments. Other argument, tool-name and id differences still fail.

A stopped or failed process is not reused: a failed, timed-out or aborted episode retires its process in the background, after the client has its answer. A stall is stdout silence for five minutes while a request is attached, counting every line the CLI writes, control traffic included; it ends the request with `504 timeout_error` and kills the CLI without a grace period. A client that closes its connection aborts the episode. Runs write no Claude conversation file. Prompt staging files are removed after the episode that launched the process and the private runtime directory when the server shuts down. SIGKILL cannot run cleanup and may leave its private directory.

Trace files (see `docs/internals.md`) are not conversation storage: they record ids, names, sizes, counts and durations only.

## Verification

Unit tests cover the pure parts: request decoding, the episode decision and import, the reply, API errors, tool results, the relay rewrite and thinking. Everything stateful is verified by scenarios: the real server runs against a stub CLI, a client drives it over HTTP, and `trace assert` checks the recorded spans. The scenarios include usage-credit charges (before and after a handoff, refused and allowed), refusals, a stream that differs from the CLI's record, the reply's fields, changed prompts and history, tool lists changed between turns and during a tool call, a CLI that ignores the change, warm reuse, tool handoff and its abandonment, thinking changes, abort, timeout, a dying process, idle expiry, shutdown, environment stripping and launch flags.

```sh
vp check
vp run test:coverage
vp run test:scenarios
vp run test:e2e
node scripts/scenarios.ts --live
```

The live scenarios use isolated fixtures and spend subscription tokens: one turn, a tool call held open and a warm follow-up on a single process, a structured import after a server restart, parallel tool calls, and a tool change.
