#!/usr/bin/env bash
# End-to-end smoke through the real server over HTTP, with the deterministic
# Claude CLI stub: no credentials or model calls needed.
#
# Exercises: the server's start, the Messages API over HTTP (streamed and
# not), a CLI process spawn, stream-json parsing, and the client's thinking
# settings reaching the CLI as flags.
set -euo pipefail

REPO="$(cd "$(dirname "$0")/.." && pwd)"
STUB_DIR="$(mktemp -d)"
WORK_DIR="$(mktemp -d)"
SERVER_PID=""
cleanup() {
  [[ -n "$SERVER_PID" ]] && kill "$SERVER_PID" 2>/dev/null && wait "$SERVER_PID" 2>/dev/null
  rm -rf "$STUB_DIR" "$WORK_DIR"
}
trap cleanup EXIT

cp "$REPO/tests/e2e/claude-stub.cjs" "$STUB_DIR/claude"
chmod +x "$STUB_DIR/claude"

# The server traces by default; keep this run's records out of the user's
# own trace directory.
export XDG_STATE_HOME="$WORK_DIR/state"
export CLAUDE_STUB_ARGV_FILE="$WORK_DIR/argv.jsonl"

PATH="$STUB_DIR:$PATH" node "$REPO/src/main.ts" 0 2>"$WORK_DIR/server.log" &
SERVER_PID=$!
BASE_URL=""
for _ in $(seq 1 100); do
  BASE_URL="$(grep -o 'http://127.0.0.1:[0-9]*/v1' "$WORK_DIR/server.log" || true)"
  [[ -n "$BASE_URL" ]] && break
  sleep 0.1
done
if [[ -z "$BASE_URL" ]]; then
  echo "e2e FAILED: the server did not start" >&2
  cat "$WORK_DIR/server.log" >&2
  exit 1
fi

# One request per conversation: a distinct system prompt each, so no
# process is reused and every request launches with its own flags.
ask() {
  curl -sS --max-time 60 "$BASE_URL/messages" -H 'content-type: application/json' -d "$1"
}
body() {
  printf '{"model":"claude-haiku-4-5","max_tokens":1024,"system":"%s","messages":[{"role":"user","content":"magic word"}]%s}' "$1" "$2"
}

STREAMED="$(ask "$(body streamed ',"stream":true')")"
WHOLE="$(ask "$(body whole '')")"
: >"$CLAUDE_STUB_ARGV_FILE"
ask "$(body off ',"thinking":{"type":"disabled"}')" >/dev/null
OFF_ARGV="$(grep -- '--input-format' "$CLAUDE_STUB_ARGV_FILE" | tail -1)"
ask "$(body high ',"output_config":{"effort":"high"}')" >/dev/null
HIGH_ARGV="$(grep -- '--input-format' "$CLAUDE_STUB_ARGV_FILE" | tail -1)"

echo "--- streamed ---"; echo "$STREAMED"
echo "--- whole ---"; echo "$WHOLE"
echo "--- thinking argv ---"; echo "off:  $OFF_ARGV"; echo "high: $HIGH_ARGV"
echo "---------------------"

fail() { echo "e2e FAILED: $1" >&2; cat "$WORK_DIR/server.log" >&2; exit 1; }
grep -q 'event: message_stop' <<<"$STREAMED" && grep -q 'PORT-OK' <<<"$STREAMED" ||
  fail "expected a streamed reply with PORT-OK"
grep -q '"stop_reason":"end_turn"' <<<"$WHOLE" && grep -q 'PORT-OK' <<<"$WHOLE" ||
  fail "expected a whole message with PORT-OK"
grep -q '"--thinking","disabled"' <<<"$OFF_ARGV" && ! grep -q -- '--effort' <<<"$OFF_ARGV" ||
  fail "thinking disabled did not reach the CLI as --thinking disabled"
grep -q '"--max-thinking-tokens","16384","--effort","high","--thinking-display","summarized"' <<<"$HIGH_ARGV" ||
  fail "effort high did not reach the CLI as budget 16384 + effort high + summaries"
echo "e2e OK"
