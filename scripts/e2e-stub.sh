#!/usr/bin/env bash
# End-to-end smoke through the bundled fx mod over HTTP, with the
# deterministic Claude CLI stub: no credentials or model calls needed.
#
# Exercises what fx does: run the mod's auth command, which starts the
# server and prints the token; then the Messages API over HTTP (streamed
# and not) with that token, a CLI process spawn, stream-json parsing, and
# the client's thinking settings reaching the CLI as flags. Also: a request
# without the token is refused, and a second auth run reuses the server.
set -euo pipefail

REPO="$(cd "$(dirname "$0")/.." && pwd)"
STUB_DIR="$(mktemp -d)"
WORK_DIR="$(mktemp -d)"
PORT="$(node -e 'const s=require("net").createServer().listen(0,"127.0.0.1",()=>{console.log(s.address().port);s.close()})')"
BASE_URL="http://127.0.0.1:$PORT/v1"
server_pids() { lsof -nP -t -iTCP:"$PORT" -sTCP:LISTEN 2>/dev/null || true; }
cleanup() {
  local pids
  pids="$(server_pids)"
  if [[ -n "$pids" ]]; then
    kill $pids 2>/dev/null
    for _ in $(seq 1 50); do kill -0 $pids 2>/dev/null || break; sleep 0.1; done
  fi
  rm -rf "$STUB_DIR" "$WORK_DIR"
}
trap cleanup EXIT

# Run the mod from a copy outside the repo, as fx installs it, so a bundle
# that still imports a package from node_modules fails here.
MOD_DIR="$WORK_DIR/mod"
cp -R "$REPO/mod" "$MOD_DIR"
cp "$REPO/tests/e2e/claude-stub.cjs" "$STUB_DIR/claude"
chmod +x "$STUB_DIR/claude"

# The token file, the server log and the traces all go under the state
# directory; keep this run's out of the user's own.
export XDG_STATE_HOME="$WORK_DIR/state"
export CLAUDE_STUB_ARGV_FILE="$WORK_DIR/argv.jsonl"
export PATH="$STUB_DIR:$PATH"
SERVER_LOG="$XDG_STATE_HOME/fx-claude-cli/server.log"

fail() { echo "e2e FAILED: $1" >&2; cat "$SERVER_LOG" >&2 2>/dev/null || true; exit 1; }

FIRST_AUTH="$(cd "$MOD_DIR" && node fx-claude-cli.mjs fx-auth "$PORT")" || fail "the auth command failed"
TOKEN="$(node -e 'const t=JSON.parse(process.argv[1]);if(!(t.expires_at>Date.now()/1000))process.exit(1);console.log(t.token)' "$FIRST_AUTH")" ||
  fail "the auth command printed no token with a future expires_at: $FIRST_AUTH"
[[ "$TOKEN" == "$(cat "$XDG_STATE_HOME/fx-claude-cli/access-token")" ]] || fail "the printed token is not the token file's"
[[ "$(stat -f %Lp "$XDG_STATE_HOME/fx-claude-cli/access-token" 2>/dev/null || stat -c %a "$XDG_STATE_HOME/fx-claude-cli/access-token")" == 600 ]] ||
  fail "the token file is not owner-only"
FIRST_PIDS="$(server_pids)"
[[ -n "$FIRST_PIDS" ]] || fail "the auth command returned, but no server listens on $PORT"
SECOND_AUTH="$(cd "$MOD_DIR" && node fx-claude-cli.mjs fx-auth "$PORT")" || fail "the second auth command failed"
grep -q "\"token\":\"$TOKEN\"" <<<"$SECOND_AUTH" || fail "the second auth run printed another token"
[[ "$(server_pids)" == "$FIRST_PIDS" ]] || fail "the second auth run started another server"

UNAUTHORIZED="$(curl -sS --max-time 10 -w ' %{http_code}' "$BASE_URL/models")"
grep -q '"authentication_error"' <<<"$UNAUTHORIZED" && grep -q ' 401$' <<<"$UNAUTHORIZED" ||
  fail "a request without the token was not refused with 401: $UNAUTHORIZED"

# One request per conversation: a distinct system prompt each, so no
# process is reused and every request launches with its own flags.
ask() {
  curl -sS --max-time 60 "$BASE_URL/messages" -H "authorization: Bearer $TOKEN" -H 'content-type: application/json' -d "$1"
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

grep -q 'event: message_stop' <<<"$STREAMED" && grep -q 'PORT-OK' <<<"$STREAMED" ||
  fail "expected a streamed reply with PORT-OK"
grep -q '"stop_reason":"end_turn"' <<<"$WHOLE" && grep -q 'PORT-OK' <<<"$WHOLE" ||
  fail "expected a whole message with PORT-OK"
grep -q '"--thinking","disabled"' <<<"$OFF_ARGV" && ! grep -q -- '--effort' <<<"$OFF_ARGV" ||
  fail "thinking disabled did not reach the CLI as --thinking disabled"
grep -q '"--max-thinking-tokens","16384","--effort","high","--thinking-display","summarized"' <<<"$HIGH_ARGV" ||
  fail "effort high did not reach the CLI as budget 16384 + effort high + summaries"
echo "e2e OK"
