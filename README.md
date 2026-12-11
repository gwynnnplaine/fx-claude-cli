# fx-claude-cli

Use your Claude Pro or Max subscription in [fx](https://fx.sh). An fx mod that serves the Anthropic Messages API on `127.0.0.1` through the official `claude` CLI, which keeps your login. fx starts the server when it needs it.

> [!NOTE]
> **AI-maintained.** Written and maintained by AI coding agents, with a human reviewing. Read the code before you trust it.

## Install

You need macOS or Linux, Node 22.18+, and Claude Code 2.1.292+ logged in (`claude auth login`).

Turn on fx mods and pick the connection in `~/.fx/settings.json`:

```json
{
  "experimental": { "mods": true },
  "provider": "claude",
  "models": { "claude": "claude-sonnet-5" }
}
```

Then:

```bash
fx mod add https://github.com/gwynnnplaine/fx-claude-cli@mod
```

Update with `fx mod update --yes claude-cli`, then `kill $(lsof -t -iTCP:7878 -sTCP:LISTEN)` so fx starts the new server.

If `~/.fx/settings.json` also has a `providers.claude` entry, fx uses that and ignores the mod.

## More

- [docs/internals.md](docs/internals.md): how it works, configuration, traces, development.
- Logs: `~/.local/state/fx-claude-cli/server.log`.

## License

MIT. Started from [`dmmulroy/pi-claude-cli`](https://github.com/dmmulroy/pi-claude-cli), whose Claude process core it still builds on.
