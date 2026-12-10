/**
 * Drop the server's own knobs before any test runs.
 *
 * Every `FX_CLAUDE_CLI_*` variable changes what the provider does, and the
 * shell that runs the server may export them. Tests that need a knob set
 * it themselves (and restore it), so clearing the environment here can only
 * remove ambient state.
 */
for (const key of Object.keys(process.env)) {
  if (key.startsWith("FX_CLAUDE_CLI_")) delete process.env[key];
}
