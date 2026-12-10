/**
 * What this provider requires of the installed Claude Code CLI.
 *
 * The client owns the prompt, tools and conversation; the CLI must honour the flags
 * and environment controls that keep its own memory, skills, settings and
 * native tools out of the way, and must host an in-band MCP server. Older
 * CLIs are not assumed to.
 */

import { Option } from "effect";

/**
 * Oldest Claude Code version this server runs on: the first whose stdin was
 * seen to take a structured history, held user messages (`shouldQuery:
 * false`) and replayed assistant messages, in order (read off the wire on
 * 2.1.292). A fresh process gets the conversation that way, and a CLI that
 * does not know `shouldQuery` would answer each replayed user message with a
 * model call. The in-band MCP server and `notifications/tools/list_changed`
 * date from 2.1.265.
 */
export const MIN_SUPPORTED_CLI_VERSION = "2.1.292";

/** The `major.minor.patch` in `claude --version` output, when there is one. */
export const parseCliVersion = (versionOutput: string): Option.Option<string> =>
  Option.fromNullOr(/(\d+\.\d+\.\d+)(?=\s|$)/.exec(versionOutput.trim())).pipe(
    Option.flatMap((match) => Option.fromUndefinedOr(match[1])),
  );

/** True when `version` is `floor` or newer. */
const isAtLeast = (version: string, floor: string): boolean => {
  const parts = version.split(".").map(Number);
  const floorParts = floor.split(".").map(Number);
  const difference = parts
    .map((part, index) => part - (floorParts[index] ?? 0))
    .find((delta) => delta !== 0);
  return difference === undefined || difference > 0;
};

/** True when `version` is `MIN_SUPPORTED_CLI_VERSION` or newer. */
export const isSupportedCliVersion = (version: string): boolean =>
  isAtLeast(version, MIN_SUPPORTED_CLI_VERSION);
