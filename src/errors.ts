/**
 * Expected failures of an episode. Each carries the `message` the client
 * gets as the API error (`src/api-error.ts`), so it says what failed and
 * what to do.
 */

import { Data, Option } from "effect";

/** The installed CLI or its environment cannot provide what the server needs. */
export class CliRequirementError extends Data.TaggedError("CliRequirementError")<{
  readonly reason: "NotInstalled" | "VersionTooOld" | "RestrictedMode";
  readonly message: string;
}> {}

/** The CLI process could not be started. */
export class CliSpawnError extends Data.TaggedError("CliSpawnError")<{
  readonly message: string;
}> {}

/** The private runtime directory or a file in it could not be written. */
export class RuntimeDirectoryError extends Data.TaggedError("RuntimeDirectoryError")<{
  readonly operation: "CreateDirectory" | "StageSystemPrompt";
  readonly message: string;
}> {}

/** The CLI process ended; what is left of its inbox has been read. */
export class ProcessExited extends Data.TaggedError("ProcessExited")<{
  /** None when the process was killed by a signal or its exit was not seen. */
  readonly exitCode: Option.Option<number>;
  /** The most recent stderr output, possibly empty. */
  readonly stderrTail: string;
}> {
  override get message(): string {
    const code = Option.match(this.exitCode, {
      onNone: () => "no exit code",
      onSome: (exitCode) => `code ${exitCode}`,
    });
    const stderr = this.stderrTail.trim();
    return stderr.length > 0
      ? `Claude CLI exited with ${code}: ${stderr}`
      : `Claude CLI exited unexpectedly with ${code}`;
  }
}

/** A message was written to a CLI process that has already ended. */
export class ProcessGone extends Data.TaggedError("ProcessGone")<{
  readonly message: string;
}> {}

/**
 * A fresh process did not take the conversation as sent: it asked the model
 * about a held message, or did not confirm one in time.
 */
export class HistoryImportError extends Data.TaggedError("HistoryImportError")<{
  readonly message: string;
}> {}

/** The CLI ended the turn with an error `result`. */
export class CliResultError extends Data.TaggedError("CliResultError")<{
  readonly message: string;
}> {}

/**
 * A model call was charged to usage credits instead of plan limits, and
 * `FX_CLAUDE_CLI_ALLOW_USAGE_CREDITS` is not set.
 */
export class UsageCreditsChargeError extends Data.TaggedError("UsageCreditsChargeError")<{
  readonly message: string;
}> {}

/**
 * What the CLI streamed of an API message is not what it recorded of the
 * same message, so what the client received cannot be trusted; above all a tool
 * call's arguments.
 */
export class StreamMismatchError extends Data.TaggedError("StreamMismatchError")<{
  readonly message: string;
}> {}

/**
 * The CLI wrote nothing to stdout for the idle timeout (five minutes) while
 * a request was waiting for it.
 */
export class InactivityTimeout extends Data.TaggedError("InactivityTimeout")<{
  readonly seconds: number;
}> {
  override get message(): string {
    return `Claude CLI stalled: it timed out after ${this.seconds} seconds without output and was stopped. Retry the request.`;
  }
}

/** Every expected way an episode fails. */
export type EpisodeError =
  | CliRequirementError
  | CliSpawnError
  | RuntimeDirectoryError
  | ProcessExited
  | ProcessGone
  | HistoryImportError
  | CliResultError
  | UsageCreditsChargeError
  | StreamMismatchError
  | InactivityTimeout;
