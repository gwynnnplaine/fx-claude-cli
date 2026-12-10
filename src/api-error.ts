/**
 * An episode's failure as the Messages API reports one: an HTTP status, an
 * error type the client's retry logic knows, and a message.
 *
 * The CLI runs with `CLAUDE_CODE_MAX_RETRIES=0`, so an API error reaches its
 * `result` as Claude Code words it (`API Error: 529 {...}`); the status and
 * the type are passed on, and the client retries or compacts as it would
 * against the API. Statuses and types follow
 * https://docs.anthropic.com/en/api/errors.
 *
 * Pure.
 */

import { Option, Schema } from "effect";
import type { EpisodeError } from "./errors.ts";
import { describeUsageCreditsRejection } from "./usage-credits.ts";

/** The error types of the Messages API. */
export type ApiErrorType =
  | "invalid_request_error"
  | "authentication_error"
  | "billing_error"
  | "permission_error"
  | "not_found_error"
  | "request_too_large"
  | "rate_limit_error"
  | "api_error"
  | "timeout_error"
  | "overloaded_error";

/** One failure, as the API would answer it. */
export interface ApiError {
  readonly status: number;
  readonly type: ApiErrorType;
  readonly message: string;
  /** False tells the client not to retry (the API's `x-should-retry` header). */
  readonly shouldRetry: boolean;
}

const TYPE_OF_STATUS: Readonly<Record<number, ApiErrorType>> = {
  400: "invalid_request_error",
  401: "authentication_error",
  402: "billing_error",
  403: "permission_error",
  404: "not_found_error",
  413: "request_too_large",
  429: "rate_limit_error",
  500: "api_error",
  504: "timeout_error",
  529: "overloaded_error",
};

const isApiErrorType = (value: unknown): value is ApiErrorType =>
  Object.values(TYPE_OF_STATUS).some((type) => type === value);

/** Anthropic's wording of a request larger than the model's context window. */
const OVERFLOW = [/prompt is too long/i, /input length and .?max_tokens.? exceed context limit/i];

/** Claude Code's rendering of an API error: `API Error: 529 {json}` or `API Error: 529 text`. */
const CLI_API_ERROR = /API Error: (\d{3})\s+([\s\S]*)$/;

/** The API's error body, as Claude Code quotes it. */
const ErrorBody = Schema.fromJsonString(
  Schema.Struct({ error: Schema.Struct({ type: Schema.String, message: Schema.String }) }),
);

const decodeErrorBody = Schema.decodeUnknownOption(ErrorBody);

const fromBody = (status: number, body: string): ApiError => {
  const fallback = TYPE_OF_STATUS[status] ?? "api_error";
  return Option.match(decodeErrorBody(body), {
    onNone: () => ({ status, type: fallback, message: body.trim(), shouldRetry: true }),
    onSome: ({ error }) => ({
      status,
      type: isApiErrorType(error.type) ? error.type : fallback,
      message: error.message,
      shouldRetry: true,
    }),
  });
};

/** The CLI's error `result` text as the API error it reports. */
export function apiErrorOfCliResult(text: string): ApiError {
  const billing = describeUsageCreditsRejection(text);
  if (billing !== undefined)
    return { status: 402, type: "billing_error", message: billing, shouldRetry: false };
  const match = CLI_API_ERROR.exec(text);
  if (match !== null) return fromBody(Number(match[1]), match[2] ?? "");
  if (OVERFLOW.some((pattern) => pattern.test(text)))
    return { status: 400, type: "invalid_request_error", message: text, shouldRetry: false };
  return { status: 500, type: "api_error", message: text, shouldRetry: true };
}

/** An episode's failure as the API error the client gets. */
export function apiErrorOf(error: EpisodeError): ApiError {
  switch (error._tag) {
    case "CliResultError":
      return apiErrorOfCliResult(error.message);
    case "UsageCreditsChargeError":
      return { status: 402, type: "billing_error", message: error.message, shouldRetry: false };
    case "InactivityTimeout":
      return { status: 504, type: "timeout_error", message: error.message, shouldRetry: true };
    case "CliRequirementError":
      return { status: 500, type: "api_error", message: error.message, shouldRetry: false };
    case "CliSpawnError":
    case "RuntimeDirectoryError":
    case "ProcessExited":
    case "ProcessGone":
    case "StreamMismatchError":
    case "HistoryImportError":
      return { status: 500, type: "api_error", message: error.message, shouldRetry: true };
  }
}
