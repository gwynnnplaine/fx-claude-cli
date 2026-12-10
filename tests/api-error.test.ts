import { Option } from "effect";
import { describe, expect, it } from "vite-plus/test";
import { apiErrorOf, apiErrorOfCliResult } from "../src/api-error";
import {
  CliRequirementError,
  CliResultError,
  HistoryImportError,
  InactivityTimeout,
  ProcessExited,
  UsageCreditsChargeError,
} from "../src/errors";

describe("apiErrorOfCliResult", () => {
  it("passes on the status, type and message of an API error the CLI quotes", () => {
    expect(
      apiErrorOfCliResult(
        'API Error: 529 {"type":"error","error":{"type":"overloaded_error","message":"Overloaded"}}',
      ),
    ).toEqual({ status: 529, type: "overloaded_error", message: "Overloaded", shouldRetry: true });
  });

  it("names the type by the status when the body is not the API's", () => {
    expect(apiErrorOfCliResult("API Error: 429 Too many requests")).toEqual({
      status: 429,
      type: "rate_limit_error",
      message: "Too many requests",
      shouldRetry: true,
    });
    expect(apiErrorOfCliResult("API Error: 418 teapot")).toMatchObject({
      status: 418,
      type: "api_error",
    });
  });

  it("keeps an unknown error type off the client", () => {
    expect(
      apiErrorOfCliResult(
        'API Error: 400 {"type":"error","error":{"type":"novel_error","message":"no"}}',
      ),
    ).toMatchObject({ status: 400, type: "invalid_request_error", message: "no" });
  });

  it("reports a context overflow as the API does, so the client compacts", () => {
    expect(apiErrorOfCliResult("Prompt is too long")).toEqual({
      status: 400,
      type: "invalid_request_error",
      message: "Prompt is too long",
      shouldRetry: false,
    });
  });

  it("reports a usage-credit rejection as billing, not to be retried", () => {
    const error = apiErrorOfCliResult("Third-party apps now draw from your extra usage.");
    expect(error).toMatchObject({ status: 402, type: "billing_error", shouldRetry: false });
    expect(error.message).toMatch(/^Claude billing:/);
  });

  it("reports anything else as a retryable server error", () => {
    expect(apiErrorOfCliResult("something broke")).toEqual({
      status: 500,
      type: "api_error",
      message: "something broke",
      shouldRetry: true,
    });
  });
});

describe("apiErrorOf", () => {
  it("reads a CLI result through its text", () => {
    expect(apiErrorOf(new CliResultError({ message: "API Error: 401 bad key" }))).toMatchObject({
      status: 401,
      type: "authentication_error",
    });
  });

  it("does not retry what a retry cannot fix", () => {
    expect(apiErrorOf(new UsageCreditsChargeError({ message: "charged" }))).toEqual({
      status: 402,
      type: "billing_error",
      message: "charged",
      shouldRetry: false,
    });
    expect(
      apiErrorOf(new CliRequirementError({ reason: "NotInstalled", message: "install claude" })),
    ).toMatchObject({ status: 500, shouldRetry: false });
  });

  it("reports a silent CLI as a timeout", () => {
    expect(apiErrorOf(new InactivityTimeout({ seconds: 5 }))).toMatchObject({
      status: 504,
      type: "timeout_error",
      shouldRetry: true,
    });
  });

  it("retries a process that went away or refused the history", () => {
    expect(apiErrorOf(new HistoryImportError({ message: "refused" }))).toEqual({
      status: 500,
      type: "api_error",
      message: "refused",
      shouldRetry: true,
    });
    expect(
      apiErrorOf(new ProcessExited({ exitCode: Option.some(1), stderrTail: "" })),
    ).toMatchObject({ status: 500, shouldRetry: true });
  });
});
