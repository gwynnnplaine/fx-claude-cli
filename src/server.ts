/**
 * The Anthropic Messages API on loopback, served by Claude CLI processes.
 *
 * | Route               | Reply                                             |
 * | ------------------- | ------------------------------------------------- |
 * | `POST /v1/messages` | One model call; events with `stream`, else JSON   |
 * | `GET /v1/models`    | The account's models, as Claude Code lists them   |
 *
 * A request is decoded once (`src/messages.ts`) and served by one episode
 * (`src/provider-runtime.ts`). The status is chosen when the reply starts: a
 * request that fails before the model streams anything gets the error's
 * status and JSON body, as the API answers one; once events flow, a failure
 * is an `error` event, as the API sends one mid-stream.
 *
 * The server listens on 127.0.0.1 only, and every route asks for the access
 * token (`src/access-token.ts`) as `Authorization: Bearer <token>`. Without
 * it, another local process or a web page posting to loopback could spend
 * the subscription; with it, only a process that can read the owner-only
 * token file can.
 */

import { randomUUID } from "node:crypto";
import http from "node:http";
import type { AddressInfo, Socket } from "node:net";
import { Result } from "effect";
import { isAuthorized } from "./access-token.ts";
import type { AccountModel } from "./account-models.ts";
import type { ApiError } from "./api-error.ts";
import { decodeMessagesCall } from "./messages.ts";
import type { ProviderRuntime } from "./provider-runtime.ts";

/** The models the server lists; a request may name any model the CLI takes. */
export interface ModelCatalogue {
  readonly list: () => Promise<ReadonlyArray<AccountModel>>;
}

/** The token every request must carry, and the file it came from, which the 401 names. */
export interface Access {
  readonly token: string;
  readonly file: string;
}

/** A running server. */
export interface MessagesServer {
  /** The base URL a client configures, `/v1` included. */
  readonly baseUrl: string;
  /**
   * Stop accepting requests, hang up on the ones in flight (which aborts
   * their episodes), and resolve once every request has settled, so an
   * episode that already sent `message_stop` finishes its work first.
   */
  readonly close: () => Promise<void>;
}

/** A request body larger than this is refused; images are the large part. */
const MAX_BODY_BYTES = 64 * 1024 * 1024;

type Reply = (status: number, body: unknown, headers?: Readonly<Record<string, string>>) => void;

const errorBody = (error: Pick<ApiError, "type" | "message">, requestId: string) => ({
  type: "error",
  error: { type: error.type, message: error.message },
  request_id: requestId,
});

const invalidRequest = (message: string): Pick<ApiError, "type" | "message"> => ({
  type: "invalid_request_error",
  message,
});

const readBody = (request: http.IncomingMessage): Promise<Result.Result<string, string>> =>
  new Promise((resolve) => {
    const chunks: Buffer[] = [];
    let size = 0;
    request.on("data", (chunk: Buffer) => {
      size += chunk.length;
      if (size > MAX_BODY_BYTES) {
        resolve(Result.fail(`The request body is larger than ${MAX_BODY_BYTES} bytes.`));
        request.destroy();
        return;
      }
      chunks.push(chunk);
    });
    request.on("end", () => resolve(Result.succeed(Buffer.concat(chunks).toString("utf8"))));
    request.on("error", (error) => resolve(Result.fail(error.message)));
  });

const parseJson = (text: string): Result.Result<unknown, string> => {
  try {
    const value: unknown = JSON.parse(text);
    return Result.succeed(value);
  } catch (error) {
    return Result.fail(error instanceof Error ? error.message : String(error));
  }
};

const sse = (event: { readonly type: string }): string =>
  `event: ${event.type}\ndata: ${JSON.stringify(event)}\n\n`;

/** Serve one `POST /v1/messages`. */
async function serveMessages(
  request: http.IncomingMessage,
  response: http.ServerResponse,
  requestId: string,
  runtime: ProviderRuntime,
  reply: Reply,
  note: (fields: Record<string, string | number>) => void,
): Promise<void> {
  const body = await readBody(request);
  if (Result.isFailure(body)) return reply(413, errorBody(invalidRequest(body.failure), requestId));
  const json = parseJson(body.success);
  if (Result.isFailure(json))
    return reply(
      400,
      errorBody(invalidRequest(`The body is not JSON: ${json.failure}`), requestId),
    );
  const decoded = decodeMessagesCall(json.success);
  if (Result.isFailure(decoded))
    return reply(400, errorBody(invalidRequest(decoded.failure.message), requestId));
  const call = decoded.success;
  note({
    model: call.modelId,
    conversation: call.conversation,
    thinking: call.thinking.kind === "enabled" ? call.thinking.effort : "off",
  });

  /**
   * A client that hangs up before the answer ends abandons the episode. The
   * response ends with the `message_stop` event, so a client that hangs up on
   * reading it, as fx does, has the whole answer and abandons nothing.
   */
  const abort = new AbortController();
  response.on("close", () => {
    if (!response.writableFinished) abort.abort();
  });
  const emit = (events: ReadonlyArray<{ readonly type: string }>): void => {
    if (call.reply === "message" || events.length === 0) return;
    if (!response.headersSent)
      response.writeHead(200, {
        "content-type": "text/event-stream",
        "cache-control": "no-cache",
        "request-id": requestId,
      });
    for (const event of events) {
      response.write(sse(event));
      if (event.type === "message_stop") response.end();
    }
  };

  const outcome = await runtime.serve(
    call,
    `msg_${requestId.slice("req_".length)}`,
    emit,
    abort.signal,
  );
  switch (outcome._tag) {
    case "Aborted":
      return;
    case "Completed":
      note({ stop: outcome.message.stop_reason });
      return call.reply === "message" ? reply(200, outcome.message) : undefined;
    case "Failed": {
      const { error } = outcome;
      note({ status: error.status, error: error.message });
      if (!response.headersSent)
        return reply(error.status, errorBody(error, requestId), {
          "x-should-retry": String(error.shouldRetry),
        });
      response.write(sse(errorBody(error, requestId)));
      return void response.end();
    }
  }
}

/**
 * Listen on `127.0.0.1:port` and serve Messages API calls on `runtime`.
 *
 * @param port - 0 picks a free port; `baseUrl` names the one chosen.
 * @param log - One line per request: its id, route, status, model, conversation, stop reason and duration.
 */
export function startMessagesServer(
  port: number,
  runtime: ProviderRuntime,
  catalogue: ModelCatalogue,
  log: (line: string) => void,
  access: Access,
): Promise<MessagesServer> {
  const sockets = new Set<Socket>();
  const inFlight = new Set<Promise<void>>();
  const server = http.createServer((request, response) => {
    const requestId = `req_${randomUUID().replaceAll("-", "")}`;
    const startedAt = Date.now();
    const fields: Record<string, string | number> = {};
    const note = (more: Record<string, string | number>) => Object.assign(fields, more);
    const reply: Reply = (status, body, headers = {}) => {
      if (response.headersSent) return void response.end();
      response
        .writeHead(status, {
          "content-type": "application/json",
          "request-id": requestId,
          ...headers,
        })
        .end(JSON.stringify(body));
    };
    response.on("close", () => {
      const detail = Object.entries(fields)
        .map(([key, value]) => `${key}=${JSON.stringify(value)}`)
        .join(" ");
      log(
        `${requestId} ${request.method} ${request.url} ${response.statusCode}${response.writableFinished ? "" : " (client closed)"} ${detail} ${Date.now() - startedAt}ms`,
      );
    });

    const path = (request.url ?? "").split("?")[0];
    const served = !isAuthorized(request.headers.authorization, access.token)
      ? Promise.resolve(
          reply(
            401,
            errorBody(
              {
                type: "authentication_error",
                message: `${request.method} ${path} needs Authorization: Bearer <token>, with the token in ${access.file}. fx sends it through the claude-cli mod's auth command.`,
              },
              requestId,
            ),
          ),
        )
      : request.method === "POST" && path === "/v1/messages"
        ? serveMessages(request, response, requestId, runtime, reply, note)
        : request.method === "GET" && path === "/v1/models"
          ? catalogue.list().then((models) =>
              reply(200, {
                data: models.map((model) => ({
                  type: "model",
                  id: model.id,
                  display_name: model.displayName,
                  created_at: "1970-01-01T00:00:00Z",
                })),
                has_more: false,
                first_id: models[0]?.id ?? null,
                last_id: models.at(-1)?.id ?? null,
              }),
            )
          : Promise.resolve(
              reply(
                404,
                errorBody(
                  {
                    type: "not_found_error",
                    message: `${request.method} ${path} is not served. Use POST /v1/messages or GET /v1/models.`,
                  },
                  requestId,
                ),
              ),
            );
    const settled = served.catch((cause: unknown) => {
      const message = cause instanceof Error ? cause.message : String(cause);
      note({ error: message });
      reply(
        500,
        errorBody(
          { type: "api_error", message: `The server failed to answer: ${message}` },
          requestId,
        ),
      );
    });
    inFlight.add(settled);
    void settled.then(() => inFlight.delete(settled));
  });
  server.on("connection", (socket) => {
    sockets.add(socket);
    socket.once("close", () => sockets.delete(socket));
  });

  return new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(port, "127.0.0.1", () => {
      // SAFETY: a server listening on a TCP port reports an AddressInfo, not a pipe name.
      const { port: chosen } = server.address() as AddressInfo;
      resolve({
        baseUrl: `http://127.0.0.1:${chosen}/v1`,
        close: async () => {
          const listening = new Promise<void>((closed) => server.close(() => closed()));
          for (const socket of sockets) socket.destroy();
          await Promise.all([listening, ...inFlight]);
        },
      });
    });
  });
}
