/**
 * The provider as an Anthropic Messages API server on loopback, for clients
 * that are not pi, such as fx.
 *
 * A second host beside `index.ts`: it serves the same episodes through the
 * same `ProviderRuntime.startEpisode`, so the process pool, the held tool
 * calls and the history import behave exactly as they do for pi. This
 * module only translates: a request is decoded into a pi model call
 * (`messages-request.ts`) and pi's stream is encoded as the reply
 * (`messages-reply.ts`).
 *
 * | Route              | Reply                                              |
 * | ------------------ | -------------------------------------------------- |
 * | `POST /v1/messages`| One model call; events with `stream`, else JSON    |
 * | `GET /v1/models`   | The account's models, as Claude Code lists them    |
 *
 * The server listens on 127.0.0.1 only and asks for no key: any local
 * process can spend the subscription through it, as it can through `claude`.
 */

import { randomUUID } from "node:crypto";
import http from "node:http";
import type { AddressInfo } from "node:net";
import {
  type Api,
  type AssistantMessageEvent,
  createAssistantMessageEventStream,
  type Model,
} from "@earendil-works/pi-ai";
import { Result } from "effect";
import type { ProviderRuntime } from "../provider-runtime.ts";
import { decodeMessagesCall } from "./messages-request.ts";
import {
  createMessagesStreamEncoder,
  type MessagesError,
  messagesErrorOf,
  messagesReplyMessage,
} from "./messages-reply.ts";

/** The models the server offers; `GET /v1/models` lists them and a call names one. */
export interface ModelCatalogue {
  readonly list: () => Promise<ReadonlyArray<Model<Api>>>;
}

/** A running server. */
export interface MessagesServer {
  /** The base URL a client configures, `/v1` included. */
  readonly baseUrl: string;
  /** Stop accepting requests and end the ones in flight. */
  readonly close: () => Promise<void>;
}

/** A request body larger than this is refused; images are the large part. */
const MAX_BODY_BYTES = 64 * 1024 * 1024;

type Reply = (status: number, body: unknown) => void;

const errorBody = (error: Pick<MessagesError, "type" | "message">, requestId: string) => ({
  type: "error",
  error: { type: error.type, message: error.message },
  request_id: requestId,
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

/**
 * Serve one `POST /v1/messages`. The reply's status is chosen at the first
 * pi event: a call that fails before the model starts answers with the
 * error's status and JSON body; once events flow, a failure is an `error`
 * event, as the API sends one mid-stream.
 */
async function serveMessages(
  request: http.IncomingMessage,
  response: http.ServerResponse,
  requestId: string,
  runtime: ProviderRuntime,
  catalogue: ModelCatalogue,
  reply: Reply,
  note: (fields: Record<string, string | number>) => void,
): Promise<void> {
  const body = await readBody(request);
  if (Result.isFailure(body))
    return reply(
      400,
      errorBody({ type: "invalid_request_error", message: body.failure }, requestId),
    );
  const json = parseJson(body.success);
  if (Result.isFailure(json))
    return reply(
      400,
      errorBody(
        { type: "invalid_request_error", message: `The body is not JSON: ${json.failure}` },
        requestId,
      ),
    );
  const call = decodeMessagesCall(json.success);
  if (Result.isFailure(call))
    return reply(
      400,
      errorBody({ type: "invalid_request_error", message: call.failure.message }, requestId),
    );

  const abort = new AbortController();
  response.on("close", () => {
    if (!response.writableFinished) abort.abort();
  });

  const models = await catalogue.list();
  const model = models.find((each) => each.id === call.success.modelId);
  if (model === undefined)
    return reply(
      404,
      errorBody(
        {
          type: "invalid_request_error",
          message: `model ${call.success.modelId} is not one of this Claude account's models: ${models.map((each) => each.id).join(", ")}. GET /v1/models lists them.`,
        },
        requestId,
      ),
    );
  note({
    model: model.id,
    session: call.success.sessionId,
    reasoning: call.success.reasoning ?? "off",
  });

  const piStream = createAssistantMessageEventStream();
  runtime.startEpisode(piStream, model, call.success.context, {
    sessionId: call.success.sessionId,
    ...(call.success.reasoning === undefined ? {} : { reasoning: call.success.reasoning }),
    signal: abort.signal,
  });

  const settle = (event: AssistantMessageEvent): void => {
    if (event.type === "done") note({ stop: event.reason });
    if (event.type === "error") note({ stop: event.reason, error: event.error.errorMessage ?? "" });
  };

  if (call.success.reply === "message") {
    for await (const event of piStream) {
      settle(event);
      if (event.type === "done") return reply(200, messagesReplyMessage(event.message, requestId));
      if (event.type === "error") {
        if (event.reason === "aborted") return;
        const error = messagesErrorOf(event.error);
        return reply(error.status, errorBody(error, requestId));
      }
    }
    return;
  }

  const encoder = createMessagesStreamEncoder(requestId);
  for await (const event of piStream) {
    settle(event);
    if (!response.headersSent) {
      if (event.type === "error") {
        if (event.reason === "aborted") return;
        const error = messagesErrorOf(event.error);
        return reply(error.status, errorBody(error, requestId));
      }
      response.writeHead(200, {
        "content-type": "text/event-stream",
        "cache-control": "no-cache",
        "request-id": requestId,
      });
    }
    for (const wire of encoder.encode(event))
      response.write(
        `event: ${wire.type}\ndata: ${JSON.stringify(wire.type === "error" ? { ...wire, request_id: requestId } : wire)}\n\n`,
      );
  }
  response.end();
}

/**
 * Listen on `127.0.0.1:port` and serve Messages API calls on `runtime`.
 *
 * @param port - 0 picks a free port; `baseUrl` names the one chosen.
 * @param log - One line per request: its id, route, status, model, session, stop reason and duration.
 */
export function startMessagesServer(
  port: number,
  runtime: ProviderRuntime,
  catalogue: ModelCatalogue,
  log: (line: string) => void,
): Promise<MessagesServer> {
  const sockets = new Set<import("node:net").Socket>();
  const server = http.createServer((request, response) => {
    const requestId = `req_${randomUUID().replaceAll("-", "")}`;
    const startedAt = Date.now();
    const fields: Record<string, string | number> = {};
    const note = (more: Record<string, string | number>) => Object.assign(fields, more);
    const reply: Reply = (status, body) => {
      if (response.headersSent) return void response.end();
      response
        .writeHead(status, { "content-type": "application/json", "request-id": requestId })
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
    const served =
      request.method === "POST" && path === "/v1/messages"
        ? serveMessages(request, response, requestId, runtime, catalogue, reply, note)
        : request.method === "GET" && path === "/v1/models"
          ? catalogue.list().then((models) =>
              reply(200, {
                data: models.map((model) => ({
                  type: "model",
                  id: model.id,
                  display_name: model.name,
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
                    type: "invalid_request_error",
                    message: `${request.method} ${path} is not served. Use POST /v1/messages or GET /v1/models.`,
                  },
                  requestId,
                ),
              ),
            );
    served.catch((cause: unknown) => {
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
        close: () =>
          new Promise((closed) => {
            for (const socket of sockets) socket.destroy();
            server.close(() => closed());
          }),
      });
    });
  });
}
