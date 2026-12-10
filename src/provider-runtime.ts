/**
 * The server's Effect runtime and its boundary with the HTTP server.
 *
 * One runtime serves every request. It is built on the first request and
 * disposed when the server stops, which ends every CLI process.
 *
 * `serve` runs one episode as one fiber; the client going away interrupts
 * it; and its single exit becomes exactly one `EpisodeOutcome`. That holds
 * when the runtime itself fails to build, in which case the episode never
 * starts.
 */

import { Cause, type Crypto, Effect, Exit, Layer, ManagedRuntime, Option } from "effect";
import { type ApiError, apiErrorOf } from "./api-error.ts";
import { claudeCliLayerWithoutDependencies } from "./claude-cli.ts";
import {
  ClaudeProcessPool,
  claudeProcessPoolLayerWithoutDependencies,
} from "./claude-process-pool.ts";
import { runEpisode } from "./episode.ts";
import type { EpisodeError } from "./errors.ts";
import type { MessagesCall } from "./messages.ts";
import { nodeChildProcessSpawnerLayer, nodeCryptoLayer } from "./node-platform.ts";
import { ProviderConfig, providerConfigLayer } from "./provider-config.ts";
import { createReply, type MessagesStreamEvent, type ReplyMessage } from "./reply.ts";
import { RuntimeDirectory, runtimeDirectoryLayer } from "./runtime-directory.ts";
import { createToolNameMap } from "./tool-mapping.ts";
import { tracingLayer } from "./tracing.ts";

/** The services an episode runs on. */
export type ProviderServices =
  | ProviderConfig
  | RuntimeDirectory
  | ClaudeProcessPool
  | Crypto.Crypto;

/** How one request ended. */
export type EpisodeOutcome =
  /** The reply ended; for a request without `stream`, this is it. */
  | { readonly _tag: "Completed"; readonly message: ReplyMessage }
  | { readonly _tag: "Failed"; readonly error: ApiError }
  /** The client went away; nothing more is sent. */
  | { readonly _tag: "Aborted" };

/** The runtime as the HTTP server sees it: no Effect types. */
export interface ProviderRuntime {
  /**
   * Serve one request. `emit` receives the reply's events as they come, the
   * closing ones included; aborting `signal` interrupts the episode.
   *
   * @param messageId - The reply's id when the CLI streams none.
   */
  readonly serve: (
    call: MessagesCall,
    messageId: string,
    emit: (events: ReadonlyArray<MessagesStreamEvent>) => void,
    signal: AbortSignal,
  ) => Promise<EpisodeOutcome>;
  /** End every CLI process and release the runtime. It cannot be used again. */
  readonly dispose: () => Promise<void>;
}

/** Records that a runtime came up, and with what. */
const buildSpanLayer = Layer.effectDiscard(
  Effect.gen(function* () {
    const directory = yield* RuntimeDirectory;
    const config = yield* ProviderConfig;
    yield* Effect.annotateCurrentSpan({
      runtimeDirectory: directory.available ? "ready" : "unavailable",
      relay: config.relay,
      traceWire: config.traceWireDetail,
    });
  }).pipe(Effect.withSpan("ProviderRuntime.build", { root: true })),
);

/**
 * Every service over the real CLI and file system, with one `ProviderConfig`
 * for all of them: scenarios and benchmarks pass their own.
 */
export const providerLayerWith = (configLayer: Layer.Layer<ProviderConfig>) => {
  const config = Layer.fresh(configLayer);
  const cli = claudeCliLayerWithoutDependencies.pipe(
    Layer.provide(Layer.merge(nodeChildProcessSpawnerLayer, config)),
  );
  const services = Layer.mergeAll(
    config,
    runtimeDirectoryLayer,
    claudeProcessPoolLayerWithoutDependencies.pipe(Layer.provide(Layer.merge(cli, config))),
    nodeCryptoLayer,
  );
  return Layer.merge(services, buildSpanLayer.pipe(Layer.provide(services))).pipe(
    Layer.provideMerge(tracingLayer),
  );
};

/** Every service over the real CLI, file system and environment. */
export const providerLayer = providerLayerWith(providerConfigLayer);

/** A failure the episode does not expect (a defect, or a runtime that did not build). */
const defectError = (cause: Cause.Cause<unknown>): ApiError => ({
  status: 500,
  type: "api_error",
  message: `fx-claude-cli failed to serve the request: ${Cause.pretty(cause)}`,
  shouldRetry: false,
});

const outcomeOf = (exit: Exit.Exit<ReplyMessage, EpisodeError>): EpisodeOutcome => {
  if (Exit.isSuccess(exit)) return { _tag: "Completed", message: exit.value };
  if (Cause.hasInterruptsOnly(exit.cause)) return { _tag: "Aborted" };
  const error = Cause.findErrorOption(exit.cause);
  return {
    _tag: "Failed",
    error: Option.isSome(error) ? apiErrorOf(error.value) : defectError(exit.cause),
  };
};

/**
 * Start a runtime over `layer`. The layer is built on the first request; if
 * it fails, every request fails with that failure as a 500.
 */
export const startProviderRuntime = <E>(
  layer: Layer.Layer<ProviderServices, E> = providerLayer,
): ProviderRuntime => {
  const runtime = ManagedRuntime.make(Layer.orDie(layer));
  return {
    serve: (call, messageId, emit, signal) => {
      const reply = createReply(
        call.modelId,
        createToolNameMap(call.tools.map((tool) => tool.name)),
        messageId,
      );
      return runtime
        .runPromiseExit(runEpisode({ call, reply, emit }).pipe(Effect.map(() => reply.message())), {
          signal,
        })
        .then(outcomeOf);
    },
    dispose: async () => {
      await runtime
        .runPromise(
          Effect.gen(function* () {
            const pool = yield* ClaudeProcessPool;
            yield* pool.retireAll("shutdown");
          }).pipe(Effect.withSpan("ProviderRuntime.dispose", { root: true })),
        )
        .catch(() => undefined);
      await runtime.dispose();
    },
  };
};
