/**
 * The CLI processes of one runtime: launching them, and parking one per
 * conversation between requests.
 *
 * Every process scope is a child of this service's scope, so disposing the
 * runtime ends every process, parked or borrowed. A parked process is
 * exclusive: `take` removes it, so two calls can never share one.
 *
 * Only one call at a time owns a conversation's place in the pool: `take`
 * hands it a lease, and only the lease's holder may park. A call that runs
 * while another of the same conversation is in flight gets no lease, and its
 * process is retired when it ends instead of replacing the owner's.
 *
 * At most `maxParked` processes are parked at once (each holds hundreds of
 * megabytes); parking one more retires the longest-parked, preferring one
 * that is not inside a tool call.
 */

import {
  Clock,
  Context,
  Duration,
  Effect,
  FiberHandle,
  FiberSet,
  HashMap,
  Layer,
  Option,
  Ref,
} from "effect";
import { ClaudeCli, claudeCliLayer } from "./claude-cli.ts";
import {
  type ClaudeProcessLaunch,
  type IClaudeProcess,
  launchClaudeProcess,
  type RetireCause,
} from "./claude-process.ts";
import type { CliRequirementError, CliSpawnError } from "./errors.ts";
import { ProviderConfig, providerConfigLayer } from "./provider-config.ts";

/** One call's claim on its conversation's place in the pool. */
export interface SessionLease {
  readonly conversation: string;
  readonly token: number;
}

/** What `take` gives a call. */
export interface TakenSession {
  /** The live process parked for the session, if any. */
  readonly process: Option.Option<IClaudeProcess>;
  /** None while another call of the session holds the lease. */
  readonly lease: Option.Option<SessionLease>;
}

/** Defines the pool of CLI processes. */
export interface IClaudeProcessPool {
  /** Launch a process that lives until it is retired or the runtime is disposed. */
  readonly launch: (
    launch: ClaudeProcessLaunch,
  ) => Effect.Effect<IClaudeProcess, CliRequirementError | CliSpawnError>;
  /**
   * Remove and return the live process parked for a conversation, if any, and
   * the session's lease unless another call holds it. The caller must end
   * the lease (`park` or `endLease`).
   */
  readonly take: (conversation: string) => Effect.Effect<TakenSession>;
  /**
   * Keep a process for its conversation's next call, and retire it if nobody
   * comes back within `idle`. Ends the lease. A process already parked there
   * is retired; so is this one if the lease is no longer the session's.
   */
  readonly park: (
    lease: SessionLease,
    process: IClaudeProcess,
    idle: Duration.Duration,
  ) => Effect.Effect<void>;
  /** Give up a lease without parking. Idempotent. */
  readonly endLease: (lease: SessionLease) => Effect.Effect<void>;
  /**
   * Retire a process without waiting for it: retiring can take seconds, and
   * the client must not wait that long for an error.
   */
  readonly retireInBackground: (process: IClaudeProcess, cause: RetireCause) => Effect.Effect<void>;
  /**
   * Retire every parked process, and wait for them and for every retire
   * already running in the background to be done.
   */
  readonly retireAll: (cause: RetireCause) => Effect.Effect<void>;
}

/** Provides the pool of CLI processes. */
export class ClaudeProcessPool extends Context.Service<ClaudeProcessPool, IClaudeProcessPool>()(
  "fx-claude-cli/ClaudeProcessPool",
) {}

interface ParkedProcess {
  readonly process: IClaudeProcess;
  readonly parkedAtMillis: number;
}

/**
 * Kill every live CLI process when the server exits without the runtime having been
 * disposed. Effect finalizers cannot run in an `exit` handler, so this last
 * resort is synchronous.
 */
const killOnProcessExit = (livePids: Set<number>) =>
  Effect.acquireRelease(
    Effect.sync(() => {
      const kill = () => {
        for (const pid of livePids) {
          try {
            process.kill(pid, "SIGKILL");
          } catch {
            // Already gone.
          }
        }
      };
      process.on("exit", kill);
      return kill;
    }),
    (kill) => Effect.sync(() => process.removeListener("exit", kill)),
  );

/** Constructs the pool; its scope is the parent of every process scope. */
export const makeClaudeProcessPool = Effect.gen(function* () {
  const cli = yield* ClaudeCli;
  const { maxParked } = yield* ProviderConfig;
  const runtimeScope = yield* Effect.scope;
  const parked = yield* Ref.make(HashMap.empty<string, ParkedProcess>());
  /** The lease token of each conversation with a call in flight. */
  const leases = yield* Ref.make(HashMap.empty<string, number>());
  const leaseSequence = yield* Ref.make(0);
  const livePids = new Set<number>();
  yield* killOnProcessExit(livePids);

  /** Retires running in the background; `retireAll` waits for them. */
  const retiring = yield* FiberSet.make<void>();

  const retireInBackground = (process: IClaudeProcess, cause: RetireCause) =>
    Effect.asVoid(FiberSet.run(retiring, process.retire(cause)));

  /** Drop the session's entry, but only while it still holds this process. */
  const forget = (conversation: string, process: IClaudeProcess) =>
    Ref.update(parked, (entries) =>
      Option.exists(HashMap.get(entries, conversation), (entry) => entry.process === process)
        ? HashMap.remove(entries, conversation)
        : entries,
    );

  /** End the lease if it is still the session's; true when it was. */
  const endLease = (lease: SessionLease) =>
    Ref.modify(leases, (entries) =>
      Option.exists(HashMap.get(entries, lease.conversation), (token) => token === lease.token)
        ? [true, HashMap.remove(entries, lease.conversation)]
        : [false, entries],
    );

  /** Retire the longest-parked process while more than `maxParked` are parked. */
  const evictOverCap = (keep: string) =>
    Effect.gen(function* () {
      while (HashMap.size(yield* Ref.get(parked)) > maxParked) {
        const candidates = [];
        for (const [conversation, entry] of yield* Ref.get(parked)) {
          if (conversation === keep) continue;
          candidates.push({ conversation, entry, inToolCall: yield* entry.process.isTurnActive });
        }
        candidates.sort(
          (a, b) =>
            Number(a.inToolCall) - Number(b.inToolCall) ||
            a.entry.parkedAtMillis - b.entry.parkedAtMillis,
        );
        const victim = candidates[0];
        if (victim === undefined) return;
        yield* forget(victim.conversation, victim.entry.process);
        yield* FiberHandle.clear(victim.entry.process.idleTimer);
        yield* Effect.annotateCurrentSpan({ evictedPid: victim.entry.process.pid });
        yield* retireInBackground(victim.entry.process, "evicted");
      }
    });

  return ClaudeProcessPool.of({
    launch: (launch) =>
      Effect.gen(function* () {
        const process = yield* launchClaudeProcess(launch, runtimeScope);
        livePids.add(process.pid);
        yield* process.awaitRetired.pipe(
          Effect.andThen(Effect.sync(() => livePids.delete(process.pid))),
          Effect.forkIn(runtimeScope),
        );
        return process;
      }).pipe(Effect.provideService(ClaudeCli, cli)),

    take: Effect.fn("ClaudeProcessPool.take")(function* (conversation: string) {
      const token = yield* Ref.updateAndGet(leaseSequence, (n) => n + 1);
      const leased = yield* Ref.modify(leases, (entries) =>
        HashMap.has(entries, conversation)
          ? [false, entries]
          : [true, HashMap.set(entries, conversation, token)],
      );
      const lease = leased
        ? Option.some<SessionLease>({ conversation, token })
        : Option.none<SessionLease>();
      yield* Effect.annotateCurrentSpan({ leased });
      // A call without the lease leaves the owner's process alone.
      const entry = leased
        ? yield* Ref.modify(parked, (entries) => [
            HashMap.get(entries, conversation),
            HashMap.remove(entries, conversation),
          ])
        : Option.none<ParkedProcess>();
      if (Option.isNone(entry)) {
        yield* Effect.annotateCurrentSpan({ hit: false });
        return { process: Option.none(), lease } satisfies TakenSession;
      }
      const { process, parkedAtMillis } = entry.value;
      yield* FiberHandle.clear(process.idleTimer);
      const alive = yield* process.isAlive;
      yield* Effect.annotateCurrentSpan({
        hit: alive,
        pid: process.pid,
        idleMs: (yield* Clock.currentTimeMillis) - parkedAtMillis,
      });
      return {
        process: alive ? Option.some(process) : Option.none(),
        lease,
      } satisfies TakenSession;
    }),

    park: Effect.fn("ClaudeProcessPool.park")(function* (
      lease: SessionLease,
      process: IClaudeProcess,
      idle: Duration.Duration,
    ) {
      const { conversation } = lease;
      yield* Effect.annotateCurrentSpan({
        pid: process.pid,
        idleMs: Duration.toMillis(idle),
      });
      // A lease already ended is no claim on the session: never displace
      // whoever holds it now.
      if (!(yield* endLease(lease))) {
        yield* Effect.annotateCurrentSpan({ leased: false });
        return yield* retireInBackground(process, "concurrent");
      }
      const parkedAtMillis = yield* Clock.currentTimeMillis;
      const previous = yield* Ref.modify(parked, (entries) => [
        HashMap.get(entries, conversation),
        HashMap.set(entries, conversation, { process, parkedAtMillis }),
      ]);
      if (Option.isSome(previous) && previous.value.process !== process)
        yield* retireInBackground(previous.value.process, "replaced");
      // The timer lives in the process scope, so retiring the process removes
      // it; the retire it triggers must therefore run outside that scope.
      yield* Effect.sleep(idle).pipe(
        Effect.andThen(forget(conversation, process)),
        Effect.andThen(retireInBackground(process, "idle")),
        FiberHandle.run(process.idleTimer),
      );
      yield* evictOverCap(conversation);
    }),

    endLease: (lease) => Effect.asVoid(endLease(lease)),

    retireInBackground,

    retireAll: Effect.fn("ClaudeProcessPool.retireAll")(function* (cause: RetireCause) {
      const entries = yield* Ref.getAndSet(parked, HashMap.empty());
      yield* Effect.annotateCurrentSpan({
        cause,
        count: HashMap.size(entries),
      });
      yield* Effect.forEach(HashMap.toValues(entries), (entry) => entry.process.retire(cause), {
        concurrency: "unbounded",
        discard: true,
      });
      yield* FiberSet.awaitEmpty(retiring);
    }),
  });
});

/** Provides the pool without selecting how the CLI is launched. */
export const claudeProcessPoolLayerWithoutDependencies = Layer.effect(
  ClaudeProcessPool,
  makeClaudeProcessPool,
);

/** Provides the pool over the real Claude CLI. */
export const claudeProcessPoolLayer = claudeProcessPoolLayerWithoutDependencies.pipe(
  Layer.provide([claudeCliLayer, providerConfigLayer]),
);
