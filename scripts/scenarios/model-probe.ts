/**
 * Scenario: asking the CLI which models the account offers.
 *
 * Runs the real probe against the stub CLI (first on PATH) and checks what
 * a trace cannot show: the models that came back, that the probe's process
 * saw no variable that would move it off the subscription, that a second
 * probe answers from what the first process fetched before it exited, and
 * that a missing CLI is an empty answer rather than a failure.
 */

import * as NodeRuntime from "@effect/platform-node-shared/NodeRuntime";
import { Config, Console, Data, Effect, FileSystem, Path } from "effect";
import { accountModels } from "../../src/account-models.ts";
import { probeAccountModels } from "../../src/model-probe.ts";
import { nodeFileSystemLayer } from "../../src/node-platform.ts";

class ModelProbeCheckFailed extends Data.TaggedError("ModelProbeCheckFailed")<{
  readonly message: string;
}> {}

const check = (condition: boolean, message: string) =>
  condition ? Effect.void : Effect.fail(new ModelProbeCheckFailed({ message }));

const probe = Effect.promise(() => probeAccountModels(new AbortController().signal));

const main = Effect.gen(function* () {
  const fs = yield* FileSystem.FileSystem;
  const path = yield* Path.Path;
  const work = yield* Config.String("SCENARIO_TMP");

  const ids = accountModels(yield* probe).map((model) => model.id);
  yield* Console.log(`  account models: ${ids.join(", ")}`);
  yield* check(
    ids.join(",") === "claude-sonnet-5,claude-haiku-4-5-20251001",
    `expected the stub's two models, got ${ids.join(",")}`,
  );

  const seen = yield* fs.readFileString(path.join(work, "env.json"));
  yield* check(
    seen.includes('"anthropic":[]'),
    `expected no ANTHROPIC_* variables in the probe's environment, got ${seen}`,
  );
  // Feature flags decide which models the CLI lists, so the probe keeps them.
  yield* check(
    seen.includes('"disableNonessentialTraffic":null'),
    `expected the probe to leave feature-flag fetching on, got ${seen}`,
  );

  // Claude Code answers from its model catalogue cache and fills it in the
  // background; the stub writes what it "fetched" only when it exits on its
  // own. The second probe answers from the cache the first one left: the
  // probe let it exit rather than killing it.
  const fetched = [
    { value: "default", resolvedModel: "claude-sonnet-5" },
    { value: "haiku", resolvedModel: "claude-haiku-4-5-20251001" },
    { value: "opus", resolvedModel: "claude-opus-5-5" },
  ];
  yield* Effect.sync(() => {
    process.env.CLAUDE_STUB_MODELS_CACHE = path.join(work, "models-cache.json");
    process.env.CLAUDE_STUB_MODELS_FETCHED = JSON.stringify(fetched);
  });
  yield* probe;
  const refreshedIds = accountModels(yield* probe).map((model) => model.id);
  yield* Console.log(`  second probe: ${refreshedIds.join(", ")}`);
  yield* check(
    refreshedIds.includes("claude-opus-5-5"),
    `expected the second probe to list what the first process fetched, got ${refreshedIds.join(",")}`,
  );
  yield* Effect.sync(() => {
    delete process.env.CLAUDE_STUB_MODELS_CACHE;
    delete process.env.CLAUDE_STUB_MODELS_FETCHED;
  });

  // No `claude` anywhere: an empty answer, and the caller keeps its list.
  const empty = yield* fs.makeTempDirectoryScoped({ prefix: "fx-claude-" });
  yield* Effect.sync(() => {
    process.env.PATH = empty;
  });
  const missing = yield* probe;
  yield* check(missing.length === 0, `expected no models without a CLI, got ${missing.length}`);
});

NodeRuntime.runMain(main.pipe(Effect.scoped, Effect.provide(nodeFileSystemLayer)));
