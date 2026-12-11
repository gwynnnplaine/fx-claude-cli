import { defineConfig } from "vite-plus";

export default defineConfig({
  fmt: {
    ignorePatterns: ["coverage/**", "node_modules/**"],
  },
  lint: {
    jsPlugins: [{ name: "vite-plus", specifier: "vite-plus/oxlint-plugin" }],
    rules: {
      "typescript/no-explicit-any": "error",
      "typescript/no-unnecessary-type-assertion": "error",
      "no-unused-vars": ["error", { argsIgnorePattern: "^_", varsIgnorePattern: "^_" }],
      "vite-plus/prefer-vite-plus-imports": "error",
    },
    overrides: [
      {
        // Fixtures stand in for the CLI's loosely typed objects.
        files: ["tests/**"],
        rules: { "typescript/no-explicit-any": "off" },
      },
    ],
    options: { typeAware: true, typeCheck: true },
    ignorePatterns: ["coverage/**", "node_modules/**"],
  },
  test: {
    globals: true,
    // Hermetic environment — see tests/setup-env.ts.
    setupFiles: ["tests/setup-env.ts"],
    coverage: {
      provider: "v8",
      reporter: ["text", "json-summary"],
      // The modules unit tests cover: the ones that stay pure. The Effect
      // services are gated by `vp run test:scenarios` instead.
      include: [
        "src/access-token.ts",
        "src/account-models.ts",
        "src/api-error.ts",
        "src/canonical-json.ts",
        "src/cli-tool-result.ts",
        "src/conversation.ts",
        "src/messages.ts",
        "src/relay-rewrite.ts",
        "src/reply.ts",
        "src/subscription-env.ts",
        "src/thinking-config.ts",
        "src/tool-mapping.ts",
        "src/usage-credits.ts",
      ],
      thresholds: { lines: 92, functions: 92, branches: 85, statements: 92 },
    },
  },
  pack: {
    entry: { "fx-claude-cli": "src/main.ts" },
    outDir: "mod",
    clean: false,
    dts: false,
    deps: {
      alwaysBundle: [/^effect(\/|$)/, /^@effect\/platform-node-shared(\/|$)/],
      onlyBundle: ["effect", "@effect/platform-node-shared"],
    },
  },
  run: {
    cache: { scripts: false, tasks: true },
  },
});
