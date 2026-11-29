// @ts-check
import js from "@eslint/js";
import tseslint from "typescript-eslint";

/**
 * Modules that can open network connections or spawn processes.
 * The core engine must stay 100% local (spec §8.1, OWASP A02 / API7).
 */
const NETWORK_MODULES = [
  "http",
  "https",
  "http2",
  "net",
  "tls",
  "dns",
  "dgram",
  "child_process",
  "cluster",
  "inspector",
  "undici",
  "axios",
  "node-fetch",
  "ws",
];

const restrictedPaths = NETWORK_MODULES.flatMap((name) => [
  { name, message: "Network/process modules are forbidden in the core package (local-only)." },
  {
    name: `node:${name}`,
    message: "Network/process modules are forbidden in the core package (local-only).",
  },
]);

export default tseslint.config(
  {
    ignores: [
      "**/dist/**",
      "**/dist-test/**",
      "**/out/**",
      "**/node_modules/**",
      "**/coverage/**",
      "**/.vscode-test/**",
      "docs/api/**",
    ],
  },
  js.configs.recommended,
  ...tseslint.configs.recommended,
  {
    languageOptions: {
      parserOptions: { tsconfigRootDir: import.meta.dirname },
    },
    rules: {
      "no-eval": "error",
      "no-implied-eval": "error",
      "no-new-func": "error",
    },
  },
  {
    files: ["**/*.mjs"],
    languageOptions: {
      globals: {
        process: "readonly",
        console: "readonly",
        URL: "readonly",
        fetch: "readonly",
        AbortSignal: "readonly",
      },
    },
  },
  {
    files: ["packages/core/src/**/*.ts"],
    rules: {
      "no-restricted-imports": ["error", { paths: restrictedPaths }],
      "no-restricted-globals": [
        "error",
        { name: "fetch", message: "No network access in the core package." },
        { name: "XMLHttpRequest", message: "No network access in the core package." },
        { name: "WebSocket", message: "No network access in the core package." },
      ],
      // The core never logs: logs are a classic secret-leak vector (OWASP A09).
      "no-console": "error",
    },
  },
);
