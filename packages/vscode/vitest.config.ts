import { fileURLToPath } from "node:url";
import { defineConfig } from "vitest/config";

// Unit tests cover the VS Code-independent modules. Extension behaviour is
// covered by the @vscode/test-electron suite (pnpm run test:integration).
export default defineConfig({
  resolve: {
    alias: {
      "@appystore/secret-shield": fileURLToPath(new URL("../core/src/index.ts", import.meta.url)),
    },
  },
  test: {
    include: ["test/**/*.test.ts"],
    environment: "node",
  },
});
