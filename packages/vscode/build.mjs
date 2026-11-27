// Bundles the extension and its scan worker with esbuild.
// The core engine and its parsers are bundled: the published VSIX has no node_modules.
import process from "node:process";
import { build } from "esbuild";

const production = process.argv.includes("--production");
const tests = process.argv.includes("--tests");

/** @type {import("esbuild").BuildOptions} */
const common = {
  bundle: true,
  platform: "node",
  format: "cjs",
  target: "node22",
  external: ["vscode"],
  mainFields: ["module", "main"],
  minify: production,
  sourcemap: !production,
  legalComments: "linked",
  logLevel: "info",
};

await build({
  ...common,
  entryPoints: { extension: "src/extension.ts", scanWorker: "src/scanWorker.ts" },
  outdir: "dist",
});

if (tests) {
  await build({
    ...common,
    external: ["vscode", "mocha", "@vscode/test-electron"],
    entryPoints: {
      runTest: "src/test/runTest.ts",
      "suite/index": "src/test/suite/index.ts",
      "suite/extension.test": "src/test/suite/extension.test.ts",
    },
    outdir: "dist-test",
  });
}
