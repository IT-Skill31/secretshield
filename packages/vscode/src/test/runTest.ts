import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { runTests } from "@vscode/test-electron";

/**
 * Downloads a VS Code build (cached in .vscode-test/) and runs the
 * integration suite against the bundled extension in an empty workspace.
 */
async function main(): Promise<void> {
  // When launched from a VS Code terminal this variable is inherited and would
  // make the test instance start as plain Node.js instead of the editor.
  delete process.env["ELECTRON_RUN_AS_NODE"];
  const extensionDevelopmentPath = path.resolve(__dirname, "..");
  const extensionTestsPath = path.resolve(__dirname, "suite", "index.js");
  const workspace = mkdtempSync(path.join(tmpdir(), "secretshield-it-"));
  const userData = mkdtempSync(path.join(tmpdir(), "secretshield-ud-"));
  try {
    await runTests({
      version: process.env["VSCODE_TEST_VERSION"] ?? "stable",
      extensionDevelopmentPath,
      extensionTestsPath,
      launchArgs: [
        workspace,
        "--disable-extensions",
        "--disable-workspace-trust",
        `--user-data-dir=${userData}`,
      ],
    });
  } finally {
    rmSync(workspace, { recursive: true, force: true });
    rmSync(userData, { recursive: true, force: true });
  }
}

main().catch(() => {
  console.error("Integration tests failed.");
  process.exit(1);
});
