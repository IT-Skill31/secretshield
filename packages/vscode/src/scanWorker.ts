/**
 * Worker thread for workspace scans: keeps the extension host responsive and
 * lets the user cancel a scan by terminating the worker.
 *
 * Only redaction-safe data crosses the thread boundary: the result contains
 * positions, categories and masked values, never original secrets.
 */
import { parentPort, workerData } from "node:worker_threads";
import {
  SecretShield,
  type DirectoryScanOptions,
  type SecretShieldOptions,
} from "@nodesolve/secret-shield";

interface WorkerInput {
  root: string;
  engine: SecretShieldOptions;
  scan: Pick<DirectoryScanOptions, "useIgnoreFile" | "maxFileSize">;
}

async function main(): Promise<void> {
  const input = workerData as WorkerInput;
  try {
    const shield = new SecretShield(input.engine);
    let last = 0;
    const result = await shield.scanDirectory(input.root, {
      ...input.scan,
      onProgress: ({ scanned }) => {
        if (scanned - last >= 25) {
          last = scanned;
          parentPort?.postMessage({ type: "progress", scanned });
        }
      },
    });
    parentPort?.postMessage({ type: "result", result });
  } catch (error) {
    const code =
      typeof error === "object" && error !== null && "code" in error
        ? String(error.code)
        : "INTERNAL_ERROR";
    parentPort?.postMessage({ type: "error", code });
  }
}

void main();
