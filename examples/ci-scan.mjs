// Scan a directory and write a SARIF report (e.g. for GitHub code scanning).
// Usage: node ci-scan.mjs [directory]
import { writeFile } from "node:fs/promises";
import { SecretShield } from "@appystore/secret-shield";

const root = process.argv[2] ?? ".";
const shield = new SecretShield();
const result = await shield.scanDirectory(root, {
  // Treat the scanned repository as untrusted: ignore its .secretshieldignore.
  useIgnoreFile: false,
  onProgress: ({ scanned }) => process.stderr.write(`\rScanned ${scanned} file(s)`),
});
process.stderr.write("\n");

await writeFile("secretshield.sarif", shield.generateReport(result, "sarif"));
console.log(
  `${result.summary.total} finding(s) in ${result.scannedFiles} file(s); ${result.notScanned.length} path(s) not scanned.`,
);
process.exitCode = result.summary.critical + result.summary.high > 0 ? 1 : 0;
