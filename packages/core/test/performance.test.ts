import { mkdir, mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import { describe, expect, it } from "vitest";
import { SecretShield } from "../src/index.js";
import { fake, randomToken } from "./helpers/fakes.js";

/**
 * Performance targets of spec §9. They are validation goals on a reference
 * machine, so CI uses a 3× safety margin to avoid flaky failures while still
 * catching order-of-magnitude regressions.
 */
const MARGIN = 3;

function realisticSource(bytes: number): string {
  const lines: string[] = [];
  let size = 0;
  let i = 0;
  while (size < bytes) {
    const line =
      i % 50 === 0
        ? `const apiKey${i} = "${fake.stripeLive()}";`
        : i % 7 === 0
          ? `export function handler${i}(req, res) { return res.json({ id: "${randomToken(12)}", ok: true }); }`
          : `  const value${i} = compute(${i}, "label ${i}", { retries: 3, timeout: 1000 }); // note`;
    lines.push(line);
    size += line.length + 1;
    i++;
  }
  return lines.join("\n");
}

function time(fn: () => void): number {
  fn(); // warm-up (JIT, lazy parser initialisation)
  const runs = 5;
  const started = performance.now();
  for (let i = 0; i < runs; i++) fn();
  return (performance.now() - started) / runs;
}

describe("performance targets (spec §9)", () => {
  const shield = new SecretShield();

  it("initialises the engine in < 150 ms", () => {
    const started = performance.now();
    new SecretShield();
    expect(performance.now() - started).toBeLessThan(150 * MARGIN);
  });

  it("redacts a 10 KB prompt in < 100 ms", () => {
    const prompt = realisticSource(10 * 1024);
    expect(time(() => shield.redactPrompt(prompt))).toBeLessThan(100 * MARGIN);
  });

  it("redacts a 100 KB TypeScript file in < 250 ms", () => {
    const source = realisticSource(100 * 1024);
    expect(time(() => shield.redact(source, { file: "big.ts" }))).toBeLessThan(250 * MARGIN);
  });

  it("scans a 1,000-file project in < 30 s", async () => {
    const root = await mkdtemp(path.join(tmpdir(), "secretshield-perf-"));
    try {
      for (let d = 0; d < 20; d++) {
        const dir = path.join(root, `module${d}`);
        await mkdir(dir);
        for (let f = 0; f < 50; f++) {
          await writeFile(path.join(dir, `file${f}.ts`), realisticSource(3 * 1024));
        }
      }
      const started = performance.now();
      const result = await shield.scanDirectory(root);
      const elapsed = performance.now() - started;
      expect(result.scannedFiles).toBe(1000);
      expect(elapsed).toBeLessThan(30_000);
    } finally {
      await rm(root, { recursive: true, force: true });
    }
  }, 120_000);
});
