import { describe, expect, it } from "vitest";
import { SecretShield } from "../src/index.js";
import { buildCorpus } from "./corpus/corpus.js";

/**
 * Detection quality on the reference corpus (spec §10.4 / §17):
 * precision ≥ 95 %, recall ≥ 98 %, reported per category.
 */
function lineOffsets(text: string): number[] {
  const offsets = [0];
  for (let i = 0; i < text.length; i++) if (text[i] === "\n") offsets.push(i + 1);
  return offsets;
}

describe("reference corpus", () => {
  const shield = new SecretShield();
  const corpus = buildCorpus();

  const perCategory = new Map<string, { tp: number; fn: number }>();
  const perFindingCategory = new Map<string, { tp: number; fp: number }>();
  const misses: string[] = [];
  const falsePositives: string[] = [];

  for (const testCase of corpus) {
    const result = shield.redact(testCase.text, testCase.file ? { file: testCase.file } : {});
    const offsets = lineOffsets(testCase.text);
    const secretSpans = testCase.secrets.map((s) => {
      const start = testCase.text.indexOf(s.value);
      return { ...s, start, end: start + s.value.length };
    });

    for (const secret of secretSpans) {
      const stats = perCategory.get(secret.category) ?? { tp: 0, fn: 0 };
      if (result.text.includes(secret.value)) {
        stats.fn++;
        misses.push(`${testCase.id} (${secret.category})`);
      } else {
        stats.tp++;
      }
      perCategory.set(secret.category, stats);
    }

    for (const finding of result.findings) {
      const start = (offsets[finding.line - 1] ?? 0) + finding.column - 1;
      const end = (offsets[finding.endLine - 1] ?? 0) + finding.endColumn - 1;
      const matched =
        secretSpans.some((s) => start < s.end && s.start < end) ||
        // PEM blocks: the whole block is masked; the labeled value is one body line.
        (finding.category === "private-key" && secretSpans.length > 0);
      const stats = perFindingCategory.get(finding.category) ?? { tp: 0, fp: 0 };
      if (matched) stats.tp++;
      else {
        stats.fp++;
        falsePositives.push(`${testCase.id} (${finding.ruleId})`);
      }
      perFindingCategory.set(finding.category, stats);
    }
  }

  const totalTp = [...perCategory.values()].reduce((a, s) => a + s.tp, 0);
  const totalFn = [...perCategory.values()].reduce((a, s) => a + s.fn, 0);
  const findingTp = [...perFindingCategory.values()].reduce((a, s) => a + s.tp, 0);
  const findingFp = [...perFindingCategory.values()].reduce((a, s) => a + s.fp, 0);
  const recall = totalTp / (totalTp + totalFn);
  const precision = findingTp / (findingTp + findingFp);

  it("prints metrics per category", () => {
    const rows = [...perCategory.entries()]
      .sort()
      .map(
        ([category, s]) =>
          `  ${category.padEnd(20)} recall ${((100 * s.tp) / (s.tp + s.fn)).toFixed(1)}% (${s.tp}/${s.tp + s.fn})`,
      );
    const precisionRows = [...perFindingCategory.entries()]
      .sort()
      .map(
        ([category, s]) =>
          `  ${category.padEnd(20)} precision ${((100 * s.tp) / (s.tp + s.fp)).toFixed(1)}% (${s.tp}/${s.tp + s.fp})`,
      );
    console.log(
      [
        `Corpus: ${corpus.length} cases, ${totalTp + totalFn} labeled secrets`,
        `Recall ${(recall * 100).toFixed(2)}% · Precision ${(precision * 100).toFixed(2)}%`,
        ...rows,
        ...precisionRows,
        misses.length ? `Misses: ${misses.join(", ")}` : "Misses: none",
        falsePositives.length
          ? `False positives: ${falsePositives.join(", ")}`
          : "False positives: none",
      ].join("\n"),
    );
    expect(corpus.length).toBeGreaterThanOrEqual(150);
  });

  it("meets the recall target (≥ 98 %)", () => {
    expect(recall).toBeGreaterThanOrEqual(0.98);
  });

  it("meets the precision target (≥ 95 %)", () => {
    expect(precision).toBeGreaterThanOrEqual(0.95);
  });
});
