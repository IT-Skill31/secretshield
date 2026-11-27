import { SecretShieldError } from "../errors.js";
import type {
  FindingSummary,
  NotScannedEntry,
  ReportFormat,
  ReportInput,
  SecretCategory,
  Severity,
} from "../types.js";
import { VERSION } from "../version.js";

/**
 * Reports are designed to be shared (CI logs, tickets, dashboards), so they
 * carry even less than findings: no masked value (which may keep a vendor
 * prefix) and no end position (which would reveal the secret length).
 */
export interface ReportEntry {
  file?: string;
  path?: string;
  line?: number;
  column?: number;
  ruleId: string;
  category: SecretCategory;
  severity: Severity;
  confidence: number;
}

export interface JsonReport {
  tool: { name: "SecretShield"; version: string };
  generatedAt: string;
  summary: FindingSummary;
  byCategory: Partial<Record<SecretCategory, number>>;
  results: ReportEntry[];
  notScanned: NotScannedEntry[];
  disclaimer: string;
}

const DISCLAIMER =
  "SecretShield reduces the risk of accidental disclosure but cannot guarantee that every secret was detected. Files listed as not scanned were not analysed and must not be considered safe.";

interface Normalized {
  entries: ReportEntry[];
  notScanned: NotScannedEntry[];
}

function isObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null;
}

function entriesFromFindings(findings: unknown, file?: string): ReportEntry[] {
  if (!Array.isArray(findings)) throw new SecretShieldError("INVALID_INPUT");
  return findings.map((raw): ReportEntry => {
    if (!isObject(raw)) throw new SecretShieldError("INVALID_INPUT");
    // Explicit allow-list copy: never spread unknown fields into a report.
    const entry: ReportEntry = {
      ruleId: String(raw["ruleId"]),
      category: raw["category"] as SecretCategory,
      severity: raw["severity"] as Severity,
      confidence: Number(raw["confidence"]),
    };
    const fileName = typeof raw["file"] === "string" ? raw["file"] : file;
    if (fileName !== undefined) entry.file = fileName;
    if (typeof raw["path"] === "string") entry.path = raw["path"];
    if (typeof raw["line"] === "number") entry.line = raw["line"];
    if (typeof raw["column"] === "number") entry.column = raw["column"];
    return entry;
  });
}

function normalize(input: ReportInput): Normalized {
  if (Array.isArray(input)) {
    const entries: ReportEntry[] = [];
    const notScanned: NotScannedEntry[] = [];
    for (const file of input as unknown[]) {
      if (!isObject(file)) throw new SecretShieldError("INVALID_INPUT");
      const name = String(file["file"]);
      if (file["status"] === "not-scanned") {
        notScanned.push({ file: name, reason: file["reason"] as NotScannedEntry["reason"] });
      } else {
        entries.push(...entriesFromFindings(file["findings"], name));
      }
    }
    return { entries, notScanned };
  }
  if (!isObject(input)) throw new SecretShieldError("INVALID_INPUT");
  if (Array.isArray(input["files"]) && Array.isArray(input["notScanned"])) {
    const nested = normalize(input["files"] as ReportInput);
    const notScanned = (input["notScanned"] as unknown[]).map((raw) => {
      if (!isObject(raw)) throw new SecretShieldError("INVALID_INPUT");
      return { file: String(raw["file"]), reason: raw["reason"] as NotScannedEntry["reason"] };
    });
    return { entries: nested.entries, notScanned: [...nested.notScanned, ...notScanned] };
  }
  if (input["status"] === "not-scanned") {
    return {
      entries: [],
      notScanned: [
        { file: String(input["file"]), reason: input["reason"] as NotScannedEntry["reason"] },
      ],
    };
  }
  const file = typeof input["file"] === "string" ? input["file"] : undefined;
  return { entries: entriesFromFindings(input["findings"], file), notScanned: [] };
}

function summarizeEntries(entries: readonly ReportEntry[]): FindingSummary {
  const summary: FindingSummary = {
    total: entries.length,
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
  };
  for (const entry of entries) {
    if (entry.severity in summary) summary[entry.severity]++;
  }
  return summary;
}

export function buildJsonReport(input: ReportInput, now = new Date()): JsonReport {
  const { entries, notScanned } = normalize(input);
  const byCategory: Partial<Record<SecretCategory, number>> = {};
  for (const entry of entries) byCategory[entry.category] = (byCategory[entry.category] ?? 0) + 1;
  return {
    tool: { name: "SecretShield", version: VERSION },
    generatedAt: now.toISOString(),
    summary: summarizeEntries(entries),
    byCategory,
    results: entries,
    notScanned,
    disclaimer: DISCLAIMER,
  };
}

/**
 * Escapes text for Markdown tables. File names are attacker-controlled, so
 * HTML is neutralized with entities (more robust across renderers than
 * backslash escapes) and Markdown syntax is escaped.
 */
function md(text: string): string {
  return text
    .replace(/[\r\n]+/g, " ")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/[\\`*_[\]{}()#+!|~-]/g, (char) => `\\${char}`);
}

function toMarkdown(report: JsonReport): string {
  const lines: string[] = [
    "# SecretShield Security Report",
    "",
    `Generated: ${report.generatedAt} · SecretShield ${md(report.tool.version)}`,
    "",
    "## Summary",
    "",
    "| Total | Critical | High | Medium | Low |",
    "| ----: | -------: | ---: | -----: | --: |",
    `| ${report.summary.total} | ${report.summary.critical} | ${report.summary.high} | ${report.summary.medium} | ${report.summary.low} |`,
    "",
  ];
  if (report.results.length > 0) {
    lines.push("## Findings", "", "| Location | Line | Category | Severity | Confidence | Rule |");
    lines.push("| -------- | ---: | -------- | -------- | ---------: | ---- |");
    for (const entry of report.results) {
      const location = entry.file ?? entry.path ?? "(input)";
      lines.push(
        `| ${md(location)} | ${entry.line ?? ""} | ${md(entry.category)} | ${md(entry.severity)} | ${entry.confidence}% | ${md(entry.ruleId)} |`,
      );
    }
    lines.push("");
  } else {
    lines.push("No secrets detected in the scanned content.", "");
  }
  if (report.notScanned.length > 0) {
    lines.push(
      "## Not scanned",
      "",
      "These paths were **not analysed** and must not be considered safe.",
      "",
    );
    lines.push("| Path | Reason |", "| ---- | ------ |");
    for (const entry of report.notScanned)
      lines.push(`| ${md(entry.file)} | ${md(entry.reason)} |`);
    lines.push("");
  }
  lines.push("---", "", `_${DISCLAIMER}_`, "");
  return lines.join("\n");
}

const SARIF_LEVEL: Record<Severity, "error" | "warning" | "note"> = {
  critical: "error",
  high: "error",
  medium: "warning",
  low: "note",
};

function toSarif(report: JsonReport): string {
  const ruleIds = [...new Set(report.results.map((r) => r.ruleId))].sort();
  const sarif = {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "SecretShield",
            version: report.tool.version,
            informationUri: "https://www.npmjs.com/package/@nodesolve/secret-shield",
            rules: ruleIds.map((id) => ({
              id,
              name: id,
              shortDescription: { text: `Possible secret detected by rule ${id}.` },
            })),
          },
        },
        invocations: [
          {
            executionSuccessful: true,
            toolExecutionNotifications: report.notScanned.map((entry) => ({
              level: "warning",
              message: {
                text: `Not scanned (${entry.reason}). This path was not analysed and must not be considered safe.`,
              },
              locations: [{ physicalLocation: { artifactLocation: { uri: entry.file } } }],
            })),
          },
        ],
        results: report.results.map((entry) => ({
          ruleId: entry.ruleId,
          level: SARIF_LEVEL[entry.severity] ?? "warning",
          message: {
            text: `Possible ${entry.category} detected (confidence ${entry.confidence}%). The value is not included in this report.`,
          },
          locations: [
            {
              physicalLocation: {
                artifactLocation: { uri: entry.file ?? "input" },
                region: { startLine: entry.line ?? 1, startColumn: entry.column ?? 1 },
              },
            },
          ],
          properties: {
            category: entry.category,
            severity: entry.severity,
            confidence: entry.confidence,
          },
        })),
      },
    ],
  };
  return JSON.stringify(sarif, null, 2);
}

export function generateReport(input: ReportInput, format: ReportFormat = "json"): string {
  const report = buildJsonReport(input);
  switch (format) {
    case "json":
      return JSON.stringify(report, null, 2);
    case "markdown":
      return toMarkdown(report);
    case "sarif":
      return toSarif(report);
    default:
      throw new SecretShieldError("INVALID_OPTIONS");
  }
}
