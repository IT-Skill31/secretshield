import { lstat, open, realpath, writeFile } from "node:fs/promises";
import path from "node:path";
import { parseArgs } from "node:util";
import {
  SecretShield,
  SecretShieldError,
  SEVERITIES,
  VERSION,
  type CustomRuleDefinition,
  type FileScanResult,
  type Language,
  type MaskingStrategy,
  type ReportFormat,
  type SecretShieldOptions,
  type Severity,
} from "@appystore/secret-shield";

export interface CliIO {
  stdout: (text: string) => void;
  stderr: (text: string) => void;
  readStdin: (maxLength: number) => Promise<string>;
  cwd: string;
}

export const EXIT_OK = 0;
export const EXIT_FINDINGS = 1;
export const EXIT_ERROR = 2;

const MAX_RULES_FILE_SIZE = 1024 * 1024;
const MAX_STDIN_LENGTH = 5_000_000;
const LANGUAGES: readonly Language[] = [
  "javascript",
  "typescript",
  "json",
  "yaml",
  "dotenv",
  "text",
];

const HELP = `SecretShield ${VERSION} — detect and redact secrets locally.

Usage:
  secretshield scan [paths...] [options]     Scan files and directories (default: .)
  secretshield redact <file|-> [options]     Print a redacted copy of a file or of stdin
  secretshield rules [options]               List detection rules
  secretshield --help | --version

Scan options:
  --format <text|json|markdown|sarif>  Output format (default: text)
  --output <file>                      Write the report to a file instead of stdout
  --fail-on <low|medium|high|critical|none>
                                       Exit with code 1 when a finding has at least this
                                       severity (default: low)
  --min-confidence <0-100>             Ignore findings below this confidence (default: 40)
  --ignore <pattern>                   Extra ignore pattern (repeatable)
  --no-ignore-file                     Do not read .secretshieldignore
  --max-file-size <bytes>              Skip larger files (default: 2097152)

Redact options:
  --strategy <partial|full|token>      Masking strategy (default: partial)
  --language <lang>                    javascript, typescript, json, yaml, dotenv, text
  --output <file>                      Write to a new file (never the input file)
  --force                              Allow overwriting an existing output file

Rule options (all commands):
  --rules <file.json>                  Load custom rules (JSON array, RE2 patterns)
  --disable-rule <id>                  Disable a rule (repeatable)

Exit codes: 0 = no findings, 1 = findings, 2 = error.
Everything runs locally; nothing is sent over the network.
Reports never contain secret values. Paths listed as "not scanned" were not analysed.
`;

class UsageError extends Error {}

function fail(message: string): never {
  throw new UsageError(message);
}

function parseInteger(
  value: string | undefined,
  name: string,
  min: number,
  max: number,
): number | undefined {
  if (value === undefined) return undefined;
  if (!/^\d+$/.test(value)) fail(`--${name} must be an integer.`);
  const parsed = Number(value);
  if (parsed < min || parsed > max) fail(`--${name} must be between ${min} and ${max}.`);
  return parsed;
}

function oneOf<T extends string>(
  value: string | undefined,
  allowed: readonly T[],
  name: string,
): T | undefined {
  if (value === undefined) return undefined;
  if (!(allowed as readonly string[]).includes(value))
    fail(`--${name} must be one of: ${allowed.join(", ")}.`);
  return value as T;
}

async function loadRules(file: string | undefined, cwd: string): Promise<CustomRuleDefinition[]> {
  if (file === undefined) return [];
  const absolute = path.resolve(cwd, file);
  let raw: string;
  let handle;
  try {
    // Checks run on the opened handle, never on the path: no check-then-use race.
    handle = await open(absolute, "r");
    const stats = await handle.stat();
    if (!stats.isFile() || stats.size > MAX_RULES_FILE_SIZE)
      fail("The rules file must be a regular file under 1 MiB.");
    raw = await handle.readFile({ encoding: "utf8" });
  } catch (error) {
    if (error instanceof UsageError) throw error;
    fail("The rules file could not be read.");
  } finally {
    await handle?.close().catch(() => undefined);
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    fail("The rules file is not valid JSON.");
  }
  if (!Array.isArray(parsed)) fail("The rules file must contain a JSON array of rule definitions.");
  return parsed as CustomRuleDefinition[];
}

function displayPath(cwd: string, absolute: string): string {
  const relative = path.relative(cwd, absolute);
  const shown = relative === "" ? "." : relative.startsWith("..") ? absolute : relative;
  return shown.split(path.sep).join("/");
}

function joinDisplay(base: string, relative: string): string {
  return base === "." ? relative : `${base}/${relative}`;
}

function formatText(results: FileScanResult[], scanned: number): string {
  const lines: string[] = [];
  const found = results.filter((r) => r.status === "scanned" && r.findings.length > 0);
  const skipped = results.filter((r) => r.status === "not-scanned");
  for (const result of found) {
    for (const f of result.findings) {
      lines.push(
        `${result.file}:${f.line}:${f.column}  ${f.severity.toUpperCase().padEnd(8)} ${f.category} (${f.ruleId}, confidence ${f.confidence}%)`,
      );
    }
  }
  const total = found.reduce((n, r) => n + r.findings.length, 0);
  lines.push(
    "",
    total === 0
      ? `No secrets detected in ${scanned} scanned file(s).`
      : `${total} possible secret(s) in ${found.length} of ${scanned} scanned file(s).`,
  );
  if (skipped.length > 0) {
    lines.push(`${skipped.length} path(s) not scanned (not analysed, not considered safe):`);
    for (const entry of skipped.slice(0, 50)) lines.push(`  - ${entry.file} (${entry.reason})`);
    if (skipped.length > 50)
      lines.push(`  … and ${skipped.length - 50} more (use --format json for the full list)`);
  }
  lines.push("Values are never printed. Rotate any secret that was already shared.");
  return lines.join("\n") + "\n";
}

const EMPTY_SUMMARY = { total: 0, critical: 0, high: 0, medium: 0, low: 0 };

async function runScan(
  shield: SecretShield,
  positionals: string[],
  values: Record<string, unknown>,
  io: CliIO,
): Promise<number> {
  const format =
    oneOf(
      values["format"] as string | undefined,
      ["text", "json", "markdown", "sarif"] as const,
      "format",
    ) ?? "text";
  const failOn =
    oneOf(values["fail-on"] as string | undefined, [...SEVERITIES, "none"] as const, "fail-on") ??
    "low";
  const maxFileSize = parseInteger(
    values["max-file-size"] as string | undefined,
    "max-file-size",
    1,
    50 * 1024 * 1024,
  );
  const targets = positionals.length > 0 ? positionals : ["."];

  const results: FileScanResult[] = [];
  let scannedCount = 0;
  for (const target of targets) {
    const absolute = path.resolve(io.cwd, target);
    const shown = displayPath(io.cwd, absolute);
    let stats;
    try {
      stats = await lstat(absolute);
    } catch {
      results.push({
        file: shown,
        status: "not-scanned",
        reason: "unreadable",
        findings: [],
        summary: { ...EMPTY_SUMMARY },
      });
      continue;
    }
    if (stats.isDirectory()) {
      const dir = await shield.scanDirectory(absolute, {
        useIgnoreFile: values["ignore-file"] !== false,
        ignore: (values["ignore"] as string[] | undefined) ?? [],
        ...(maxFileSize !== undefined ? { maxFileSize } : {}),
      });
      scannedCount += dir.scannedFiles;
      for (const file of dir.files)
        results.push({
          ...file,
          file: joinDisplay(shown, file.file),
          findings: file.findings.map((f) => ({ ...f, file: joinDisplay(shown, file.file) })),
        });
      for (const entry of dir.notScanned) {
        results.push({
          file: joinDisplay(shown, entry.file),
          status: "not-scanned",
          reason: entry.reason,
          findings: [],
          summary: { ...EMPTY_SUMMARY },
        });
      }
    } else {
      const file = await shield.scanFile(
        absolute,
        maxFileSize !== undefined ? { maxFileSize } : {},
      );
      if (file.status === "scanned") scannedCount++;
      results.push({
        ...file,
        file: shown,
        findings: file.findings.map((f) => ({ ...f, file: shown })),
      });
    }
  }

  const output =
    format === "text"
      ? formatText(results, scannedCount)
      : shield.generateReport(results, format as ReportFormat);
  const outputFile = values["output"] as string | undefined;
  if (outputFile !== undefined) {
    await writeFile(path.resolve(io.cwd, outputFile), output, { encoding: "utf8", mode: 0o644 });
  } else {
    io.stdout(output.endsWith("\n") ? output : output + "\n");
  }

  if (failOn === "none") return EXIT_OK;
  const threshold = SEVERITIES.indexOf(failOn as Severity);
  const failing = results.some((r) =>
    r.findings.some((f) => SEVERITIES.indexOf(f.severity) >= threshold),
  );
  return failing ? EXIT_FINDINGS : EXIT_OK;
}

async function runRedact(
  shield: SecretShield,
  positionals: string[],
  values: Record<string, unknown>,
  io: CliIO,
): Promise<number> {
  if (positionals.length !== 1) fail("redact expects exactly one file path, or - for stdin.");
  const target = positionals[0] as string;
  const language = oneOf(values["language"] as string | undefined, LANGUAGES, "language");
  const outputFile = values["output"] as string | undefined;

  let text: string;
  let findings: number;
  if (target === "-") {
    const input = await io.readStdin(MAX_STDIN_LENGTH);
    const result = shield.redact(input, language ? { language } : { language: "text" });
    text = result.text;
    findings = result.findings.length;
  } else {
    const absolute = path.resolve(io.cwd, target);
    const result = await shield.redactFile(absolute, language ? { language } : {});
    if (result.status !== "scanned" || result.text === undefined) {
      fail(`The file was not scanned (${result.reason ?? "unknown reason"}).`);
    }
    if (outputFile !== undefined) {
      const out = path.resolve(io.cwd, outputFile);
      const sameFile = await realpath(out).then(
        (p) => realpath(absolute).then((q) => p === q),
        () => false,
      );
      if (sameFile) fail("--output must not be the input file: originals are never overwritten.");
    }
    text = result.text;
    findings = result.findings.length;
  }

  if (outputFile !== undefined) {
    try {
      await writeFile(path.resolve(io.cwd, outputFile), text, {
        encoding: "utf8",
        flag: values["force"] ? "w" : "wx",
      });
    } catch {
      fail(
        "The output file could not be written (it may already exist; use --force to overwrite).",
      );
    }
    io.stderr(`${findings} secret(s) masked. Redacted copy written.\n`);
  } else {
    io.stdout(text);
    io.stderr(`${findings} secret(s) masked.\n`);
  }
  return EXIT_OK;
}

function runRules(shield: SecretShield, io: CliIO): number {
  const rows = shield
    .listRules()
    .map(
      (r) =>
        `${r.enabled ? "on " : "off"}  ${r.source.padEnd(7)} ${r.id.padEnd(34)} ${r.severity.padEnd(8)} ${r.category}`,
    );
  io.stdout(
    ["ON   SOURCE  ID                                 SEVERITY CATEGORY", ...rows].join("\n") +
      "\n",
  );
  return EXIT_OK;
}

/** Runs the CLI and returns the process exit code. Never prints stack traces or analysed content. */
export async function run(argv: string[], io: CliIO): Promise<number> {
  try {
    let parsed;
    try {
      parsed = parseArgs({
        args: argv,
        allowPositionals: true,
        allowNegative: true,
        strict: true,
        options: {
          help: { type: "boolean", short: "h" },
          version: { type: "boolean", short: "v" },
          format: { type: "string", short: "f" },
          output: { type: "string", short: "o" },
          "fail-on": { type: "string" },
          "min-confidence": { type: "string" },
          ignore: { type: "string", multiple: true },
          "ignore-file": { type: "boolean", default: true },
          "max-file-size": { type: "string" },
          strategy: { type: "string" },
          language: { type: "string" },
          force: { type: "boolean" },
          rules: { type: "string" },
          "disable-rule": { type: "string", multiple: true },
        },
      });
    } catch {
      // parseArgs messages echo the offending argument; keep the output generic.
      fail("Invalid arguments. Run `secretshield --help` for usage.");
    }
    const { values, positionals } = parsed;
    if (values.version) {
      io.stdout(`${VERSION}\n`);
      return EXIT_OK;
    }
    const [command, ...rest] = positionals;
    if (values.help || command === undefined || command === "help") {
      io.stdout(HELP);
      return command === undefined && !values.help ? EXIT_ERROR : EXIT_OK;
    }

    const options: SecretShieldOptions = {
      detection: {
        minConfidence: parseInteger(values["min-confidence"], "min-confidence", 0, 100) ?? 40,
      },
      masking: {
        strategy:
          oneOf(values.strategy, ["partial", "full", "token"] as const, "strategy") ??
          ("partial" satisfies MaskingStrategy),
      },
      rules: {
        custom: await loadRules(values.rules, io.cwd),
        disabled: values["disable-rule"] ?? [],
      },
    };
    const shield = new SecretShield(options);

    switch (command) {
      case "scan":
        return await runScan(shield, rest, values, io);
      case "redact":
        return await runRedact(shield, rest, values, io);
      case "rules":
        return runRules(shield, io);
      default:
        fail("Unknown command. Run `secretshield --help` for usage.");
    }
  } catch (error) {
    if (error instanceof UsageError) {
      io.stderr(`Error: ${error.message}\n`);
    } else if (error instanceof SecretShieldError) {
      io.stderr(`Error (${error.code}): ${error.message}\n`);
    } else {
      io.stderr("Error: unexpected failure. No content was written.\n");
    }
    return EXIT_ERROR;
  }
}
