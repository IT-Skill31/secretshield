import { randomUUID } from "node:crypto";
import path from "node:path";
import { LineIndex } from "./analyzer/positions.js";
import { MIN_PROPAGATION_LENGTH, detect } from "./detector/detect.js";
import { SecretShieldError, toSafeError } from "./errors.js";
import {
  DEFAULT_MAX_FILE_SIZE,
  HARD_MAX_FILE_SIZE,
  readTextFile,
  walkDirectory,
} from "./fs/files.js";
import { astCandidates, detectLanguage } from "./parsers/index.js";
import { Masker, type ResolvedMaskingOptions } from "./redaction/mask.js";
import { redactObjectValue } from "./redaction/object.js";
import { generateReport } from "./reporting/report.js";
import { BUILTIN_RULES } from "./rules/builtin.js";
import { MAX_CUSTOM_RULES, compileCustomRule, normalizeCustomRule } from "./rules/custom.js";
import { isAlreadyRedacted } from "./rules/names.js";
import type { Candidate, DetectionRule, ExtractContext } from "./rules/types.js";
import { BASE_CONFIDENCE, assignedValueCandidate } from "./scoring/assigned.js";
import type {
  ConfidenceLevel,
  CustomRuleDefinition,
  DirectoryScanOptions,
  DirectoryScanResult,
  FileOptions,
  FileRedactResult,
  FileScanResult,
  FindingSummary,
  ObjectRedactResult,
  ObjectSecretFinding,
  RedactResult,
  ReportFormat,
  ReportInput,
  RuleInfo,
  ScanOptions,
  ScanResult,
  SecretFinding,
  SecretShieldOptions,
  Severity,
  ValidationIssue,
  ValidationResult,
} from "./types.js";

interface ResolvedOptions {
  regex: boolean;
  ast: boolean;
  entropy: boolean;
  contextual: boolean;
  minConfidence: number;
  masking: ResolvedMaskingOptions;
  maxInputLength: number;
}

const DEFAULT_MAX_INPUT_LENGTH = 5_000_000;
const HARD_MAX_INPUT_LENGTH = 50_000_000;

/**
 * Allow-list of mask characters that cannot break the syntax of redacted code
 * (quotes, `\`, `$`, `#` comments, whitespace… are rejected).
 */
const ALLOWED_MASK_CHARS = new Set(["*", "x", "X", "•", "_", "-", "."]);

const FINDING_KEYS = new Set([
  "id",
  "ruleId",
  "category",
  "severity",
  "confidence",
  "confidenceLevel",
  "file",
  "line",
  "column",
  "endLine",
  "endColumn",
  "maskedValue",
]);

function isBoolean(value: unknown): value is boolean | undefined {
  return value === undefined || typeof value === "boolean";
}

function resolveOptions(options: SecretShieldOptions = {}): ResolvedOptions {
  if (typeof options !== "object" || options === null) {
    throw new SecretShieldError("INVALID_OPTIONS");
  }
  const detection = options.detection ?? {};
  const minConfidence = detection.minConfidence ?? 40;
  const maskChar = options.masking?.maskChar ?? "*";
  const maskLength = options.masking?.maskLength ?? 8;
  const strategy = options.masking?.strategy ?? "partial";
  const maxInputLength = options.limits?.maxInputLength ?? DEFAULT_MAX_INPUT_LENGTH;

  const valid =
    isBoolean(detection.regex) &&
    isBoolean(detection.ast) &&
    isBoolean(detection.entropy) &&
    isBoolean(detection.contextual) &&
    Number.isFinite(minConfidence) &&
    minConfidence >= 0 &&
    minConfidence <= 100 &&
    typeof maskChar === "string" &&
    ALLOWED_MASK_CHARS.has(maskChar) &&
    Number.isInteger(maskLength) &&
    maskLength >= 4 &&
    maskLength <= 64 &&
    (strategy === "partial" || strategy === "full" || strategy === "token") &&
    Number.isInteger(maxInputLength) &&
    maxInputLength > 0 &&
    maxInputLength <= HARD_MAX_INPUT_LENGTH;
  if (!valid) throw new SecretShieldError("INVALID_OPTIONS");

  return {
    regex: detection.regex ?? true,
    ast: detection.ast ?? true,
    entropy: detection.entropy ?? true,
    contextual: detection.contextual ?? true,
    minConfidence,
    masking: { strategy, maskChar, maskLength },
    maxInputLength,
  };
}

function confidenceLevel(confidence: number): ConfidenceLevel {
  if (confidence >= 90) return "very-high";
  if (confidence >= 70) return "high";
  if (confidence >= 40) return "suspicious";
  return "weak";
}

function summarize(items: ReadonlyArray<{ severity: Severity }>): FindingSummary {
  const summary: FindingSummary = { total: items.length, critical: 0, high: 0, medium: 0, low: 0 };
  for (const item of items) summary[item.severity]++;
  return summary;
}

function addSummaries(target: FindingSummary, source: FindingSummary): void {
  target.total += source.total;
  target.critical += source.critical;
  target.high += source.high;
  target.medium += source.medium;
  target.low += source.low;
}

function emptyResult(file: string, reason: FileScanResult["reason"]): FileScanResult {
  return {
    file,
    status: "not-scanned",
    ...(reason !== undefined ? { reason } : {}),
    findings: [],
    summary: summarize([]),
  };
}

function resolveMaxFileSize(options: FileOptions): number {
  const size = options.maxFileSize ?? DEFAULT_MAX_FILE_SIZE;
  if (!Number.isInteger(size) || size <= 0 || size > HARD_MAX_FILE_SIZE) {
    throw new SecretShieldError("INVALID_OPTIONS");
  }
  return size;
}

/**
 * SecretShield core engine.
 *
 * - Fully offline: no network access, no telemetry, no logging.
 * - Results never contain original secret values.
 * - Redaction fails closed: if the output cannot be verified, an error is
 *   thrown and no text is returned.
 * - Files are read but never written.
 */
export class SecretShield {
  private readonly options: ResolvedOptions;
  private readonly customRules = new Map<
    string,
    { definition: Readonly<CustomRuleDefinition>; rule: DetectionRule }
  >();
  private readonly disabledRules = new Set<string>();

  constructor(options?: SecretShieldOptions) {
    this.options = resolveOptions(options);
    const ruleOptions = options?.rules;
    if (ruleOptions !== undefined) {
      if (typeof ruleOptions !== "object" || ruleOptions === null) {
        throw new SecretShieldError("INVALID_OPTIONS");
      }
      for (const definition of ruleOptions.custom ?? []) this.registerRule(definition);
      for (const id of ruleOptions.disabled ?? []) {
        if (typeof id !== "string") throw new SecretShieldError("INVALID_OPTIONS");
        this.disabledRules.add(id);
      }
    }
  }

  // -------------------------------------------------------------------------
  // Text
  // -------------------------------------------------------------------------

  /** Detects secrets without modifying the input. */
  scan(input: string, options: ScanOptions = {}): ScanResult {
    return this.guard(() => {
      const { findings } = this.process(input, options);
      return { findings, summary: summarize(findings) };
    });
  }

  /**
   * Detects and masks secrets. Formatting, quotes and non-sensitive values are
   * preserved. Fails closed: if the result cannot be verified, an error is
   * thrown and no text is returned.
   */
  redact(input: string, options: ScanOptions = {}): RedactResult {
    return this.guard(() => {
      const { findings, text } = this.process(input, options);
      return { text, findings, summary: summarize(findings) };
    });
  }

  /**
   * Protects a prompt intended for an LLM. Fenced code blocks (```ts, ```json,
   * ```yaml…) are analysed with the matching parser.
   */
  redactPrompt(prompt: string): RedactResult {
    return this.redact(prompt, { language: "text" });
  }

  // -------------------------------------------------------------------------
  // Files and directories (read-only)
  // -------------------------------------------------------------------------

  async scanFile(filePath: string, options: FileOptions = {}): Promise<FileScanResult> {
    const result = await this.redactFile(filePath, options);
    delete result.text;
    return result;
  }

  /** Returns a redacted version of a file. The file on disk is never modified. */
  async redactFile(filePath: string, options: FileOptions = {}): Promise<FileRedactResult> {
    if (typeof filePath !== "string" || filePath.length === 0) {
      throw new SecretShieldError("INVALID_INPUT");
    }
    const maxFileSize = resolveMaxFileSize(options);
    const outcome = await readTextFile(filePath, maxFileSize);
    if (!outcome.ok) return emptyResult(filePath, outcome.reason);
    return this.guard(() => {
      const language = options.language ?? detectLanguage(filePath);
      const { findings, text } = this.process(outcome.text, { file: filePath, language });
      return { file: filePath, status: "scanned", findings, summary: summarize(findings), text };
    });
  }

  /**
   * Scans a directory tree. Symbolic links are never followed, ignored and
   * unreadable paths are reported in `notScanned`.
   */
  async scanDirectory(
    root: string,
    options: DirectoryScanOptions = {},
  ): Promise<DirectoryScanResult> {
    if (typeof root !== "string" || root.length === 0) throw new SecretShieldError("INVALID_INPUT");
    const maxFileSize = resolveMaxFileSize(options);
    const maxFiles = options.maxFiles ?? 20_000;
    const maxDepth = options.maxDepth ?? 32;
    const concurrency = options.concurrency ?? 8;
    const ignore = options.ignore ?? [];
    if (
      !Number.isInteger(maxFiles) ||
      maxFiles <= 0 ||
      maxFiles > 1_000_000 ||
      !Number.isInteger(maxDepth) ||
      maxDepth < 0 ||
      maxDepth > 256 ||
      !Number.isInteger(concurrency) ||
      concurrency < 1 ||
      concurrency > 64 ||
      !Array.isArray(ignore) ||
      !ignore.every((p) => typeof p === "string")
    ) {
      throw new SecretShieldError("INVALID_OPTIONS");
    }

    const walk = await walkDirectory(root, {
      useIgnoreFile: options.useIgnoreFile ?? true,
      ignore,
      maxFiles,
      maxDepth,
      signal: options.signal,
    });

    const files: FileScanResult[] = [];
    const notScanned = [...walk.notScanned];
    const summary = summarize([]);
    let scanned = 0;
    let next = 0;

    const worker = async (): Promise<void> => {
      while (next < walk.files.length) {
        if (options.signal?.aborted) throw new SecretShieldError("ABORTED");
        const relative = walk.files[next++] as string;
        const absolute = path.join(walk.root, ...relative.split("/"));
        const outcome = await readTextFile(absolute, maxFileSize);
        if (!outcome.ok) {
          notScanned.push({ file: relative, reason: outcome.reason });
        } else {
          const language = options.language ?? detectLanguage(relative);
          let result: FileScanResult;
          try {
            const { findings } = this.process(outcome.text, { file: relative, language });
            result = { file: relative, status: "scanned", findings, summary: summarize(findings) };
          } catch (error) {
            const safe = toSafeError(error);
            if (safe.code === "INPUT_TOO_LARGE") {
              notScanned.push({ file: relative, reason: "too-large" });
              continue;
            }
            throw safe;
          }
          scanned++;
          if (result.findings.length > 0) {
            files.push(result);
            addSummaries(summary, result.summary);
          }
        }
        options.onProgress?.({ scanned, notScanned: notScanned.length });
      }
    };

    try {
      await Promise.all(
        Array.from({ length: Math.min(concurrency, walk.files.length || 1) }, worker),
      );
    } catch (error) {
      throw toSafeError(error);
    }

    files.sort((a, b) => (a.file < b.file ? -1 : a.file > b.file ? 1 : 0));
    notScanned.sort((a, b) => (a.file < b.file ? -1 : a.file > b.file ? 1 : 0));
    return {
      root: walk.root,
      files,
      notScanned,
      scannedFiles: scanned,
      truncated: walk.truncated,
      summary,
    };
  }

  // -------------------------------------------------------------------------
  // Objects
  // -------------------------------------------------------------------------

  /**
   * Returns a deep copy of `input` with sensitive values masked: values of
   * sensitive properties (`password`, `apiKey`…) and known secret formats in
   * any string. The input is never mutated.
   */
  redactObject<T>(input: T): ObjectRedactResult<T> {
    return this.guard(() => {
      const masker = new Masker(this.options.masking);
      const findings: ObjectSecretFinding[] = [];
      const context = this.extractContext();
      try {
        const value = redactObjectValue(input, {
          namedCandidate: (name, value) => {
            if (value.length > this.options.maxInputLength)
              throw new SecretShieldError("INPUT_TOO_LARGE");
            const candidate = assignedValueCandidate(
              name,
              value,
              0,
              BASE_CONFIDENCE.ast,
              "object-sensitive-property",
              context,
            );
            return candidate && candidate.confidence >= this.options.minConfidence
              ? candidate
              : undefined;
          },
          mask: (value, candidate) => masker.maskValue(value, candidate),
          redactText: (value) => this.process(value, { language: "text" }, masker),
          onFinding: (candidate, findingPath, masked) => {
            findings.push({
              id: randomUUID(),
              ruleId: candidate.ruleId,
              category: candidate.category,
              severity: candidate.severity,
              confidence: candidate.confidence,
              confidenceLevel: confidenceLevel(candidate.confidence),
              path: findingPath,
              maskedValue: masked,
            });
          },
        }) as T;
        return { value, findings, summary: summarize(findings) };
      } finally {
        masker.dispose();
      }
    });
  }

  // -------------------------------------------------------------------------
  // Rules
  // -------------------------------------------------------------------------

  /** Registers a custom rule (compiled with RE2: linear time, no ReDoS). */
  registerRule(definition: CustomRuleDefinition): RuleInfo {
    const normalized = normalizeCustomRule(definition);
    if (this.customRules.has(normalized.id) || BUILTIN_RULES.some((r) => r.id === normalized.id)) {
      throw new SecretShieldError("DUPLICATE_RULE");
    }
    if (this.customRules.size >= MAX_CUSTOM_RULES) throw new SecretShieldError("TOO_MANY_RULES");
    const rule = compileCustomRule(normalized);
    this.customRules.set(normalized.id, { definition: normalized, rule });
    if (normalized.enabled === false) this.disabledRules.add(normalized.id);
    else this.disabledRules.delete(normalized.id);
    return this.ruleInfo(rule, "custom");
  }

  /** Removes a custom rule. Built-in rules cannot be removed, only disabled. */
  removeRule(id: string): void {
    if (!this.customRules.delete(id)) throw new SecretShieldError("RULE_NOT_FOUND");
    this.disabledRules.delete(id);
  }

  /** Enables or disables a built-in or custom rule. */
  setRuleEnabled(id: string, enabled: boolean): void {
    const exists = this.customRules.has(id) || BUILTIN_RULES.some((r) => r.id === id);
    if (!exists) throw new SecretShieldError("RULE_NOT_FOUND");
    if (enabled) this.disabledRules.delete(id);
    else this.disabledRules.add(id);
  }

  listRules(): RuleInfo[] {
    return [
      ...BUILTIN_RULES.map((rule) => this.ruleInfo(rule, "builtin")),
      ...[...this.customRules.values()].map(({ rule }) => this.ruleInfo(rule, "custom")),
    ];
  }

  /**
   * Tests a rule definition against a sample without registering it. Only that
   * rule runs, so the result shows exactly what it would detect.
   */
  testRule(definition: CustomRuleDefinition, sample: string): RedactResult {
    return this.guard(() => {
      const rule = compileCustomRule(normalizeCustomRule({ ...definition, enabled: true }));
      const { findings, text } = this.process(sample, { language: "text" }, undefined, [rule]);
      return { text, findings, summary: summarize(findings) };
    });
  }

  // -------------------------------------------------------------------------
  // Reports and validation
  // -------------------------------------------------------------------------

  /** Generates a shareable report: no secret values, no masked values, no lengths. */
  generateReport(input: ReportInput, format: ReportFormat = "json"): string {
    return this.guard(() => generateReport(input, format));
  }

  /**
   * Verifies a redaction result: re-scans the redacted text for residual
   * secrets and checks that findings carry only allowed fields.
   */
  validate(result: RedactResult): ValidationResult {
    return this.guard(() => {
      if (typeof result !== "object" || result === null || typeof result.text !== "string") {
        throw new SecretShieldError("INVALID_INPUT");
      }
      const issues: ValidationIssue[] = [];
      for (const finding of result.findings ?? []) {
        if (typeof finding !== "object" || finding === null) {
          issues.push({ code: "INVALID_FINDING" });
          continue;
        }
        if (Object.keys(finding).some((key) => !FINDING_KEYS.has(key))) {
          issues.push({ code: "UNEXPECTED_FINDING_FIELD", line: finding.line });
        }
        if (typeof finding.maskedValue !== "string" || !this.looksMasked(finding.maskedValue)) {
          issues.push({ code: "INVALID_FINDING", line: finding.line });
        }
      }
      const expected = summarize(result.findings ?? []);
      const actual = result.summary;
      if (
        !actual ||
        actual.total !== expected.total ||
        actual.critical !== expected.critical ||
        actual.high !== expected.high ||
        actual.medium !== expected.medium ||
        actual.low !== expected.low
      ) {
        issues.push({ code: "SUMMARY_MISMATCH" });
      }
      for (const residual of this.process(result.text, { language: "text" }).findings) {
        issues.push({ code: "RESIDUAL_SECRET", line: residual.line });
      }
      return { valid: issues.length === 0, issues };
    });
  }

  // -------------------------------------------------------------------------
  // Internals
  // -------------------------------------------------------------------------

  private guard<T>(operation: () => T): T {
    try {
      return operation();
    } catch (error) {
      throw toSafeError(error);
    }
  }

  private ruleInfo(rule: DetectionRule, source: RuleInfo["source"]): RuleInfo {
    return {
      id: rule.id,
      name: rule.name,
      category: rule.category,
      severity: rule.severity,
      source,
      enabled: !this.disabledRules.has(rule.id),
    };
  }

  private extractContext(): ExtractContext {
    return { entropy: this.options.entropy, contextual: this.options.contextual };
  }

  private looksMasked(masked: string): boolean {
    return (
      isAlreadyRedacted(masked) || /^\[[A-Z0-9_:#-]{1,48}\]$/.test(masked) || /^"/.test(masked)
    );
  }

  private activeRules(): DetectionRule[] {
    if (!this.options.regex) return [];
    const rules = [...BUILTIN_RULES, ...[...this.customRules.values()].map(({ rule }) => rule)];
    return rules.filter((rule) => !this.disabledRules.has(rule.id));
  }

  private process(
    input: string,
    scanOptions: ScanOptions,
    sharedMasker?: Masker,
    rulesOverride?: DetectionRule[],
  ): { findings: SecretFinding[]; text: string } {
    if (typeof input !== "string") throw new SecretShieldError("INVALID_INPUT");
    if (input.length > this.options.maxInputLength) throw new SecretShieldError("INPUT_TOO_LARGE");
    if (typeof scanOptions !== "object" || scanOptions === null) {
      throw new SecretShieldError("INVALID_OPTIONS");
    }

    const context = this.extractContext();
    const language = scanOptions.language ?? detectLanguage(scanOptions.file);
    const ast =
      rulesOverride === undefined && this.options.ast && this.options.contextual
        ? astCandidates(input, language, context)
        : undefined;

    const candidates: Candidate[] = detect(input, rulesOverride ?? this.activeRules(), {
      ...context,
      minConfidence: this.options.minConfidence,
      ...(ast ? { extra: ast.candidates, yamlPlainStarts: ast.yamlPlainStarts } : {}),
    });

    const masker = sharedMasker ?? new Masker(this.options.masking);
    const lines = new LineIndex(input);
    const parts: string[] = [];
    const findings: SecretFinding[] = [];
    const verify = new Set<string>();
    let cursor = 0;

    try {
      // Candidates are sorted and non-overlapping: rebuild the text by
      // replacing source offsets only, never by regenerating code (spec §5.2).
      for (const candidate of candidates) {
        const value = input.slice(candidate.start, candidate.end);
        const masked = masker.maskValue(value, candidate);
        if (candidate.propagate && value.length >= MIN_PROPAGATION_LENGTH) verify.add(value);

        parts.push(input.slice(cursor, candidate.start), masked);
        cursor = candidate.end;

        const start = lines.position(candidate.start);
        const end = lines.position(candidate.end);
        findings.push({
          id: randomUUID(),
          ruleId: candidate.ruleId,
          category: candidate.category,
          severity: candidate.severity,
          confidence: candidate.confidence,
          confidenceLevel: confidenceLevel(candidate.confidence),
          ...(scanOptions.file !== undefined ? { file: scanOptions.file } : {}),
          line: start.line,
          column: start.column,
          endLine: end.line,
          endColumn: end.column,
          maskedValue: masked,
        });
      }
      parts.push(input.slice(cursor));
      const text = parts.join("");

      // Pipeline step 9: verify that no detected secret survived (fail closed).
      for (const value of verify) {
        if (text.includes(value)) throw new SecretShieldError("REDACTION_INCOMPLETE");
      }
      return { findings, text };
    } finally {
      if (!sharedMasker) masker.dispose();
      verify.clear();
    }
  }
}
