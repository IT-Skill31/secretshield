import { randomUUID } from "node:crypto";
import { LineIndex } from "./analyzer/positions.js";
import { MIN_PROPAGATION_LENGTH, detect } from "./detector/detect.js";
import { SecretShieldError, toSafeError } from "./errors.js";
import { Masker, type ResolvedMaskingOptions } from "./redaction/mask.js";
import { BUILTIN_RULES } from "./rules/builtin.js";
import type { Candidate } from "./rules/types.js";
import type {
  ConfidenceLevel,
  FindingSummary,
  RedactResult,
  ScanOptions,
  ScanResult,
  SecretFinding,
  SecretShieldOptions,
} from "./types.js";

interface ResolvedOptions {
  regex: boolean;
  entropy: boolean;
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

function resolveOptions(options: SecretShieldOptions = {}): ResolvedOptions {
  if (typeof options !== "object" || options === null) {
    throw new SecretShieldError("INVALID_OPTIONS");
  }
  const minConfidence = options.detection?.minConfidence ?? 40;
  const maskChar = options.masking?.maskChar ?? "*";
  const maskLength = options.masking?.maskLength ?? 8;
  const strategy = options.masking?.strategy ?? "partial";
  const maxInputLength = options.limits?.maxInputLength ?? DEFAULT_MAX_INPUT_LENGTH;

  const valid =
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
    regex: options.detection?.regex ?? true,
    entropy: options.detection?.entropy ?? true,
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

function summarize(findings: readonly SecretFinding[]): FindingSummary {
  const summary: FindingSummary = {
    total: findings.length,
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
  };
  for (const finding of findings) summary[finding.severity]++;
  return summary;
}

/**
 * SecretShield core engine. Runs fully offline: no network, no disk access,
 * no logging. Results never contain original secret values.
 */
export class SecretShield {
  private readonly options: ResolvedOptions;

  constructor(options?: SecretShieldOptions) {
    this.options = resolveOptions(options);
  }

  /** Detects secrets without modifying the input. */
  scan(input: string, options: ScanOptions = {}): ScanResult {
    try {
      const { findings } = this.process(input, options);
      return { findings, summary: summarize(findings) };
    } catch (error) {
      throw toSafeError(error);
    }
  }

  /**
   * Detects and masks secrets. Formatting, quotes and non-sensitive values are
   * preserved. Fails closed: if the result cannot be verified, an error is
   * thrown and no text is returned.
   */
  redact(input: string, options: ScanOptions = {}): RedactResult {
    try {
      const { findings, text } = this.process(input, options);
      return { text, findings, summary: summarize(findings) };
    } catch (error) {
      throw toSafeError(error);
    }
  }

  /** Protects a prompt intended for an LLM. Same guarantees as redact(). */
  redactPrompt(prompt: string): RedactResult {
    return this.redact(prompt);
  }

  private process(
    input: string,
    scanOptions: ScanOptions,
  ): { findings: SecretFinding[]; text: string } {
    if (typeof input !== "string") throw new SecretShieldError("INVALID_INPUT");
    if (input.length > this.options.maxInputLength) throw new SecretShieldError("INPUT_TOO_LARGE");

    const candidates: Candidate[] = this.options.regex
      ? detect(input, BUILTIN_RULES, {
          entropy: this.options.entropy,
          minConfidence: this.options.minConfidence,
        })
      : [];

    const masker = new Masker(this.options.masking);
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
      masker.dispose();
      verify.clear();
    }
  }
}
