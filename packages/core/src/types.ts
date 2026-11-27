/**
 * Public contracts of the SecretShield core engine.
 *
 * SECURITY INVARIANT: no type exported from this module may ever carry the
 * original secret value — not even in an internal or debug field.
 */

export type SecretCategory =
  | "api-key"
  | "client-secret"
  | "password"
  | "jwt"
  | "oauth-token"
  | "private-key"
  | "database-credential"
  | "cloud-credential"
  | "custom";

export type Severity = "low" | "medium" | "high" | "critical";

/**
 * How a detected value is masked.
 * - `public-prefix`: keep a well-known, non-secret vendor prefix (e.g. `sk_live_`, `ghp_`, `AKIA`)
 *   and replace the rest with a fixed-length mask. Falls back to `full` when no public prefix exists.
 * - `full`: replace the whole value with a fixed-length mask.
 * - `placeholder`: replace the whole value with a fixed label (e.g. `[PRIVATE_KEY_REDACTED]`).
 */
export type MaskPolicy = "public-prefix" | "full" | "placeholder";

/**
 * Global masking strategy.
 * - `partial` (default): honours each rule's MaskPolicy (public prefixes only, never suffixes).
 * - `full`: never keeps any prefix.
 * - `token`: replaces values with numbered tokens such as `[REDACTED:api-key#1]`; identical
 *   values in one operation share the same token.
 */
export type MaskingStrategy = "partial" | "full" | "token";

export type ConfidenceLevel = "very-high" | "high" | "suspicious" | "weak";

export interface SecretFinding {
  /** Random identifier. Never derived from the secret value. */
  id: string;
  ruleId: string;
  category: SecretCategory;
  severity: Severity;
  /** 0–100. */
  confidence: number;
  confidenceLevel: ConfidenceLevel;
  file?: string;
  /** 1-based line of the first masked character. */
  line: number;
  /** 1-based column of the first masked character (UTF-16 code units). */
  column: number;
  /** 1-based line of the last masked character. */
  endLine: number;
  /** 1-based column just after the last masked character. */
  endColumn: number;
  /** The masked representation that replaced the value in the output text. */
  maskedValue: string;
}

export interface FindingSummary {
  total: number;
  critical: number;
  high: number;
  medium: number;
  low: number;
}

export interface ScanResult {
  findings: SecretFinding[];
  summary: FindingSummary;
}

export interface RedactResult extends ScanResult {
  /** The input text with every finding masked. */
  text: string;
}

export interface DetectionOptions {
  regex?: boolean;
  /** Reserved for the AST layer (roadmap weeks 3–4). */
  ast?: boolean;
  entropy?: boolean;
  contextual?: boolean;
  /** Findings below this confidence (0–100) are ignored. Default: 40. */
  minConfidence?: number;
}

export interface MaskingOptions {
  strategy?: MaskingStrategy;
  /** Single character used to build masks. Default: `*`. */
  maskChar?: string;
  /** Fixed mask length, independent of the secret length. Default: 8. */
  maskLength?: number;
}

export interface LimitOptions {
  /** Maximum input size in UTF-16 code units. Default: 5_000_000 (~5 MB). */
  maxInputLength?: number;
}

export interface SecretShieldOptions {
  detection?: DetectionOptions;
  masking?: MaskingOptions;
  limits?: LimitOptions;
}

export interface ScanOptions {
  /** Optional file label attached to findings (never read from disk by scan()). */
  file?: string;
}
