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
  | "generic-secret"
  | "custom";

export const SECRET_CATEGORIES: readonly SecretCategory[] = [
  "api-key",
  "client-secret",
  "password",
  "jwt",
  "oauth-token",
  "private-key",
  "database-credential",
  "cloud-credential",
  "generic-secret",
  "custom",
];

export type Severity = "low" | "medium" | "high" | "critical";

export const SEVERITIES: readonly Severity[] = ["low", "medium", "high", "critical"];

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

/** Source language used to select a syntax-aware analyzer. */
export type Language = "javascript" | "typescript" | "json" | "yaml" | "dotenv" | "text";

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
  /** Pattern-based rules (built-in and custom). Default: true. */
  regex?: boolean;
  /** Syntax-aware analysis for JavaScript, TypeScript, JSON and YAML. Default: true. */
  ast?: boolean;
  /** Entropy signal and high-entropy string detection. Default: true. */
  entropy?: boolean;
  /** Name/context scoring of assigned values. Default: true. */
  contextual?: boolean;
  /** Findings below this confidence (0–100) are ignored. Default: 40. */
  minConfidence?: number;
}

export interface MaskingOptions {
  strategy?: MaskingStrategy;
  /** Single character used to build masks (allow-listed). Default: `*`. */
  maskChar?: string;
  /** Fixed mask length, independent of the secret length. Default: 8. */
  maskLength?: number;
}

export interface LimitOptions {
  /** Maximum input size in UTF-16 code units. Default: 5_000_000 (~5 MB). */
  maxInputLength?: number;
}

export interface RuleOptions {
  /** Ids of built-in or custom rules to disable. */
  disabled?: string[];
  /** Custom rules to register at construction time. */
  custom?: CustomRuleDefinition[];
}

export interface SecretShieldOptions {
  detection?: DetectionOptions;
  masking?: MaskingOptions;
  limits?: LimitOptions;
  rules?: RuleOptions;
}

export interface ScanOptions {
  /** Optional file label attached to findings; also used to infer the language. */
  file?: string;
  /** Overrides language detection. */
  language?: Language;
}

/**
 * A user-defined detection rule. Patterns are compiled with RE2 semantics
 * (linear time, no backreferences or lookarounds) to rule out ReDoS.
 */
export interface CustomRuleDefinition {
  /** Lowercase identifier: letters, digits, `-`, `_`, `.` (max 64). */
  id: string;
  name: string;
  description?: string;
  category: SecretCategory;
  severity: Severity;
  /** RE2 pattern source, or a RegExp whose source is RE2-compatible. */
  pattern: string | RegExp;
  /** Subset of `i`, `m`, `s`. Ignored when `pattern` is a RegExp (its flags are used). */
  flags?: string;
  /** 0–100. */
  confidence: number;
  enabled?: boolean;
  /** Capture group holding the secret. Default: the whole match. */
  secretGroup?: number;
  /** Default: `full`. */
  maskPolicy?: MaskPolicy;
  /** Required when maskPolicy is `placeholder`, e.g. `[INTERNAL_SECRET]`. */
  placeholder?: string;
  /** Lowercase substrings used as a fast pre-filter. */
  keywords?: string[];
}

export interface RuleInfo {
  id: string;
  name: string;
  category: SecretCategory;
  severity: Severity;
  source: "builtin" | "custom";
  enabled: boolean;
}

// ---------------------------------------------------------------------------
// Files and directories
// ---------------------------------------------------------------------------

export type NotScannedReason =
  "ignored" | "binary" | "too-large" | "symlink" | "unreadable" | "not-a-file" | "limit-reached";

export interface FileOptions {
  /** Maximum file size in bytes. Default: 2 MiB. */
  maxFileSize?: number;
  /** Overrides language detection from the file extension. */
  language?: Language;
}

export interface FileScanResult extends ScanResult {
  /** The path as provided (scanFile) or relative to the root with `/` (scanDirectory). */
  file: string;
  status: "scanned" | "not-scanned";
  reason?: NotScannedReason;
}

export interface FileRedactResult extends FileScanResult {
  /** Redacted content. Present only when status is `scanned`. The file on disk is never modified. */
  text?: string;
}

export interface DirectoryScanOptions extends FileOptions {
  /** Read `.secretshieldignore` at the root. Disable for untrusted workspaces. Default: true. */
  useIgnoreFile?: boolean;
  /** Extra ignore patterns (gitignore syntax subset). */
  ignore?: string[];
  /** Maximum number of files to scan. Default: 20_000. */
  maxFiles?: number;
  /** Maximum directory depth. Default: 32. */
  maxDepth?: number;
  /** Parallel file reads. Default: 8. */
  concurrency?: number;
  signal?: AbortSignal;
  onProgress?: (progress: { scanned: number; notScanned: number }) => void;
}

export interface NotScannedEntry {
  file: string;
  reason: NotScannedReason;
}

export interface DirectoryScanResult {
  /** Absolute, resolved root directory. */
  root: string;
  /** Scanned files that contain at least one finding. */
  files: FileScanResult[];
  /** Files and directories that were NOT analysed. They must never be presented as safe. */
  notScanned: NotScannedEntry[];
  scannedFiles: number;
  /** True when maxFiles was reached before the walk completed. */
  truncated: boolean;
  summary: FindingSummary;
}

// ---------------------------------------------------------------------------
// Objects
// ---------------------------------------------------------------------------

export interface ObjectSecretFinding {
  id: string;
  ruleId: string;
  category: SecretCategory;
  severity: Severity;
  confidence: number;
  confidenceLevel: ConfidenceLevel;
  /** JSONPath-like location, e.g. `$.database.password` or `$.items[0]["x-api-key"]`. */
  path: string;
  maskedValue: string;
}

export interface ObjectRedactResult<T> {
  /** A deep copy of the input with sensitive values masked. The input is never mutated. */
  value: T;
  findings: ObjectSecretFinding[];
  summary: FindingSummary;
}

// ---------------------------------------------------------------------------
// Reports and validation
// ---------------------------------------------------------------------------

export type ReportFormat = "json" | "markdown" | "sarif";

export type ReportInput =
  | ScanResult
  | FileScanResult
  | DirectoryScanResult
  | ObjectRedactResult<unknown>
  | readonly FileScanResult[];

export interface ValidationIssue {
  code: "RESIDUAL_SECRET" | "SUMMARY_MISMATCH" | "UNEXPECTED_FINDING_FIELD" | "INVALID_FINDING";
  /** 1-based line in the redacted text, when relevant. */
  line?: number;
}

export interface ValidationResult {
  valid: boolean;
  issues: ValidationIssue[];
}
