export { SecretShield } from "./engine.js";
export { SecretShieldError, type SecretShieldErrorCode } from "./errors.js";
export { shannonEntropy } from "./entropy/shannon.js";
export { detectLanguage } from "./parsers/language.js";
export { DEFAULT_IGNORE_PATTERNS } from "./fs/ignore.js";
export { IGNORE_FILE_NAME } from "./fs/files.js";
export { VERSION } from "./version.js";
export { SECRET_CATEGORIES, SEVERITIES } from "./types.js";
export type {
  ConfidenceLevel,
  CustomRuleDefinition,
  DetectionOptions,
  DirectoryScanOptions,
  DirectoryScanResult,
  FileOptions,
  FileRedactResult,
  FileScanResult,
  FindingSummary,
  Language,
  LimitOptions,
  MaskingOptions,
  MaskingStrategy,
  MaskPolicy,
  NotScannedEntry,
  NotScannedReason,
  ObjectRedactResult,
  ObjectSecretFinding,
  RedactResult,
  ReportFormat,
  ReportInput,
  RuleInfo,
  RuleOptions,
  ScanOptions,
  ScanResult,
  SecretCategory,
  SecretFinding,
  SecretShieldOptions,
  Severity,
  ValidationIssue,
  ValidationResult,
} from "./types.js";
export type { JsonReport, ReportEntry } from "./reporting/report.js";
