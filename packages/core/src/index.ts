export { SecretShield } from "./engine.js";
export { SecretShieldError, type SecretShieldErrorCode } from "./errors.js";
export { shannonEntropy } from "./entropy/shannon.js";
export type {
  ConfidenceLevel,
  DetectionOptions,
  FindingSummary,
  LimitOptions,
  MaskingOptions,
  MaskingStrategy,
  MaskPolicy,
  RedactResult,
  ScanOptions,
  ScanResult,
  SecretCategory,
  SecretFinding,
  SecretShieldOptions,
  Severity,
} from "./types.js";
