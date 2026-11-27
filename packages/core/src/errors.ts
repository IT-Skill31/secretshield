/**
 * Error handling (spec §8.2, OWASP A10).
 *
 * Every error thrown by the engine is a SecretShieldError with a stable `code`
 * and a fixed, generic message. Messages NEVER embed analysed content, and
 * underlying errors (e.g. from parsers, which may quote source snippets) are
 * never attached as `cause`.
 */

export type SecretShieldErrorCode =
  | "INVALID_INPUT"
  | "INPUT_TOO_LARGE"
  | "INVALID_OPTIONS"
  | "REDACTION_INCOMPLETE"
  | "INTERNAL_ERROR";

const MESSAGES: Record<SecretShieldErrorCode, string> = {
  INVALID_INPUT: "The input must be a string.",
  INPUT_TOO_LARGE: "The input exceeds the configured maximum size.",
  INVALID_OPTIONS: "Invalid SecretShield options.",
  REDACTION_INCOMPLETE:
    "Redaction could not be verified; the output was withheld to avoid leaking a secret.",
  INTERNAL_ERROR: "SecretShield encountered an internal error while processing the input.",
};

export class SecretShieldError extends Error {
  readonly code: SecretShieldErrorCode;

  constructor(code: SecretShieldErrorCode) {
    super(MESSAGES[code]);
    this.name = "SecretShieldError";
    this.code = code;
  }
}

/**
 * Converts any unknown failure into a generic SecretShieldError without
 * propagating the original message, stack or cause.
 */
export function toSafeError(error: unknown): SecretShieldError {
  if (error instanceof SecretShieldError) return error;
  return new SecretShieldError("INTERNAL_ERROR");
}
