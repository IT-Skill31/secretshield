import { shannonEntropy } from "../entropy/shannon.js";
import {
  authSchemeCredentialOffset,
  classifySensitiveName,
  isLikelyNonSecretValue,
} from "../rules/names.js";
import { publicPrefixOf } from "../rules/prefixes.js";
import type { Candidate, ExtractContext } from "../rules/types.js";
import type { SecretCategory, Severity } from "../types.js";

export const SEVERITY_BY_CATEGORY: Record<SecretCategory, Severity> = {
  "api-key": "high",
  "client-secret": "high",
  password: "high",
  jwt: "high",
  "oauth-token": "high",
  "private-key": "critical",
  "database-credential": "critical",
  "cloud-credential": "critical",
  "generic-secret": "medium",
  custom: "medium",
};

/**
 * Base confidence by evidence source (spec §4.4: pattern, name, AST context,
 * entropy). A value assigned to a sensitive name scores higher when its
 * syntactic role was confirmed by a parser than when inferred by a regex.
 */
export const BASE_CONFIDENCE = {
  regexUnquoted: 55,
  regexQuoted: 60,
  ast: 70,
} as const;

/** Contextual score for a value assigned to a sensitive name. */
export function scoreAssignedValue(
  value: string,
  category: SecretCategory,
  base: number,
  context: ExtractContext,
): number | undefined {
  const minLength = category === "password" ? 4 : 8;
  if (value.length < minLength) return undefined;
  if (isLikelyNonSecretValue(value)) return undefined;
  // Short lowercase words under password-like names are usually enum values
  // ("high", "plain", "bcrypt"), not credentials.
  if (value.length < 8 && /^[a-z]+$/.test(value)) return undefined;

  const hasDigit = /\d/.test(value);
  const hasLetter = /[A-Za-z]/.test(value);
  let score = base;

  if (category === "password") score += 10;
  if (publicPrefixOf(value) !== undefined) score += 15;
  if (hasDigit && hasLetter) score += 5;

  if (context.entropy) {
    const entropy = shannonEntropy(value);
    if (entropy >= 3.5) score += 15;
    else if (entropy >= 3.0) score += 10;
    else if (entropy < 2.0) score -= 15;
    // Non-password names holding low-entropy plain words are usually not secrets.
    if (category !== "password" && entropy < 3.0 && !hasDigit) return undefined;
  }

  return Math.max(0, Math.min(95, score));
}

/**
 * Builds a candidate for `value` (located at `valueStart` in the input)
 * assigned to `name`. Handles `Bearer <token>` style values by masking only
 * the credential. Returns undefined when the pair does not look sensitive.
 */
export function assignedValueCandidate(
  name: string,
  value: string,
  valueStart: number,
  base: number,
  ruleId: string,
  context: ExtractContext,
  rawLength: number = value.length,
): Candidate | undefined {
  if (!context.contextual) return undefined;
  const category = classifySensitiveName(name);
  if (category === undefined) return undefined;

  let secret = value;
  let start = valueStart;
  let end = valueStart + rawLength;
  const credentialOffset = authSchemeCredentialOffset(value);
  if (credentialOffset !== undefined && rawLength === value.length) {
    secret = value.slice(credentialOffset);
    start = valueStart + credentialOffset;
  }

  const confidence = scoreAssignedValue(secret, category, base, context);
  if (confidence === undefined) return undefined;
  end = Math.max(end, start + 1);

  return {
    start,
    end,
    ruleId,
    category,
    severity: SEVERITY_BY_CATEGORY[category],
    confidence,
    maskPolicy: "public-prefix",
    propagate: true,
  };
}
