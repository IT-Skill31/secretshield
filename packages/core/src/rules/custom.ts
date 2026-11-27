import { RE2JS } from "re2js";
import { SecretShieldError } from "../errors.js";
import {
  SECRET_CATEGORIES,
  SEVERITIES,
  type CustomRuleDefinition,
  type MaskPolicy,
} from "../types.js";
import type { Candidate, DetectionRule } from "./types.js";

/*
 * Custom rules are untrusted input (they may come from a cloned repository or
 * a shared config). They are validated strictly and compiled with RE2JS, which
 * guarantees linear-time matching: catastrophic backtracking (ReDoS) is
 * impossible by construction (spec §6.4, OWASP A05 / API4).
 */

export const MAX_CUSTOM_RULES = 256;
const MAX_PATTERN_LENGTH = 1024;
const MAX_MATCHES_PER_RULE = 10_000;
const ID_PATTERN = /^[a-z0-9][a-z0-9._-]{0,63}$/;
const PLACEHOLDER_PATTERN = /^\[[A-Z0-9_:#-]{1,48}\]$/;
const MASK_POLICIES: readonly MaskPolicy[] = ["public-prefix", "full", "placeholder"];

function invalid(): never {
  throw new SecretShieldError("INVALID_RULE");
}

function compileFlags(flags: string): number {
  let compiled = 0;
  for (const flag of flags) {
    switch (flag) {
      case "i":
        compiled |= RE2JS.CASE_INSENSITIVE;
        break;
      case "m":
        compiled |= RE2JS.MULTILINE;
        break;
      case "s":
        compiled |= RE2JS.DOTALL;
        break;
      case "g":
      case "d":
      case "u":
        break; // irrelevant for RE2JS
      default:
        invalid();
    }
  }
  return compiled;
}

/** Validates a definition and returns a frozen, normalized copy. */
export function normalizeCustomRule(
  definition: CustomRuleDefinition,
): Readonly<CustomRuleDefinition> {
  if (typeof definition !== "object" || definition === null) invalid();
  const { id, name, category, severity, confidence } = definition;
  if (typeof id !== "string" || !ID_PATTERN.test(id)) invalid();
  if (typeof name !== "string" || name.length === 0 || name.length > 100) invalid();
  if (definition.description !== undefined) {
    if (typeof definition.description !== "string" || definition.description.length > 500)
      invalid();
  }
  if (!SECRET_CATEGORIES.includes(category)) invalid();
  if (!SEVERITIES.includes(severity)) invalid();
  if (!Number.isInteger(confidence) || confidence < 0 || confidence > 100) invalid();

  const maskPolicy = definition.maskPolicy ?? "full";
  if (!MASK_POLICIES.includes(maskPolicy)) invalid();
  if (maskPolicy === "placeholder") {
    if (
      typeof definition.placeholder !== "string" ||
      !PLACEHOLDER_PATTERN.test(definition.placeholder)
    ) {
      invalid();
    }
  }
  if (definition.secretGroup !== undefined) {
    if (
      !Number.isInteger(definition.secretGroup) ||
      definition.secretGroup < 0 ||
      definition.secretGroup > 20
    ) {
      invalid();
    }
  }
  if (definition.keywords !== undefined) {
    if (
      !Array.isArray(definition.keywords) ||
      definition.keywords.length > 32 ||
      !definition.keywords.every((k) => typeof k === "string" && k.length > 0 && k.length <= 64)
    ) {
      invalid();
    }
  }

  let source: string;
  let flags: string;
  if (definition.pattern instanceof RegExp) {
    source = definition.pattern.source;
    flags = definition.pattern.flags;
  } else if (typeof definition.pattern === "string") {
    source = definition.pattern;
    flags = definition.flags ?? "";
    if (typeof flags !== "string") invalid();
  } else {
    invalid();
  }
  if (source.length === 0 || source.length > MAX_PATTERN_LENGTH) invalid();
  compileFlags(flags);

  return Object.freeze({
    id,
    name,
    ...(definition.description !== undefined ? { description: definition.description } : {}),
    category,
    severity,
    pattern: source,
    flags: flags.replace(/[gdu]/g, ""),
    confidence,
    enabled: definition.enabled ?? true,
    ...(definition.secretGroup !== undefined ? { secretGroup: definition.secretGroup } : {}),
    maskPolicy,
    ...(definition.placeholder !== undefined ? { placeholder: definition.placeholder } : {}),
    ...(definition.keywords !== undefined
      ? { keywords: definition.keywords.map((k) => k.toLowerCase()) }
      : {}),
  });
}

/** Compiles a normalized definition into an internal detection rule. */
export function compileCustomRule(definition: Readonly<CustomRuleDefinition>): DetectionRule {
  let compiled: RE2JS;
  try {
    compiled = RE2JS.compile(definition.pattern as string, compileFlags(definition.flags ?? ""));
  } catch {
    // RE2 syntax error (e.g. lookbehind or backreference). The original error
    // message quotes the pattern, so it is not propagated.
    invalid();
  }
  const group = definition.secretGroup ?? 0;
  if (group > compiled.groupCount()) invalid();

  const base = {
    ruleId: definition.id,
    category: definition.category,
    severity: definition.severity,
    confidence: definition.confidence,
    maskPolicy: definition.maskPolicy ?? "full",
    ...(definition.placeholder !== undefined ? { placeholder: definition.placeholder } : {}),
    propagate: true,
  } satisfies Omit<Candidate, "start" | "end">;

  return {
    id: definition.id,
    name: definition.name,
    category: definition.category,
    severity: definition.severity,
    baseConfidence: definition.confidence,
    maskPolicy: base.maskPolicy,
    ...(definition.placeholder !== undefined ? { placeholder: definition.placeholder } : {}),
    ...(definition.keywords !== undefined ? { keywords: definition.keywords } : {}),
    scan(input) {
      const candidates: Candidate[] = [];
      const matcher = compiled.matcher(input);
      let count = 0;
      while (matcher.find() && count < MAX_MATCHES_PER_RULE) {
        count++;
        const start = matcher.start(group);
        const end = matcher.end(group);
        if (start < 0 || end <= start) continue;
        candidates.push({ ...base, start, end });
      }
      return candidates;
    },
  };
}
