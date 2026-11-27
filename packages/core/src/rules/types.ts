import type { MaskPolicy, SecretCategory, Severity } from "../types.js";

/** Internal detection candidate. Holds offsets only, never the value itself. */
export interface Candidate {
  start: number;
  end: number;
  ruleId: string;
  category: SecretCategory;
  severity: Severity;
  confidence: number;
  maskPolicy: MaskPolicy;
  placeholder?: string;
  /** The value is a YAML plain (unquoted) scalar: masks starting with a YAML indicator get quoted. */
  yamlPlain?: boolean;
  /**
   * When true, other verbatim occurrences of the same value in the input are
   * masked too, and the output is verified not to contain the value.
   * False for low-sensitivity parts such as URI usernames.
   */
  propagate: boolean;
}

export interface ExtractContext {
  entropy: boolean;
  contextual: boolean;
}

export interface DetectionRule {
  id: string;
  name: string;
  category: SecretCategory;
  severity: Severity;
  baseConfidence: number;
  maskPolicy: MaskPolicy;
  placeholder?: string;
  /** Lowercase substrings; the rule is skipped when none occurs in the input. */
  keywords?: readonly string[];
  /** Must carry the `g` and `d` flags. Quantifiers must be bounded (ReDoS). */
  pattern?: RegExp;
  /** Turns a regex match into candidates. Defaults to the whole match. */
  extract?: (match: RegExpExecArray, context: ExtractContext) => Candidate[];
  /**
   * Custom linear-time scanner, used instead of `pattern` when a single
   * regular expression cannot guarantee linear time (e.g. multi-line blocks).
   */
  scan?: (input: string, context: ExtractContext) => Candidate[];
}
