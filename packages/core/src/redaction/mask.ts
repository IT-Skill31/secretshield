import { publicPrefixOf } from "../rules/prefixes.js";
import type { Candidate } from "../rules/types.js";
import type { MaskingStrategy } from "../types.js";

export interface ResolvedMaskingOptions {
  strategy: MaskingStrategy;
  maskChar: string;
  maskLength: number;
}

/**
 * Builds masks for one redaction operation.
 *
 * Token numbering uses an in-memory map that lives only as long as this
 * object (one operation). Tokens are sequential numbers — never hashes of the
 * secret, which could be brute-forced for weak passwords.
 */
export class Masker {
  private readonly tokens = new Map<string, string>();
  private readonly counters = new Map<string, number>();
  private readonly mask: string;

  constructor(private readonly options: ResolvedMaskingOptions) {
    this.mask = options.maskChar.repeat(options.maskLength);
  }

  maskValue(value: string, candidate: Candidate): string {
    const masked = this.rawMask(value, candidate);
    // In a YAML plain scalar, `*` starts an alias and `[` a flow sequence:
    // quote the mask so the document stays valid YAML.
    if (candidate.yamlPlain && /^[*&!%@`|>?:,[\]{}#'"-]/.test(masked)) return `"${masked}"`;
    return masked;
  }

  private rawMask(value: string, candidate: Candidate): string {
    if (this.options.strategy === "token") {
      const existing = this.tokens.get(value);
      if (existing !== undefined) return existing;
      const next = (this.counters.get(candidate.category) ?? 0) + 1;
      this.counters.set(candidate.category, next);
      const token = `[REDACTED:${candidate.category}#${next}]`;
      this.tokens.set(value, token);
      return token;
    }

    if (candidate.maskPolicy === "placeholder" && candidate.placeholder !== undefined) {
      return candidate.placeholder;
    }

    if (this.options.strategy === "partial" && candidate.maskPolicy === "public-prefix") {
      const prefix = publicPrefixOf(value);
      if (prefix !== undefined) return prefix + this.mask;
    }

    return this.mask;
  }

  /** Releases every value held for correlation. */
  dispose(): void {
    this.tokens.clear();
    this.counters.clear();
  }
}
