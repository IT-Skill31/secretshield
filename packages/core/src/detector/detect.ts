import type { Candidate, DetectionRule, ExtractContext } from "../rules/types.js";

/** Values shorter than this are neither propagated nor verified (too likely to collide). */
export const MIN_PROPAGATION_LENGTH = 8;

export interface DetectOptions extends ExtractContext {
  minConfidence: number;
  /** Candidates produced by other layers (AST). */
  extra?: readonly Candidate[];
  /** Start offsets of YAML plain scalars. */
  yamlPlainStarts?: ReadonlySet<number>;
}

function runRule(rule: DetectionRule, input: string, context: ExtractContext): Candidate[] {
  if (rule.scan) return rule.scan(input, context);
  if (!rule.pattern) return [];
  const candidates: Candidate[] = [];
  // Fresh RegExp per run: avoids shared lastIndex state between calls.
  const pattern = new RegExp(rule.pattern.source, rule.pattern.flags);
  let match: RegExpExecArray | null;
  while ((match = pattern.exec(input)) !== null) {
    if (match[0].length === 0) {
      pattern.lastIndex++;
      continue;
    }
    if (rule.extract) {
      candidates.push(...rule.extract(match, context));
    } else {
      candidates.push({
        start: match.index,
        end: match.index + match[0].length,
        ruleId: rule.id,
        category: rule.category,
        severity: rule.severity,
        confidence: rule.baseConfidence,
        maskPolicy: rule.maskPolicy,
        ...(rule.placeholder !== undefined ? { placeholder: rule.placeholder } : {}),
        propagate: true,
      });
    }
  }
  return candidates;
}

function overlaps(a: Candidate, b: Candidate): boolean {
  return a.start < b.end && b.start < a.end;
}

/** Keeps candidates sorted by start for O(log n) overlap checks. */
class IntervalSet {
  private readonly items: Candidate[] = [];

  get all(): readonly Candidate[] {
    return this.items;
  }

  private insertionIndex(start: number): number {
    let low = 0;
    let high = this.items.length;
    while (low < high) {
      const mid = (low + high) >> 1;
      if ((this.items[mid]?.start ?? 0) < start) low = mid + 1;
      else high = mid;
    }
    return low;
  }

  /** Adds the candidate when it overlaps nothing. Returns true when added. */
  tryAdd(candidate: Candidate): boolean {
    const index = this.insertionIndex(candidate.start);
    const before = this.items[index - 1];
    const after = this.items[index];
    if ((before && overlaps(before, candidate)) || (after && overlaps(after, candidate))) {
      return false;
    }
    this.items.splice(index, 0, candidate);
    return true;
  }
}

/**
 * Runs every enabled rule, merges AST candidates, keeps the strongest
 * non-overlapping candidates, then masks other verbatim occurrences of the
 * same secret values. Returns candidates sorted by start offset.
 */
export function detect(
  input: string,
  rules: readonly DetectionRule[],
  options: DetectOptions,
): Candidate[] {
  const lowered = input.toLowerCase();
  const raw: Candidate[] = [...(options.extra ?? [])];
  for (const rule of rules) {
    if (rule.keywords && !rule.keywords.some((k) => lowered.includes(k))) continue;
    raw.push(...runRule(rule, input, options));
  }

  const eligible = raw
    .filter((c) => c.confidence >= options.minConfidence && c.end > c.start)
    .sort(
      (a, b) =>
        b.confidence - a.confidence || b.end - b.start - (a.end - a.start) || a.start - b.start,
    );

  const accepted = new IntervalSet();
  for (const candidate of eligible) accepted.tryAdd(candidate);

  // Propagation: the same secret may also appear in comments, logs or prose.
  const seen = new Set<string>();
  for (const candidate of [...accepted.all]) {
    if (!candidate.propagate || candidate.end - candidate.start < MIN_PROPAGATION_LENGTH) continue;
    const value = input.slice(candidate.start, candidate.end);
    if (seen.has(value)) continue;
    seen.add(value);
    let from = 0;
    let index: number;
    while ((index = input.indexOf(value, from)) !== -1) {
      accepted.tryAdd({ ...candidate, start: index, end: index + value.length });
      from = index + 1;
    }
  }

  const result = [...accepted.all];
  if (options.yamlPlainStarts && options.yamlPlainStarts.size > 0) {
    for (const candidate of result) {
      if (options.yamlPlainStarts.has(candidate.start)) candidate.yamlPlain = true;
    }
  }
  return result;
}
