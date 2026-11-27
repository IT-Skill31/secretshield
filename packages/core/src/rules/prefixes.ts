/**
 * Well-known vendor prefixes that are public by design (documented by the
 * vendor and identical for every customer). Keeping them visible helps the
 * LLM understand the code ("this is a Stripe live key") without revealing
 * any secret material. Suffixes are never kept.
 */
const PUBLIC_PREFIXES: readonly RegExp[] = [
  /^(?:sk|rk|pk)_(?:live|test)_/, // Stripe
  /^github_pat_/, // GitHub fine-grained PAT
  /^gh[pousr]_/, // GitHub tokens
  /^glpat-/, // GitLab PAT
  /^xox[baprs]-/, // Slack
  /^(?:AKIA|ASIA|ABIA|ACCA)/, // AWS access key IDs
  /^AIza/, // Google API keys
  /^npm_/, // npm tokens
  /^SG\./, // SendGrid
  /^sk-ant-/, // Anthropic
  /^sk-proj-/, // OpenAI project keys
  /^eyJ/, // JWT header ("{")
];

/** Minimum number of characters that must remain hidden after a kept prefix. */
const MIN_HIDDEN_AFTER_PREFIX = 4;

/** Returns the public vendor prefix of a value, if any and if safe to keep. */
export function publicPrefixOf(value: string): string | undefined {
  for (const pattern of PUBLIC_PREFIXES) {
    const match = pattern.exec(value);
    if (match && value.length - match[0].length >= MIN_HIDDEN_AFTER_PREFIX) {
      return match[0];
    }
  }
  return undefined;
}
