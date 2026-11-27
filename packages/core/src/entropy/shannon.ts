/**
 * Shannon entropy in bits per character: H(X) = −Σ p(xᵢ) log₂ p(xᵢ)  (spec §4.3).
 *
 * Entropy alone never proves that a string is a secret; it is only one
 * scoring signal combined with patterns and context.
 */
export function shannonEntropy(value: string): number {
  if (value.length === 0) return 0;
  const counts = new Map<string, number>();
  for (const char of value) {
    counts.set(char, (counts.get(char) ?? 0) + 1);
  }
  const length = [...value].length;
  let entropy = 0;
  for (const count of counts.values()) {
    const p = count / length;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}
