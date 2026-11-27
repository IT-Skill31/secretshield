import { describe, expect, it } from "vitest";
import { SecretShield } from "../src/index.js";

/**
 * Pathological inputs for each built-in pattern (spec §6.4/§9, OWASP API4).
 * Every case must complete well within the time budget; a catastrophic
 * backtracking regression would take seconds to minutes.
 */
const BUDGET_MS = 1500;
const N = 200_000;

const cases: Array<[string, string]> = [
  ["long word", "a".repeat(N)],
  ["long dotted identifier", "a.".repeat(N / 2)],
  ["assignment without value", "password=".repeat(N / 9)],
  ["unterminated quote", 'password = "' + "a".repeat(N)],
  ["many short assignments", "x=1\n".repeat(N / 4)],
  ["PEM header without footer", "-----BEGIN RSA PRIVATE KEY-----\n" + "A".repeat(N)],
  ["repeated PEM headers", "-----BEGIN PRIVATE KEY-----".repeat(N / 27)],
  ["URI without @", "postgres://" + "user:".repeat(N / 5)],
  ["many schemes", "a://".repeat(N / 4)],
  ["JWT-like without second part", "eyJ" + "a".repeat(N)],
  ["dashes", "xoxb-" + "-".repeat(N)],
  ["spaces and colons", " : ".repeat(N / 3)],
  ["deep YAML", "  ".repeat(N / 4) + "password: " + "b".repeat(N / 2)],
];

describe("ReDoS resistance of built-in rules", () => {
  const shield = new SecretShield();

  it.each(cases)("%s", (_name, input) => {
    const started = performance.now();
    shield.redact(input);
    expect(performance.now() - started).toBeLessThan(BUDGET_MS);
  });
});
