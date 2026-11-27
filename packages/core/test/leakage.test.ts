import { describe, expect, it } from "vitest";
import { SecretShield, SecretShieldError } from "../src/index.js";
import { fake } from "./helpers/fakes.js";

/**
 * Canary tests (spec §10.3, OWASP A09/A10): unique secrets are injected and
 * every output channel — findings, summaries, redacted text, errors — is
 * searched for them.
 */

function buildCanaries() {
  return {
    stripe: fake.stripeLive(),
    github: fake.githubPat(),
    aws: fake.awsAccessKeyId(),
    jwt: fake.jwt(),
    pem: fake.pemPrivateKey(),
    password: fake.password(),
    dbPassword: fake.password(),
  };
}

function buildInput(c: ReturnType<typeof buildCanaries>): string {
  return [
    "// Can you review this code?",
    `const STRIPE = "${c.stripe}";`,
    `export const config = { githubToken: '${c.github}', password: "${c.password}" };`,
    `AWS_ACCESS_KEY_ID=${c.aws}`,
    `Authorization: Bearer ${c.jwt}`,
    `DATABASE_URL=postgres://app:${c.dbPassword}@db.internal:5432/main`,
    "const key = `" + c.pem + "`;",
  ].join("\n");
}

function secretsOf(c: ReturnType<typeof buildCanaries>): string[] {
  // The PEM body lines are checked individually as well.
  const pemBody = c.pem.split("\n").slice(1, -1);
  return [c.stripe, c.github, c.aws, c.jwt, c.password, c.dbPassword, ...pemBody];
}

describe("no original secret in any output", () => {
  it.each(["partial", "full", "token"] as const)("redact() with %s strategy", (strategy) => {
    const canaries = buildCanaries();
    const shield = new SecretShield({ masking: { strategy } });
    const result = shield.redact(buildInput(canaries));
    const serialized = JSON.stringify(result);
    for (const secret of secretsOf(canaries)) {
      expect(serialized).not.toContain(secret);
      // Also make sure no meaningful suffix leaked.
      expect(serialized).not.toContain(secret.slice(-6));
    }
    expect(result.summary.total).toBeGreaterThanOrEqual(7);
  });

  it("scan() findings never carry the value", () => {
    const canaries = buildCanaries();
    const result = new SecretShield().scan(buildInput(canaries));
    const serialized = JSON.stringify(result);
    for (const secret of secretsOf(canaries)) expect(serialized).not.toContain(secret);
    for (const finding of result.findings) {
      expect(Object.keys(finding).sort()).toEqual(
        [
          "category",
          "column",
          "confidence",
          "confidenceLevel",
          "endColumn",
          "endLine",
          "id",
          "line",
          "maskedValue",
          "ruleId",
          "severity",
        ].sort(),
      );
    }
  });

  it("errors are generic and never embed analysed content", () => {
    const canaries = buildCanaries();
    const shield = new SecretShield({ limits: { maxInputLength: 100 } });
    let caught: unknown;
    try {
      shield.redact(buildInput(canaries));
    } catch (error) {
      caught = error;
    }
    expect(caught).toBeInstanceOf(SecretShieldError);
    const error = caught as SecretShieldError;
    expect(error.code).toBe("INPUT_TOO_LARGE");
    const surface = [error.message, String(error.stack), JSON.stringify(error)].join("\n");
    for (const secret of secretsOf(canaries)) expect(surface).not.toContain(secret);
    expect(error.cause).toBeUndefined();
  });

  it("finding ids are random, not derived from the value", () => {
    const shield = new SecretShield();
    const secret = fake.githubPat();
    const first = shield.scan(secret).findings[0]?.id;
    const second = shield.scan(secret).findings[0]?.id;
    expect(first).toBeDefined();
    expect(first).not.toBe(second);
  });
});

describe("input and option validation", () => {
  it("rejects non-string input", () => {
    const shield = new SecretShield();
    expect(() => shield.scan(42 as unknown as string)).toThrowError(
      expect.objectContaining({ code: "INVALID_INPUT" }),
    );
  });

  it.each([
    { masking: { maskChar: '"' } },
    { masking: { maskChar: "#" } },
    { masking: { maskChar: "**" } },
    { masking: { maskLength: 2 } },
    { masking: { strategy: "none" as never } },
    { detection: { minConfidence: 150 } },
    { limits: { maxInputLength: -1 } },
  ])("rejects unsafe options %#", (options) => {
    expect(() => new SecretShield(options)).toThrowError(
      expect.objectContaining({ code: "INVALID_OPTIONS" }),
    );
  });
});
