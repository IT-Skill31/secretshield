import fc from "fast-check";
import { describe, expect, it } from "vitest";
import { SecretShield, SecretShieldError } from "../src/index.js";
import { fake } from "./helpers/fakes.js";

/**
 * Property-based tests with hostile and random inputs (spec §10.3).
 */
const shield = new SecretShield();
const tokenShield = new SecretShield({ masking: { strategy: "token" } });

const secretArb = fc.constantFrom(
  fake.githubPat(),
  fake.stripeLive(),
  fake.awsAccessKeyId(),
  fake.jwt(),
  fake.slackBot(),
);

const noiseArb = fc.string({ unit: "binary", maxLength: 200 });

describe("property-based", () => {
  it("never leaks an embedded known-format secret", () => {
    fc.assert(
      fc.property(noiseArb, secretArb, noiseArb, (before, secret, after) => {
        const input = `${before} ${secret} ${after}`;
        for (const engine of [shield, tokenShield]) {
          const result = engine.redact(input);
          expect(result.text).not.toContain(secret);
          expect(JSON.stringify(result.findings)).not.toContain(secret);
        }
      }),
      { numRuns: 300 },
    );
  });

  it("only throws SecretShieldError, whatever the input", () => {
    fc.assert(
      fc.property(
        fc.string({ unit: "binary", maxLength: 2000 }),
        fc.constantFrom("a.ts", "a.json", "a.yaml", ".env", "a.txt"),
        (input, file) => {
          try {
            shield.redact(input, { file });
          } catch (error) {
            expect(error).toBeInstanceOf(SecretShieldError);
          }
        },
      ),
      { numRuns: 500 },
    );
  });

  it("leaves text without findings byte-for-byte unchanged", () => {
    fc.assert(
      fc.property(fc.string({ unit: "binary", maxLength: 500 }), (input) => {
        const result = shield.redact(input);
        if (result.findings.length === 0) expect(result.text).toBe(input);
      }),
      { numRuns: 500 },
    );
  });

  it("is idempotent", () => {
    fc.assert(
      fc.property(noiseArb, secretArb, (noise, secret) => {
        const once = shield.redact(`${noise}\napi_key = "${secret}"`).text;
        expect(shield.redact(once).text).toBe(once);
      }),
      { numRuns: 200 },
    );
  });
});
