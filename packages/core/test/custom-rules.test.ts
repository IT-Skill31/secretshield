import { describe, expect, it } from "vitest";
import { SecretShield, type CustomRuleDefinition } from "../src/index.js";
import { randomToken } from "./helpers/fakes.js";

const internalRule: CustomRuleDefinition = {
  id: "internal-client-secret",
  name: "Internal Client Secret",
  category: "client-secret",
  severity: "critical",
  pattern: /INTERNAL_[A-Z0-9]{20,}/g,
  confidence: 95,
  enabled: true,
};

const internalSecret = () => "INTERNAL_" + randomToken(24, "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789");

describe("custom rules (spec §6.4)", () => {
  it("registers the specification example and detects matches", () => {
    const shield = new SecretShield();
    const info = shield.registerRule(internalRule);
    expect(info).toMatchObject({ id: "internal-client-secret", source: "custom", enabled: true });
    const secret = internalSecret();
    const result = shield.redact(`token: ${secret}`);
    expect(result.text).toBe("token: ********");
    expect(result.findings[0]).toMatchObject({
      ruleId: "internal-client-secret",
      severity: "critical",
    });
  });

  it("can be disabled, re-enabled and removed", () => {
    const shield = new SecretShield();
    shield.registerRule(internalRule);
    const input = `x ${internalSecret()}`;
    shield.setRuleEnabled("internal-client-secret", false);
    expect(shield.scan(input).findings).toHaveLength(0);
    shield.setRuleEnabled("internal-client-secret", true);
    expect(shield.scan(input).findings).toHaveLength(1);
    shield.removeRule("internal-client-secret");
    expect(shield.scan(input).findings).toHaveLength(0);
    expect(() => shield.removeRule("internal-client-secret")).toThrowError(
      expect.objectContaining({ code: "RULE_NOT_FOUND" }),
    );
  });

  it("can be tested without being registered", () => {
    const shield = new SecretShield();
    const result = shield.testRule(internalRule, `a ${internalSecret()} b`);
    expect(result.summary.total).toBe(1);
    expect(shield.listRules().some((r) => r.id === internalRule.id)).toBe(false);
  });

  it("supports a secret capture group and placeholders", () => {
    const shield = new SecretShield();
    shield.registerRule({
      id: "acme-key",
      name: "ACME key",
      category: "api-key",
      severity: "high",
      pattern: "acme_key\\((\\w{12,})\\)",
      confidence: 90,
      secretGroup: 1,
      maskPolicy: "placeholder",
      placeholder: "[ACME_KEY]",
    });
    expect(shield.redact(`acme_key(${randomToken(16)})`).text).toBe("acme_key([ACME_KEY])");
  });

  it("disables built-in rules through options", () => {
    const shield = new SecretShield({ rules: { disabled: ["high-entropy-string"] } });
    expect(shield.scan(`"${randomToken(40)}"`).findings).toHaveLength(0);
    expect(shield.listRules().find((r) => r.id === "high-entropy-string")?.enabled).toBe(false);
  });

  it("rejects ReDoS-prone and non-RE2 syntax", () => {
    const shield = new SecretShield();
    for (const pattern of ["(?<=x)abc", "(a)\\1", "(?=x)y"]) {
      expect(() => shield.registerRule({ ...internalRule, id: "bad", pattern })).toThrowError(
        expect.objectContaining({ code: "INVALID_RULE" }),
      );
    }
  });

  it("runs catastrophic-backtracking patterns in linear time", () => {
    const shield = new SecretShield();
    shield.registerRule({ ...internalRule, id: "evil", pattern: "(a+)+$" });
    const started = performance.now();
    shield.scan("a".repeat(200_000) + "!");
    expect(performance.now() - started).toBeLessThan(2000);
  });

  it.each<[string, Partial<CustomRuleDefinition>]>([
    ["uppercase id", { id: "BAD" }],
    ["empty name", { name: "" }],
    ["unknown category", { category: "nope" as never }],
    ["unknown severity", { severity: "extreme" as never }],
    ["confidence out of range", { confidence: 101 }],
    ["unsupported flag", { pattern: "abc", flags: "x" }],
    ["too long pattern", { pattern: "a".repeat(2000) }],
    ["unsafe placeholder", { maskPolicy: "placeholder", placeholder: '"; drop' }],
    ["secret group out of range", { pattern: "abc", secretGroup: 3 }],
  ])("rejects %s", (_label, patch) => {
    const shield = new SecretShield();
    expect(() => shield.registerRule({ ...internalRule, ...patch })).toThrowError(
      expect.objectContaining({ code: "INVALID_RULE" }),
    );
  });

  it("rejects duplicate ids, including built-in ids", () => {
    const shield = new SecretShield();
    shield.registerRule(internalRule);
    expect(() => shield.registerRule(internalRule)).toThrowError(
      expect.objectContaining({ code: "DUPLICATE_RULE" }),
    );
    expect(() => shield.registerRule({ ...internalRule, id: "jwt" })).toThrowError(
      expect.objectContaining({ code: "DUPLICATE_RULE" }),
    );
  });

  it("error messages never quote the pattern", () => {
    const shield = new SecretShield();
    try {
      shield.registerRule({ ...internalRule, pattern: "CANARY_PATTERN(?<=x)" });
    } catch (error) {
      expect(String((error as Error).message)).not.toContain("CANARY_PATTERN");
      return;
    }
    throw new Error("expected an error");
  });
});
