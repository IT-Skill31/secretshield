import { SecretShield, type CustomRuleDefinition } from "@appystore/secret-shield";
import { describe, expect, it } from "vitest";
import {
  createOffsetMapper,
  diagnosticMessage,
  languageFromId,
  normalizeSettings,
  summaryText,
} from "../src/pure.js";

describe("languageFromId", () => {
  it.each([
    ["typescriptreact", "typescript"],
    ["javascript", "javascript"],
    ["jsonc", "json"],
    ["dockercompose", "yaml"],
    ["dotenv", "dotenv"],
    ["python", "text"],
    ["unknown-language", "text"],
  ])("%s → %s", (id, expected) => {
    expect(languageFromId(id)).toBe(expected);
  });
});

describe("messages never contain values", () => {
  it("diagnostic messages only describe the finding", () => {
    const secret = "gh" + "p_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8";
    const { findings } = new SecretShield().scan(`token = "${secret}"`);
    const message = diagnosticMessage(findings[0]!);
    expect(message).toContain("API key");
    expect(message).not.toContain(secret);
    expect(message).not.toContain("ghp_");
  });

  it("summaries list counts by severity", () => {
    expect(summaryText({ total: 0, critical: 0, high: 0, medium: 0, low: 0 })).toBe(
      "No secrets detected.",
    );
    expect(summaryText({ total: 3, critical: 1, high: 0, medium: 2, low: 0 })).toBe(
      "3 possible secret(s) detected (1 critical, 2 medium).",
    );
  });
});

describe("createOffsetMapper", () => {
  it("maps 1-based positions to offsets, including CRLF text", () => {
    const text = "ab\r\ncd\nef";
    const toOffset = createOffsetMapper(text);
    expect(toOffset(1, 1)).toBe(0);
    expect(toOffset(2, 2)).toBe(5);
    expect(toOffset(3, 3)).toBe(text.length);
  });
});

describe("normalizeSettings", () => {
  const valid: CustomRuleDefinition = {
    id: "acme",
    name: "ACME",
    category: "api-key",
    severity: "high",
    pattern: "acme_[a-z0-9]{16}",
    confidence: 90,
  };
  const probe = new SecretShield();
  const isValid = (rule: CustomRuleDefinition) => {
    try {
      new SecretShield().testRule(rule, "");
      return true;
    } catch {
      return false;
    }
  };
  void probe;

  function reader(values: Record<string, unknown>) {
    return <T>(key: string, fallback: T): T => (key in values ? (values[key] as T) : fallback);
  }

  it("uses safe defaults", () => {
    const settings = normalizeSettings(reader({}), true, isValid);
    expect(settings).toMatchObject({
      enabled: true,
      scanOnSave: true,
      showPreview: true,
      useIgnoreFile: true,
    });
    expect(settings.maxFileSize).toBe(2048 * 1024);
    expect(settings.engine.masking?.strategy).toBe("partial");
  });

  it("never uses the ignore file in untrusted workspaces", () => {
    expect(normalizeSettings(reader({ useIgnoreFile: true }), false, isValid).useIgnoreFile).toBe(
      false,
    );
  });

  it("drops invalid rules and hostile values", () => {
    const settings = normalizeSettings(
      reader({
        customRules: [valid, { ...valid, id: "bad", pattern: "(?<=x)y" }, "not a rule"],
        disabledRules: ["jwt", 42, "x".repeat(100)],
        maskingStrategy: "none",
        minConfidence: 1e9,
        maxFileSizeKB: -5,
      }),
      true,
      (rule) => typeof rule === "object" && isValid(rule),
    );
    expect(settings.engine.rules?.custom?.map((r) => r.id)).toEqual(["acme"]);
    expect(settings.invalidRuleCount).toBe(2);
    expect(settings.engine.rules?.disabled).toEqual(["jwt"]);
    expect(settings.engine.masking?.strategy).toBe("partial");
    expect(settings.engine.detection?.minConfidence).toBe(40);
    expect(settings.maxFileSize).toBe(2048 * 1024);
    expect(() => new SecretShield(settings.engine)).not.toThrow();
  });
});
