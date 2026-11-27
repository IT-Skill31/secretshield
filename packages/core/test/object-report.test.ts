import { describe, expect, it } from "vitest";
import { SecretShield, type FileScanResult } from "../src/index.js";
import { fake } from "./helpers/fakes.js";

const shield = new SecretShield();

describe("redactObject", () => {
  it("masks the specification example without mutating the input", () => {
    const apiKey = fake.stripeLive();
    const password = fake.password();
    const config = { apiKey, username: "admin", password };
    const snapshot = structuredClone(config);
    const result = shield.redactObject(config);
    expect(result.value).toEqual({
      apiKey: "sk_live_********",
      username: "admin",
      password: "********",
    });
    expect(config).toEqual(snapshot);
    expect(result.findings.map((f) => f.path).sort()).toEqual(["$.apiKey", "$.password"]);
    expect(JSON.stringify(result)).not.toContain(password);
  });

  it("handles nesting, arrays, Maps and known formats under neutral names", () => {
    const token = fake.githubPat();
    const input = {
      services: [{ name: "api", "x-api-key": fake.password() }],
      notes: `use ${token}`,
      map: new Map([["clientSecret", fake.password()]]),
    };
    const result = shield.redactObject(input);
    expect(result.value.services[0]?.["x-api-key"]).toBe("********");
    expect(result.value.notes).toBe("use ghp_********");
    expect(result.value.map.get("clientSecret")).toBe("********");
    expect(result.findings.map((f) => f.path).sort()).toEqual(
      ["$.map.clientSecret", "$.notes", '$.services[0]["x-api-key"]'].sort(),
    );
  });

  it("is safe against cycles, prototype pollution and deep nesting", () => {
    const cyclic: Record<string, unknown> = { password: fake.password() };
    cyclic["self"] = cyclic;
    expect(shield.redactObject(cyclic).value).toMatchObject({
      password: "********",
      self: "[Circular]",
    });

    const polluted = JSON.parse(
      '{"__proto__": {"polluted": true}, "constructor": {"x": 1}, "ok": 1}',
    );
    const value = shield.redactObject(polluted).value as Record<string, unknown>;
    expect(({} as Record<string, unknown>)["polluted"]).toBeUndefined();
    expect(Object.keys(value)).toEqual(["ok"]);

    let deep: Record<string, unknown> = {};
    const top = deep;
    for (let i = 0; i < 200; i++) deep = (deep["next"] = {}) as Record<string, unknown>;
    expect(JSON.stringify(shield.redactObject(top).value)).toContain("[MaxDepth]");
  });

  it("uses consistent tokens across the whole object", () => {
    const tokens = new SecretShield({ masking: { strategy: "token" } });
    const secret = fake.githubPat();
    const result = tokens.redactObject({ a: secret, b: [secret] });
    expect(result.value).toEqual({ a: "[REDACTED:api-key#1]", b: ["[REDACTED:api-key#1]"] });
  });
});

describe("generateReport", () => {
  function sample(): { result: FileScanResult; secrets: string[] } {
    const secrets = [fake.githubPat(), fake.password()];
    const scan = shield.scan(`token ${secrets[0]}\npassword = "${secrets[1]}"`, {
      file: "src/a.ts",
    });
    return { result: { file: "src/a.ts", status: "scanned", ...scan }, secrets };
  }

  it.each(["json", "markdown", "sarif"] as const)(
    "%s contains no values, masks or lengths",
    (format) => {
      const { result, secrets } = sample();
      const report = shield.generateReport(
        [
          result,
          {
            file: "bin.png",
            status: "not-scanned",
            reason: "binary",
            findings: [],
            summary: { total: 0, critical: 0, high: 0, medium: 0, low: 0 },
          },
        ],
        format,
      );
      for (const secret of secrets) expect(report).not.toContain(secret);
      expect(report).not.toContain("ghp_");
      expect(report).not.toContain("********");
      expect(report).not.toContain("endColumn");
      expect(report).toContain("bin.png");
    },
  );

  it("produces valid SARIF 2.1.0", () => {
    const sarif = JSON.parse(shield.generateReport(sample().result, "sarif"));
    expect(sarif.version).toBe("2.1.0");
    expect(sarif.runs[0].results).toHaveLength(2);
    expect(sarif.runs[0].results[0].locations[0].physicalLocation.artifactLocation.uri).toBe(
      "src/a.ts",
    );
  });

  it("escapes attacker-controlled file names in Markdown", () => {
    const scan = shield.scan(`token ${fake.githubPat()}`);
    const report = shield.generateReport(
      [{ file: "x|<img src=x onerror=alert(1)>.ts", status: "scanned", ...scan }],
      "markdown",
    );
    expect(report).not.toContain("<img");
    expect(report).toContain("&lt;img");
  });

  it("never copies unknown fields from findings", () => {
    const scan = shield.scan(`token ${fake.githubPat()}`);
    const tampered = {
      ...scan,
      findings: scan.findings.map((f) => ({ ...f, debugValue: "CANARY-LEAK" })),
    };
    expect(shield.generateReport(tampered)).not.toContain("CANARY-LEAK");
  });
});

describe("validate", () => {
  it("accepts a genuine redaction result", () => {
    const result = shield.redact(
      `const password = "${fake.password()}";\nkey ${fake.stripeLive()}`,
    );
    expect(shield.validate(result)).toEqual({ valid: true, issues: [] });
  });

  it("is idempotent: redacting redacted text finds nothing new", () => {
    const once = shield.redact(`const password = "${fake.password()}";\nkey ${fake.stripeLive()}`);
    expect(shield.scan(once.text).findings).toHaveLength(0);
  });

  it("reports residual secrets, extra fields and summary mismatches", () => {
    const secret = fake.githubPat();
    const result = shield.redact("nothing here");
    const tampered = {
      ...result,
      text: `leaked ${secret}`,
      findings: [{ ...shield.scan(`x ${fake.githubPat()}`).findings[0]!, original: "x" }],
    };
    const codes = shield
      .validate(tampered as never)
      .issues.map((i) => i.code)
      .sort();
    expect(codes).toEqual(["RESIDUAL_SECRET", "SUMMARY_MISMATCH", "UNEXPECTED_FINDING_FIELD"]);
  });
});
