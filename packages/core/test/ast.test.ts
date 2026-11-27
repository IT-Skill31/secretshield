import { describe, expect, it } from "vitest";
import { SecretShield } from "../src/index.js";
import { fake, randomToken } from "./helpers/fakes.js";

const shield = new SecretShield();

describe("JavaScript / TypeScript AST", () => {
  it("detects values whose name is on another line", () => {
    const pwd = fake.password();
    const input = `const config = {\n  password:\n    "${pwd}",\n};`;
    const result = shield.redact(input, { file: "config.ts" });
    expect(result.text).toBe('const config = {\n  password:\n    "********",\n};');
    expect(result.findings[0]?.ruleId).toBe("ast-sensitive-assignment");
  });

  it("detects element access, class fields, JSX attributes and header calls", () => {
    const [a, b, c, d] = [fake.password(), fake.password(), fake.password(), randomToken(32)];
    const input = [
      `headers["x-api-key"] = "${a}";`,
      `class Client { private clientSecret = '${b}'; }`,
      `const el = <Login password="${c}" />;`,
      `req.headers.set("Authorization", "Bearer ${d}");`,
    ].join("\n");
    const result = shield.redact(input, { file: "client.tsx" });
    expect(result.text).toBe(
      [
        'headers["x-api-key"] = "********";',
        "class Client { private clientSecret = '********'; }",
        'const el = <Login password="********" />;',
        'req.headers.set("Authorization", "Bearer ********");',
      ].join("\n"),
    );
  });

  it("handles fallbacks and type assertions", () => {
    const pwd = fake.password();
    const input = `const dbPassword = (process.env.DB_PASSWORD ?? "${pwd}") as string;`;
    expect(shield.redact(input, { file: "db.ts" }).text).toBe(
      'const dbPassword = (process.env.DB_PASSWORD ?? "********") as string;',
    );
  });

  it("masks the raw span of escaped strings", () => {
    const input = 'const password = "Pa\\"ss\\u0077ord-9x";';
    const result = shield.redact(input, { file: "a.js" });
    expect(result.text).toBe('const password = "********";');
  });

  it("does not flag labels or comparisons with non-secret words", () => {
    const input = [
      'const passwordLabel = "Your password";',
      'if (tokenType === "Bearer") {}',
      "const token = getToken();",
    ].join("\n");
    expect(shield.scan(input, { file: "ui.ts" }).findings).toHaveLength(0);
  });

  it("survives malformed code and still applies regex rules", () => {
    const secret = fake.githubPat();
    const input = `function ( { const token = "${secret}"; ]]]`;
    const result = shield.redact(input, { file: "broken.js" });
    expect(result.text).not.toContain(secret);
  });
});

describe("JSON", () => {
  it("detects nested values and keeps formatting", () => {
    const pwd = fake.password();
    const input = `{\n  // comment\n  "db": { "credentials": { "password": "${pwd}" } },\n  "name": "app",\n}`;
    const result = shield.redact(input, { file: "settings.jsonc" });
    expect(result.text).toBe(
      '{\n  // comment\n  "db": { "credentials": { "password": "********" } },\n  "name": "app",\n}',
    );
  });

  it("uses the nearest property name for arrays", () => {
    const [a, b] = [fake.password(), fake.password()];
    const input = `{"apiKeys": ["${a}", "${b}"]}`;
    expect(shield.redact(input, { file: "keys.json" }).summary.total).toBe(2);
  });
});

describe("YAML", () => {
  it("quotes masks that would otherwise become YAML aliases", () => {
    const pwd = fake.password();
    const input = `db:\n  password: ${pwd}\n  host: localhost\n`;
    const result = shield.redact(input, { file: "config.yaml" });
    expect(result.text).toBe('db:\n  password: "********"\n  host: localhost\n');
  });

  it("keeps quoted scalars quoted", () => {
    const pwd = fake.password();
    const input = `password: '${pwd}'\n`;
    expect(shield.redact(input, { file: "a.yml" }).text).toBe("password: '********'\n");
  });

  it("quotes token-strategy masks in plain scalars", () => {
    const tokens = new SecretShield({ masking: { strategy: "token" } });
    const input = `api_key: ${fake.stripeLive()}\n`;
    expect(tokens.redact(input, { file: "a.yaml" }).text).toBe('api_key: "[REDACTED:api-key#1]"\n');
  });

  it("handles multi-document files", () => {
    const [a, b] = [fake.password(), fake.password()];
    const input = `password: ${a}\n---\nnested:\n  secret: ${b}\n`;
    expect(shield.redact(input, { file: "k8s.yaml" }).summary.total).toBe(2);
  });

  it("does not expand aliases (billion laughs)", () => {
    const lines = ['a: &a ["lol","lol","lol","lol","lol","lol","lol","lol","lol"]'];
    for (let i = 1; i < 10; i++) {
      const prev = String.fromCharCode(96 + i);
      const cur = String.fromCharCode(97 + i);
      lines.push(`${cur}: &${cur} [${Array(9).fill(`*${prev}`).join(",")}]`);
    }
    const started = performance.now();
    shield.scan(lines.join("\n"), { file: "bomb.yaml" });
    expect(performance.now() - started).toBeLessThan(1000);
  });

  it("ignores custom tags safely", () => {
    const input = "fn: !!js/function 'function(){ return 1 }'\npassword: !secret abc\n";
    expect(() => shield.scan(input, { file: "tags.yaml" })).not.toThrow();
  });
});

describe("prompts with fenced code blocks", () => {
  it("analyses code blocks with the matching parser", () => {
    const pwd = fake.password();
    const prompt = [
      "Can you review this config?",
      "```json",
      `{ "service": { "password":\n "${pwd}" } }`,
      "```",
      "Thanks!",
    ].join("\n");
    const result = shield.redactPrompt(prompt);
    expect(result.text).not.toContain(pwd);
    expect(result.text).toContain("Can you review this config?");
  });
});

describe("other languages (regex + context)", () => {
  it.each([
    ["Python", (s: string) => `DB_PASSWORD = "${s}"`, 'DB_PASSWORD = "********"'],
    ["PHP", (s: string) => `$apiKey = '${s}';`, "$apiKey = '********';"],
    ["Go", (s: string) => `clientSecret := "${s}"`, 'clientSecret := "********"'],
    [
      "Java",
      (s: string) => `private static final String API_TOKEN = "${s}";`,
      'private static final String API_TOKEN = "********";',
    ],
    ["Ruby", (s: string) => `config.secret_key = "${s}"`, 'config.secret_key = "********"'],
    [
      "C#",
      (s: string) => `var connectionPassword = @"${s}";`,
      'var connectionPassword = @"********";',
    ],
  ])("%s", (_lang, make, expected) => {
    const secret = "Zq" + randomToken(18) + "9";
    expect(shield.redact(make(secret)).text).toBe(expected);
  });
});

describe("high-entropy strings", () => {
  it("flags random strings without a sensitive name as suspicious", () => {
    const secret = randomToken(40);
    const result = shield.redact(`const x = "${secret}";`, { file: "a.js" });
    expect(result.text).toBe('const x = "********";');
    expect(result.findings[0]).toMatchObject({
      category: "generic-secret",
      confidenceLevel: "suspicious",
    });
  });

  it.each([
    [
      "sha512 integrity",
      '"sha512-' + "AbC123dEf456GhI789jKl012MnO345pQr678StU901vWx234YzA567==" + '"',
    ],
    ["hex digest", '"' + "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08" + '"'],
    ["uuid", '"123e4567-e89b-12d3-a456-426614174000"'],
    ["camel identifier", '"ThisIsAVeryLongComponentName2"'],
    ["dotted name", '"com.example.application.module1"'],
  ])("ignores %s", (_label, literal) => {
    expect(shield.scan(`const x = ${literal};`, { file: "a.js" }).findings).toHaveLength(0);
  });

  it("can be disabled", () => {
    const noEntropy = new SecretShield({ detection: { entropy: false } });
    expect(noEntropy.scan(`const x = "${randomToken(40)}";`).findings).toHaveLength(0);
  });
});
