import { describe, expect, it } from "vitest";
import { SecretShield } from "../src/index.js";
import { fake } from "./helpers/fakes.js";

const shield = new SecretShield();

describe("specification scenarios (§10.2)", () => {
  it("A — JavaScript: detects and masks an API key, keeping only the public prefix", () => {
    const input = 'const API_KEY = "sk_live_' + '123456";';
    const result = shield.redact(input);
    expect(result.text).toBe('const API_KEY = "sk_live_********";');
    expect(result.findings).toHaveLength(1);
    expect(result.findings[0]?.category).toBe("api-key");
  });

  it("B — JSON: only the sensitive value is modified", () => {
    const input = '{\n  "clientSecret": "tdrABC' + '123456",\n  "environment": "production"\n}';
    const result = shield.redact(input);
    expect(result.text).toBe('{\n  "clientSecret": "********",\n  "environment": "production"\n}');
    expect(result.findings).toHaveLength(1);
    expect(result.findings[0]).toMatchObject({ category: "client-secret", line: 2, column: 20 });
  });

  it("C — database URI: credentials masked, host and database kept", () => {
    const input = "postgres://admin:" + "Password123@db.example.com/app";
    const result = shield.redact(input);
    expect(result.text).toBe("postgres://********:********@db.example.com/app");
    expect(result.findings.map((f) => f.category)).toEqual([
      "database-credential",
      "database-credential",
    ]);
  });

  it("D — false positive: a UI label is not a secret", () => {
    const input = 'const passwordFieldLabel = "Enter your password";';
    const result = shield.redact(input);
    expect(result.findings).toHaveLength(0);
    expect(result.text).toBe(input);
  });
});

describe("known token formats", () => {
  it.each([
    ["Stripe", fake.stripeLive, "sk_live_"],
    ["GitHub", fake.githubPat, "ghp_"],
    ["AWS access key id", fake.awsAccessKeyId, "AKIA"],
    ["Slack", fake.slackBot, "xoxb-"],
    ["Google", fake.googleApiKey, "AIza"],
    ["JWT", fake.jwt, "eyJ"],
  ])("%s token in prose keeps only its public prefix", (_label, make, prefix) => {
    const secret = make();
    const result = shield.redact(`Here is my token ${secret} please debug`);
    expect(result.text).toBe(`Here is my token ${prefix}******** please debug`);
    expect(result.text).not.toContain(secret);
  });

  it("replaces a PEM private key with a placeholder", () => {
    const pem = fake.pemPrivateKey();
    const result = shield.redact(`const key = \`${pem}\`;\nconst other = 1;`);
    expect(result.text).toBe("const key = `[PRIVATE_KEY_REDACTED]`;\nconst other = 1;");
    expect(result.findings[0]).toMatchObject({ category: "private-key", severity: "critical" });
  });
});

describe("contextual assignments", () => {
  it("handles .env files without touching non-sensitive lines", () => {
    const pwd = fake.password();
    const input = `NODE_ENV=production\nDB_PASSWORD=${pwd}\n# comment\nPORT=3000\n`;
    const result = shield.redact(input);
    expect(result.text).toBe("NODE_ENV=production\nDB_PASSWORD=********\n# comment\nPORT=3000\n");
  });

  it("handles YAML mappings", () => {
    const pwd = fake.password();
    const input = `database:\n  host: localhost\n  password: ${pwd}\n  user: app\n`;
    const result = shield.redact(input);
    expect(result.text).toBe("database:\n  host: localhost\n  password: ********\n  user: app\n");
  });

  it("ignores placeholders and references", () => {
    const input = [
      'const apiKey = "${API_KEY}";',
      'const token = "<your-token>";',
      "const secret = process.env.SECRET;",
      'password: "changeme"',
      "API_TOKEN=${API_TOKEN}",
    ].join("\n");
    expect(shield.scan(input).findings).toHaveLength(0);
  });

  it("masks every occurrence of a detected secret, including comments", () => {
    const pwd = fake.password();
    const input = `// old value was ${pwd}\nconst password = "${pwd}";`;
    const result = shield.redact(input);
    expect(result.text).toBe('// old value was ********\nconst password = "********";');
    expect(result.findings).toHaveLength(2);
  });

  it("preserves formatting, quotes, commas and comments", () => {
    const pwd = fake.password();
    const input = `const config = {\n\tapiUrl:   'https://api.example.com',  // keep\n\tpassword:   '${pwd}',\n};\n`;
    const result = shield.redact(input);
    expect(result.text).toBe(
      "const config = {\n\tapiUrl:   'https://api.example.com',  // keep\n\tpassword:   '********',\n};\n",
    );
  });
});

describe("masking strategies", () => {
  it("full strategy never keeps a prefix", () => {
    const full = new SecretShield({ masking: { strategy: "full" } });
    const secret = fake.stripeLive();
    expect(full.redact(`key ${secret}`).text).toBe("key ********");
  });

  it("token strategy gives identical values the same token within one operation", () => {
    const tokens = new SecretShield({ masking: { strategy: "token" } });
    const a = fake.githubPat();
    const b = fake.githubPat();
    const result = tokens.redact(`${a} ${b} ${a}`);
    expect(result.text).toBe("[REDACTED:api-key#1] [REDACTED:api-key#2] [REDACTED:api-key#1]");
  });

  it("mask length does not depend on the secret length", () => {
    const short = shield.redact('password = "abcd1234"').text;
    const long = shield.redact(`password = "${"Zx9".repeat(40)}"`).text;
    expect(short).toBe('password = "********"');
    expect(long).toBe('password = "********"');
  });
});
