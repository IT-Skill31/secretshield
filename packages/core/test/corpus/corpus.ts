/**
 * Labeled reference corpus (spec §10.4).
 *
 * Generated deterministically from a seed: the repository never stores
 * literal secrets, yet every run evaluates exactly the same cases.
 */

export interface CorpusCase {
  id: string;
  file?: string;
  text: string;
  /** Secret values that must be detected and masked, with their expected category. */
  secrets: Array<{ value: string; category: string }>;
}

function mulberry32(seed: number): () => number {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

const ALNUM = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
const BASE32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
const B64URL = ALNUM + "-_";

export function buildCorpus(seed = 20261127): CorpusCase[] {
  const rnd = mulberry32(seed);
  const tok = (n: number, alphabet = ALNUM): string => {
    let s = "";
    for (let i = 0; i < n; i++) s += alphabet[Math.floor(rnd() * alphabet.length)];
    // Guarantee mixed character classes, as real keys almost always have.
    return s.slice(0, -2) + "a7";
  };
  const pick = <T>(items: readonly T[]): T => items[Math.floor(rnd() * items.length)] as T;

  const generators: Array<{ category: string; make: () => string }> = [
    { category: "api-key", make: () => ["sk", "live", tok(24)].join("_") },
    { category: "api-key", make: () => "gh" + "p_" + tok(36) },
    { category: "api-key", make: () => "github_" + "pat_" + tok(40, ALNUM + "_") },
    { category: "api-key", make: () => "gl" + "pat-" + tok(20) },
    { category: "api-key", make: () => "AI" + "za" + tok(35, ALNUM + "_") },
    { category: "api-key", make: () => "npm" + "_" + tok(36) },
    { category: "api-key", make: () => "sk-" + "ant-api03-" + tok(48, B64URL) },
    {
      category: "cloud-credential",
      make: () =>
        "AK" +
        "IA" +
        tok(16, BASE32)
          .toUpperCase()
          .replace(/[^A-Z2-7]/g, "Q"),
    },
    { category: "oauth-token", make: () => "xo" + "xb-" + tok(12, "0123456789") + "-" + tok(24) },
    {
      category: "jwt",
      make: () =>
        "ey" + "J" + tok(36, B64URL) + ".ey" + "J" + tok(64, B64URL) + "." + tok(43, B64URL),
    },
    { category: "password", make: () => "Pw" + tok(12) + "!" },
    { category: "client-secret", make: () => tok(32) },
  ];

  const sensitiveNames: Record<string, string[]> = {
    "api-key": ["API_KEY", "apiKey", "stripeSecretKey", "x-api-key", "accessKey"],
    "cloud-credential": ["AWS_ACCESS_KEY_ID", "awsAccessKeyId"],
    "oauth-token": ["SLACK_TOKEN", "accessToken", "authToken"],
    jwt: ["idToken", "session_token", "bearerToken"],
    password: ["password", "DB_PASSWORD", "adminPassword", "passwd", "smtpPass"],
    "client-secret": ["clientSecret", "CLIENT_SECRET", "appSecret", "webhook_secret"],
  };

  type Context = (name: string, value: string) => { text: string; file?: string };
  const contexts: Context[] = [
    (n, v) => ({ text: `const ${n.replace(/-/g, "_")} = "${v}";\n`, file: "config.js" }),
    (n, v) => ({
      text: `export const config = {\n  ${JSON.stringify(n)}: '${v}',\n  region: "us-east-1",\n};\n`,
      file: "config.ts",
    }),
    (n, v) => ({
      text: `{\n  "service": {\n    ${JSON.stringify(n)}: "${v}",\n    "port": 8080\n  }\n}\n`,
      file: "settings.json",
    }),
    (n, v) => ({ text: `service:\n  ${n}: ${v}\n  host: api.internal\n`, file: "values.yaml" }),
    (n, v) => ({ text: `service:\n  ${n}: "${v}"\n`, file: "values.yml" }),
    (n, v) => ({
      text: `NODE_ENV=production\n${n.toUpperCase().replace(/-/g, "_")}=${v}\nPORT=3000\n`,
      file: ".env",
    }),
    (n, v) => ({
      text: `${n.replace(/-/g, "_")} = "${v}"  # loaded at startup\n`,
      file: "settings.py",
    }),
    (n, v) => ({ text: `<?php\n$${n.replace(/-/g, "_")} = '${v}';\n` }),
    (n, v) => ({
      text: `Can you check why this fails?\n\n\`\`\`ts\nconst client = new Client({ ${n.replace(/-/g, "_")}: "${v}" });\n\`\`\`\n`,
    }),
  ];

  const cases: CorpusCase[] = [];
  let id = 0;

  // Positives: every generator in several syntactic contexts.
  for (const generator of generators) {
    for (const context of contexts) {
      const value = generator.make();
      const name = pick(sensitiveNames[generator.category] ?? ["secret"]);
      const { text, file } = context(name, value);
      cases.push({
        id: `pos-${id++}`,
        ...(file ? { file } : {}),
        text,
        secrets: [{ value, category: generator.category }],
      });
    }
  }

  // Known formats in free text, without any sensitive name.
  for (const generator of generators.slice(0, 10)) {
    for (let i = 0; i < 3; i++) {
      const value = generator.make();
      const text = pick([
        `I get a 401 with ${value} when calling the API, any idea?`,
        `curl -s https://api.example.com/v1/items -H "X-Key: ${value}"`,
        `Logs:\n[warn] retrying with credentials ${value}\n`,
      ]);
      cases.push({ id: `prose-${id++}`, text, secrets: [{ value, category: generator.category }] });
    }
  }

  // Connection URIs and HTTP headers.
  for (const scheme of ["postgres", "postgresql", "mysql", "mongodb+srv", "redis", "amqps"]) {
    const value = "Db" + tok(14) + "9";
    cases.push({
      id: `uri-${id++}`,
      text: `DATABASE_URL=${scheme}://app_user:${value}@db.internal.example.com:5432/main\n`,
      file: ".env",
      // Spec §10.2 C: both the user and the password are masked; host and database are kept.
      secrets: [
        { value, category: "database-credential" },
        { value: "app_user", category: "database-credential" },
      ],
    });
  }
  for (let i = 0; i < 5; i++) {
    const value = tok(40, B64URL);
    cases.push({
      id: `hdr-${id++}`,
      text: `GET /v1/me HTTP/1.1\nHost: api.example.com\nAuthorization: Bearer ${value}\n`,
      secrets: [{ value, category: "oauth-token" }],
    });
  }
  for (let i = 0; i < 3; i++) {
    const body = Array.from({ length: 8 }, () => tok(64, ALNUM + "+/")).join("\n");
    const value =
      ["-----BEGIN PRIVATE", " KEY-----"].join("") +
      "\n" +
      body +
      "\n" +
      ["-----END PRIVATE", " KEY-----"].join("");
    cases.push({
      id: `pem-${id++}`,
      file: "key.ts",
      text: `export const key = \`${value}\`;\n`,
      secrets: [{ value: body.split("\n")[3] ?? "", category: "private-key" }],
    });
  }

  // Negatives: realistic non-secrets that must NOT be flagged.
  const negatives: Array<{ text: string; file?: string }> = [
    { text: 'const passwordFieldLabel = "Enter your password";', file: "form.ts" },
    { text: 'const tokenType = "Bearer";', file: "auth.ts" },
    { text: 'const apiKeyHeader = "x-api-key";', file: "http.ts" },
    { text: 'const secretName = "prod/db/credentials";', file: "aws.ts" },
    { text: 'password: "${DB_PASSWORD}"', file: "compose.yaml" },
    { text: "DB_PASSWORD=${DB_PASSWORD}", file: ".env" },
    { text: "const apiKey = process.env.API_KEY;", file: "a.js" },
    { text: 'apiKey: "<your-api-key>"', file: "README.md" },
    { text: 'const token = "changeme";', file: "dev.js" },
    { text: 'password = "********"', file: "redacted.py" },
    { text: '"integrity": "sha512-' + tok(86, ALNUM + "+/") + '=="', file: "lock.json" },
    { text: 'const commit = "' + tok(40, "0123456789abcdef") + '";', file: "build.js" },
    { text: 'const id = "123e4567-e89b-12d3-a456-426614174000";', file: "a.ts" },
    { text: 'const component = "UserProfileSettingsPanelV2";', file: "a.ts" },
    { text: 'const route = "/api/v1/users/password/reset";', file: "routes.ts" },
    { text: 'const passwordResetUrl = "https://example.com/reset";', file: "a.ts" },
    { text: 'const pkg = "@nodesolve/secret-shield";', file: "a.ts" },
    { text: 'const color = "#ff00aa"; const font = "Inter, sans-serif";', file: "theme.ts" },
    { text: 'const i18nKey = "settings.security.password.title";', file: "i18n.ts" },
    { text: 'version: "2.1.0"\nimage: nginx:1.27-alpine\n', file: "deploy.yaml" },
    { text: "The password must contain at least 12 characters and one digit.", file: "docs.md" },
    { text: "Rotate your API key every 90 days and never commit tokens.", file: "SECURITY.md" },
    { text: 'expect(screen.getByLabelText("Password")).toBeVisible();', file: "login.test.tsx" },
    { text: "const regex = /^(?=.*[A-Z])(?=.*\\d).{12,}$/;", file: "validate.ts" },
    { text: 'url = "https://api.example.com/v2/tokens"', file: "client.py" },
    { text: "const maxPasswordLength = 128;", file: "rules.ts" },
    { text: '{ "passwordPolicy": "strong", "tokenExpiry": "3600" }', file: "policy.json" },
    { text: "export AWS_REGION=us-west-2\nexport AWS_PROFILE=dev\n", file: "env.sh" },
    {
      text: 'const mime = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet";',
      file: "a.ts",
    },
    {
      text: 'const path = "src/components/Authentication/PasswordStrengthMeter.tsx";',
      file: "a.ts",
    },
    { text: "SELECT id, email FROM users WHERE password_hash IS NOT NULL;", file: "q.sql" },
    { text: 'const sampleJwtHeader = "eyJhbGciOi";', file: "docs.ts" },
    { text: 'const user = { name: "admin", role: "owner" };', file: "seed.ts" },
    { text: 'token: "string"\npassword: "string"\n', file: "openapi.yaml" },
    { text: 'const placeholder = "xxxxxxxxxxxxxxxxxxxxxxxx";', file: "a.ts" },
  ];
  for (const negative of negatives) {
    cases.push({ id: `neg-${id++}`, ...negative, secrets: [] });
  }
  return cases;
}
