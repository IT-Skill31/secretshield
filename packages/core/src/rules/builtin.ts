import { shannonEntropy } from "../entropy/shannon.js";
import { BASE_CONFIDENCE, assignedValueCandidate } from "../scoring/assigned.js";
import type { SecretCategory } from "../types.js";
import { isLikelyNonSecretValue, isSequential } from "./names.js";
import type { Candidate, DetectionRule, ExtractContext } from "./types.js";

/*
 * ReDoS policy for built-in rules: every quantifier is bounded, adjacent
 * repeated groups use disjoint character classes, and each pattern is covered
 * by a pathological-input test (test/redos.test.ts).
 */

/** Characters that may continue a token; used as a right boundary. */
const TOKEN_END = "(?![A-Za-z0-9_-])";

const DATABASE_SCHEMES = new Set([
  "postgres",
  "postgresql",
  "mysql",
  "mariadb",
  "mongodb",
  "mongodb+srv",
  "redis",
  "rediss",
  "amqp",
  "amqps",
  "mssql",
  "sqlserver",
  "cockroachdb",
]);

function groupSpan(match: RegExpExecArray, group: number): [number, number] | undefined {
  const span = match.indices?.[group];
  return span ? [span[0], span[1]] : undefined;
}

function assignmentExtractor(
  ruleId: string,
  base: number,
  nameGroup: number,
  valueGroups: number[],
) {
  return (match: RegExpExecArray, context: ExtractContext): Candidate[] => {
    const name = match[nameGroup];
    if (name === undefined) return [];
    const valueGroup = valueGroups.find((g) => match[g] !== undefined);
    if (valueGroup === undefined) return [];
    const value = match[valueGroup] ?? "";
    const span = groupSpan(match, valueGroup);
    if (!span) return [];
    const candidate = assignedValueCandidate(name, value, span[0], base, ruleId, context);
    return candidate ? [candidate] : [];
  };
}

/** Integrity hashes, data URIs and similar high-entropy strings that are not secrets. */
const HIGH_ENTROPY_EXCLUSIONS: readonly RegExp[] = [
  /^(?:sha1|sha256|sha384|sha512|md5)[-:]/i,
  /^[0-9a-f]+$/i, // hex digests, commit SHAs (named hex secrets are caught by assignment rules)
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i, // UUID
  /^[a-z]+(?:[_.-][a-z0-9]+)+$/, // snake_case / dotted.names / kebab-case
];

/**
 * True for identifiers made of words, e.g. `ThisIsAVeryLongComponentName2`
 * or `getUserProfileHTTPHandler`: most case-split segments are word-like.
 */
function looksLikeWords(value: string): boolean {
  if (!/^[A-Za-z][A-Za-z]*\d{0,4}$/.test(value)) return false;
  const segments = value.replace(/\d+$/, "").split(/(?=[A-Z][a-z])|(?<=[a-z])(?=[A-Z])/);
  const wordLike = segments.filter((s) => /^[A-Z]?[a-z]{2,}$/.test(s) || /^[A-Z]{1,5}$/.test(s));
  return wordLike.length / segments.length >= 0.8;
}

/**
 * Detects random-looking quoted strings regardless of the variable name
 * (spec §4.3). Entropy is only a weak signal, so these findings stay in the
 * "suspicious" band unless another rule confirms them.
 */
function highEntropyExtractor(match: RegExpExecArray, context: ExtractContext): Candidate[] {
  if (!context.entropy) return [];
  const value = match[2] ?? "";
  const span = groupSpan(match, 2);
  if (!span) return [];
  if (!/[a-z]/.test(value) || !/[A-Z]/.test(value) || !/\d/.test(value)) return [];
  if (isLikelyNonSecretValue(value)) return [];
  if (
    HIGH_ENTROPY_EXCLUSIONS.some((p) => p.test(value)) ||
    looksLikeWords(value) ||
    isSequential(value)
  ) {
    return [];
  }
  const entropy = shannonEntropy(value);
  const threshold = Math.min(4.2, Math.log2(value.length) * 0.85);
  if (entropy < threshold) return [];
  return [
    {
      start: span[0],
      end: span[1],
      ruleId: "high-entropy-string",
      category: "generic-secret",
      severity: "medium",
      confidence: entropy >= 4.5 ? 55 : 45,
      maskPolicy: "full",
      propagate: true,
    },
  ];
}

const PEM_BEGIN = /-----BEGIN (?:[A-Z0-9]{1,16} ){0,4}PRIVATE KEY(?: BLOCK)?-----/g;
const PEM_END = /-----END (?:[A-Z0-9]{1,16} ){0,4}PRIVATE KEY(?: BLOCK)?-----/g;
const PEM_MAX_BLOCK_LENGTH = 32_768;

/**
 * Finds PEM private key blocks in linear time. A single lazy regex
 * (`BEGIN[\s\S]*?END`) is quadratic when many headers have no footer, so the
 * position of the next footer is computed once and reused for every header
 * that precedes it.
 */
function scanPemPrivateKeys(input: string): Candidate[] {
  const candidates: Candidate[] = [];
  const begin = new RegExp(PEM_BEGIN.source, "g");
  const end = new RegExp(PEM_END.source, "g");
  let nextEnd: RegExpExecArray | null | undefined;
  let match: RegExpExecArray | null;

  while ((match = begin.exec(input)) !== null) {
    const headerEnd = match.index + match[0].length;
    if (nextEnd === undefined || (nextEnd !== null && nextEnd.index < headerEnd)) {
      end.lastIndex = headerEnd;
      nextEnd = end.exec(input);
    }
    if (nextEnd === null) break; // no footer after this point: no further block can close
    const blockEnd = nextEnd.index + nextEnd[0].length;
    if (blockEnd - match.index > PEM_MAX_BLOCK_LENGTH) continue;
    candidates.push({
      start: match.index,
      end: blockEnd,
      ruleId: "private-key-pem",
      category: "private-key",
      severity: "critical",
      confidence: 99,
      maskPolicy: "placeholder",
      placeholder: "[PRIVATE_KEY_REDACTED]",
      propagate: true,
    });
    begin.lastIndex = blockEnd;
  }
  return candidates;
}

export const BUILTIN_RULES: readonly DetectionRule[] = [
  {
    id: "private-key-pem",
    name: "PEM private key",
    category: "private-key",
    severity: "critical",
    baseConfidence: 99,
    maskPolicy: "placeholder",
    placeholder: "[PRIVATE_KEY_REDACTED]",
    keywords: ["private key"],
    scan: scanPemPrivateKeys,
  },
  {
    id: "aws-access-key-id",
    name: "AWS access key ID",
    category: "cloud-credential",
    severity: "critical",
    baseConfidence: 95,
    maskPolicy: "public-prefix",
    keywords: ["akia", "asia", "abia", "acca"],
    pattern: new RegExp(`\\b(?:AKIA|ASIA|ABIA|ACCA)[A-Z2-7]{16}${TOKEN_END}`, "dg"),
  },
  {
    id: "github-token",
    name: "GitHub token",
    category: "api-key",
    severity: "critical",
    baseConfidence: 95,
    maskPolicy: "public-prefix",
    keywords: ["ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_"],
    pattern: new RegExp(
      `\\b(?:gh[pousr]_[A-Za-z0-9]{36,251}|github_pat_[A-Za-z0-9_]{22,255})${TOKEN_END}`,
      "dg",
    ),
  },
  {
    id: "gitlab-token",
    name: "GitLab personal access token",
    category: "api-key",
    severity: "critical",
    baseConfidence: 95,
    maskPolicy: "public-prefix",
    keywords: ["glpat-"],
    pattern: new RegExp(`\\bglpat-[A-Za-z0-9_-]{20,64}${TOKEN_END}`, "dg"),
  },
  {
    id: "stripe-key",
    name: "Stripe secret or restricted key",
    category: "api-key",
    severity: "critical",
    baseConfidence: 95,
    maskPolicy: "public-prefix",
    keywords: ["sk_live_", "sk_test_", "rk_live_", "rk_test_"],
    pattern: new RegExp(`\\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{10,247}${TOKEN_END}`, "dg"),
  },
  {
    id: "slack-token",
    name: "Slack token",
    category: "oauth-token",
    severity: "high",
    baseConfidence: 90,
    maskPolicy: "public-prefix",
    keywords: ["xox"],
    pattern: new RegExp(`\\bxox[baprs]-[A-Za-z0-9-]{10,250}${TOKEN_END}`, "dg"),
  },
  {
    id: "google-api-key",
    name: "Google API key",
    category: "api-key",
    severity: "high",
    baseConfidence: 90,
    maskPolicy: "public-prefix",
    keywords: ["aiza"],
    pattern: new RegExp(`\\bAIza[0-9A-Za-z_-]{35}${TOKEN_END}`, "dg"),
  },
  {
    id: "npm-token",
    name: "npm access token",
    category: "api-key",
    severity: "critical",
    baseConfidence: 95,
    maskPolicy: "public-prefix",
    keywords: ["npm_"],
    pattern: new RegExp(`\\bnpm_[A-Za-z0-9]{36}${TOKEN_END}`, "dg"),
  },
  {
    id: "anthropic-api-key",
    name: "Anthropic API key",
    category: "api-key",
    severity: "critical",
    baseConfidence: 95,
    maskPolicy: "public-prefix",
    keywords: ["sk-ant-"],
    pattern: new RegExp(`\\bsk-ant-[A-Za-z0-9_-]{32,200}${TOKEN_END}`, "dg"),
  },
  {
    id: "openai-project-key",
    name: "OpenAI project API key",
    category: "api-key",
    severity: "critical",
    baseConfidence: 95,
    maskPolicy: "public-prefix",
    keywords: ["sk-proj-"],
    pattern: new RegExp(`\\bsk-proj-[A-Za-z0-9_-]{32,200}${TOKEN_END}`, "dg"),
  },
  {
    id: "jwt",
    name: "JSON Web Token",
    category: "jwt",
    severity: "high",
    baseConfidence: 90,
    maskPolicy: "public-prefix",
    keywords: ["eyj"],
    pattern: new RegExp(
      `\\beyJ[A-Za-z0-9_-]{8,4096}\\.eyJ[A-Za-z0-9_-]{8,8192}\\.[A-Za-z0-9_-]{0,4096}${TOKEN_END}`,
      "dg",
    ),
  },
  {
    id: "uri-credentials",
    name: "Credentials embedded in a connection URI",
    category: "database-credential",
    severity: "critical",
    baseConfidence: 95,
    maskPolicy: "full",
    keywords: ["://"],
    // scheme://user:password@host — user and password are masked, host and database are kept.
    pattern: /\b([A-Za-z][A-Za-z0-9+.-]{1,30}):\/\/([^\s:@/'"`<>]{0,256}):([^\s@/'"`<>]{1,256})@/dg,
    extract(match) {
      const scheme = (match[1] ?? "").toLowerCase();
      const password = match[3] ?? "";
      if (isLikelyNonSecretValue(password)) return [];
      const category: SecretCategory = DATABASE_SCHEMES.has(scheme)
        ? "database-credential"
        : "password";
      const candidates: Candidate[] = [];
      const userSpan = groupSpan(match, 2);
      if (userSpan && userSpan[1] > userSpan[0]) {
        candidates.push({
          start: userSpan[0],
          end: userSpan[1],
          ruleId: "uri-credentials",
          category,
          severity: "high",
          confidence: 90,
          maskPolicy: "full",
          propagate: false,
        });
      }
      const passwordSpan = groupSpan(match, 3);
      if (passwordSpan) {
        candidates.push({
          start: passwordSpan[0],
          end: passwordSpan[1],
          ruleId: "uri-credentials",
          category,
          severity: "critical",
          confidence: 95,
          maskPolicy: "full",
          propagate: true,
        });
      }
      return candidates;
    },
  },
  {
    id: "sensitive-assignment-quoted",
    name: "Quoted value assigned to a sensitive name",
    category: "custom",
    severity: "high",
    baseConfidence: 60,
    maskPolicy: "public-prefix",
    // name ["']? (= | == | : | := | =>) "value" | 'value' | `value`
    pattern:
      /(?<![\w$.@/-])([A-Za-z_$][\w$.-]{0,127})["']?[ \t]{0,16}(?::=|=>|==?|:)[ \t]{0,16}(?:"([^"\r\n]{1,1024})"|'([^'\r\n]{1,1024})'|`([^`$\r\n]{1,1024})`)/dg,
    extract: assignmentExtractor(
      "sensitive-assignment-quoted",
      BASE_CONFIDENCE.regexQuoted,
      1,
      [2, 3, 4],
    ),
  },
  {
    id: "authorization-header",
    name: "HTTP Authorization header credential",
    category: "oauth-token",
    severity: "high",
    baseConfidence: 85,
    maskPolicy: "full",
    keywords: ["authorization"],
    pattern:
      /\b(?:Proxy-)?Authorization["']?[ \t]{0,4}[:=][ \t]{0,4}["']?(?:Bearer|Basic|Token|Bot)[ \t]{1,4}([A-Za-z0-9._~+/=-]{8,8192})/dgi,
    extract(match) {
      const span = groupSpan(match, 1);
      const value = match[1] ?? "";
      if (!span || isLikelyNonSecretValue(value)) return [];
      return [
        {
          start: span[0],
          end: span[1],
          ruleId: "authorization-header",
          category: "oauth-token",
          severity: "high",
          confidence: 85,
          maskPolicy: "public-prefix",
          propagate: true,
        },
      ];
    },
  },
  {
    id: "high-entropy-string",
    name: "High-entropy quoted string",
    category: "generic-secret",
    severity: "medium",
    baseConfidence: 45,
    maskPolicy: "full",
    pattern: /(["'`])([A-Za-z0-9+/=_.~-]{20,1024})\1/dg,
    extract: highEntropyExtractor,
  },
  {
    id: "sensitive-assignment-unquoted",
    name: "Unquoted value assigned to a sensitive name (.env, YAML, properties)",
    category: "custom",
    severity: "high",
    baseConfidence: 55,
    maskPolicy: "public-prefix",
    pattern:
      /^[ \t]{0,64}(?:export[ \t]{1,8})?(?:-[ \t]{1,8})?([A-Za-z_][\w.-]{0,127})[ \t]{0,16}[:=][ \t]{0,16}([^\s"'`#,;{}()[\]<>=][^\s"'`#,;{}()[\]<>]{0,1023})[ \t]{0,64}\r?$/dgm,
    extract: assignmentExtractor(
      "sensitive-assignment-unquoted",
      BASE_CONFIDENCE.regexUnquoted,
      1,
      [2],
    ),
  },
];
