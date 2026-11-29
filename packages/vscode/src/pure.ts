/**
 * VS Code-independent helpers (unit-tested with Vitest).
 *
 * Every user-facing message built here is checked to never include a secret
 * value: only categories, severities, rule ids, confidence and counts.
 */
import type {
  CustomRuleDefinition,
  FindingSummary,
  Language,
  MaskingStrategy,
  SecretFinding,
  SecretShieldOptions,
} from "@appystore/secret-shield";

const LANGUAGE_BY_ID: Record<string, Language> = {
  javascript: "javascript",
  javascriptreact: "javascript",
  typescript: "typescript",
  typescriptreact: "typescript",
  json: "json",
  jsonc: "json",
  jsonl: "text",
  yaml: "yaml",
  dockercompose: "yaml",
  "github-actions-workflow": "yaml",
  dotenv: "dotenv",
  properties: "dotenv",
  ini: "dotenv",
  shellscript: "dotenv",
};

/** Maps a VS Code language id to a SecretShield language (unknown ids fall back to text). */
export function languageFromId(languageId: string): Language {
  return LANGUAGE_BY_ID[languageId] ?? "text";
}

const CATEGORY_LABELS: Record<string, string> = {
  "api-key": "API key",
  "client-secret": "client secret",
  password: "password",
  jwt: "JSON Web Token",
  "oauth-token": "OAuth/bearer token",
  "private-key": "private key",
  "database-credential": "database credential",
  "cloud-credential": "cloud credential",
  "generic-secret": "high-entropy string",
  custom: "custom secret",
};

/**
 * Returns a function converting 1-based line/column positions of `text`
 * (as reported in findings) to 0-based offsets.
 */
export function createOffsetMapper(text: string): (line: number, column: number) => number {
  const starts = [0];
  for (let i = 0; i < text.length; i++) if (text.charCodeAt(i) === 10) starts.push(i + 1);
  return (line, column) => {
    const lineStart = starts[Math.min(Math.max(line - 1, 0), starts.length - 1)] ?? 0;
    return Math.min(lineStart + column - 1, text.length);
  };
}

export function categoryLabel(category: string): string {
  return CATEGORY_LABELS[category] ?? "secret";
}

/** Diagnostic text for a finding. Never includes the value or its masked form. */
export function diagnosticMessage(
  finding: Pick<SecretFinding, "category" | "confidence" | "severity">,
): string {
  return `Possible ${categoryLabel(finding.category)} (${finding.severity}, confidence ${finding.confidence}%). The value is hidden. Use "SecretShield: Secure Copy" before sharing this code.`;
}

export function summaryText(summary: FindingSummary): string {
  if (summary.total === 0) return "No secrets detected.";
  const parts = (["critical", "high", "medium", "low"] as const)
    .filter((level) => summary[level] > 0)
    .map((level) => `${summary[level]} ${level}`);
  return `${summary.total} possible secret(s) detected (${parts.join(", ")}).`;
}

export interface ExtensionSettings {
  enabled: boolean;
  scanOnSave: boolean;
  scanOnOpen: boolean;
  showPreview: boolean;
  useIgnoreFile: boolean;
  maxFileSize: number;
  engine: SecretShieldOptions;
  /** Custom rules that failed validation (reported to the user, then skipped). */
  invalidRuleCount: number;
}

export type SettingsReader = <T>(key: string, fallback: T) => T;

const STRATEGIES: readonly MaskingStrategy[] = ["partial", "full", "token"];

function bool(value: unknown, fallback: boolean): boolean {
  return typeof value === "boolean" ? value : fallback;
}

function int(value: unknown, fallback: number, min: number, max: number): number {
  return Number.isInteger(value) && (value as number) >= min && (value as number) <= max
    ? (value as number)
    : fallback;
}

/**
 * Normalizes raw settings defensively: settings may come from a cloned
 * repository (.vscode/settings.json). In untrusted workspaces, VS Code only
 * returns user-level values for restricted settings, and the ignore file is
 * never used.
 */
export function normalizeSettings(
  read: SettingsReader,
  trusted: boolean,
  isValidRule: (rule: CustomRuleDefinition) => boolean,
): ExtensionSettings {
  const rawRules = read<unknown>("customRules", []);
  const candidates = Array.isArray(rawRules)
    ? (rawRules.slice(0, 256) as CustomRuleDefinition[])
    : [];
  const custom = candidates.filter(isValidRule);
  const rawDisabled = read<unknown>("disabledRules", []);
  const disabled = Array.isArray(rawDisabled)
    ? rawDisabled
        .filter((id): id is string => typeof id === "string" && id.length <= 64)
        .slice(0, 512)
    : [];
  const strategy = read<unknown>("maskingStrategy", "partial");

  return {
    enabled: bool(read("enabled", true), true),
    scanOnSave: bool(read("scanOnSave", true), true),
    scanOnOpen: bool(read("scanOnOpen", false), false),
    showPreview: bool(read("showPreview", true), true),
    useIgnoreFile: trusted && bool(read("useIgnoreFile", true), true),
    maxFileSize: int(read("maxFileSizeKB", 2048), 2048, 1, 51_200) * 1024,
    engine: {
      detection: {
        entropy: bool(read("entropyDetection", true), true),
        minConfidence: int(read("minConfidence", 40), 40, 0, 100),
      },
      masking: {
        strategy: STRATEGIES.includes(strategy as MaskingStrategy)
          ? (strategy as MaskingStrategy)
          : "partial",
      },
      rules: { custom, disabled },
    },
    invalidRuleCount: candidates.length - custom.length,
  };
}
