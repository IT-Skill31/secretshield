import type { Language } from "../types.js";

const BY_EXTENSION: Record<string, Language> = {
  js: "javascript",
  mjs: "javascript",
  cjs: "javascript",
  jsx: "javascript",
  ts: "typescript",
  mts: "typescript",
  cts: "typescript",
  tsx: "typescript",
  json: "json",
  jsonc: "json",
  yaml: "yaml",
  yml: "yaml",
  env: "dotenv",
  properties: "dotenv",
  ini: "dotenv",
};

/** Infers the language from a file name. Unknown names are treated as plain text. */
export function detectLanguage(file: string | undefined): Language {
  if (!file) return "text";
  const base = file.replace(/\\/g, "/").split("/").pop() ?? "";
  const lower = base.toLowerCase();
  if (lower === ".env" || lower.startsWith(".env.") || lower.endsWith(".env")) return "dotenv";
  const dot = lower.lastIndexOf(".");
  if (dot <= 0 && !lower.startsWith(".")) return "text";
  return BY_EXTENSION[lower.slice(dot + 1)] ?? "text";
}

const FENCE_LANGUAGES: Record<string, Language> = {
  js: "javascript",
  javascript: "javascript",
  jsx: "javascript",
  mjs: "javascript",
  node: "javascript",
  ts: "typescript",
  typescript: "typescript",
  tsx: "typescript",
  json: "json",
  jsonc: "json",
  yaml: "yaml",
  yml: "yaml",
  env: "dotenv",
  dotenv: "dotenv",
  sh: "dotenv",
  bash: "dotenv",
};

/** Maps a Markdown code-fence info string (```ts) to a language. */
export function fenceLanguage(info: string): Language | undefined {
  const id = info.trim().split(/[\s{]/)[0]?.toLowerCase() ?? "";
  return FENCE_LANGUAGES[id];
}
