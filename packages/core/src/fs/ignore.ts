import { RE2JS } from "re2js";

/**
 * Default exclusions (spec §8.3). Lockfiles are excluded because integrity
 * hashes are high-entropy noise. Excluded paths are always reported as
 * "not scanned", never as safe.
 */
export const DEFAULT_IGNORE_PATTERNS: readonly string[] = [
  ".git/",
  ".hg/",
  ".svn/",
  "node_modules/",
  "dist/",
  "build/",
  "out/",
  "coverage/",
  ".next/",
  ".turbo/",
  ".cache/",
  ".vscode-test/",
  "*.min.js",
  "*.min.css",
  "*.map",
  "package-lock.json",
  "pnpm-lock.yaml",
  "yarn.lock",
  "bun.lockb",
];

const MAX_PATTERNS = 1000;
const MAX_PATTERN_LENGTH = 256;

interface CompiledPattern {
  regex: RE2JS;
  negated: boolean;
  directoryOnly: boolean;
}

function translateClass(body: string): string | undefined {
  // Only simple classes such as [abc], [a-z0-9], [!abc] are supported.
  if (!/^[!^]?[A-Za-z0-9._-]+$/.test(body)) return undefined;
  const negated = body.startsWith("!") || body.startsWith("^");
  const content = negated ? body.slice(1) : body;
  return `[${negated ? "^" : ""}${content.replace(/[\\\]]/g, "\\$&")}]`;
}

/** Converts a gitignore-style glob to an RE2 pattern source. */
function globToRegex(glob: string): string {
  let out = "";
  let i = 0;
  while (i < glob.length) {
    const char = glob[i] as string;
    if (char === "*") {
      if (glob[i + 1] === "*") {
        const atStart = i === 0;
        const followedBySlash = glob[i + 2] === "/";
        if ((atStart || glob[i - 1] === "/") && followedBySlash) {
          out += "(?:.*/)?";
          i += 3;
        } else {
          out += ".*";
          i += 2;
        }
      } else {
        out += "[^/]*";
        i += 1;
      }
    } else if (char === "?") {
      out += "[^/]";
      i += 1;
    } else if (char === "[") {
      const close = glob.indexOf("]", i + 1);
      const translated = close > i ? translateClass(glob.slice(i + 1, close)) : undefined;
      if (translated !== undefined) {
        out += translated;
        i = close + 1;
      } else {
        out += RE2JS.quote(char);
        i += 1;
      }
    } else if (char === "\\" && i + 1 < glob.length) {
      out += RE2JS.quote(glob[i + 1] as string);
      i += 2;
    } else {
      out += RE2JS.quote(char);
      i += 1;
    }
  }
  return out;
}

function compile(line: string): CompiledPattern | undefined {
  let pattern = line.replace(/\r$/, "");
  if (pattern.trim() === "" || pattern.startsWith("#")) return undefined;
  pattern = pattern.replace(/(?<!\\)\s+$/, "");
  if (pattern.length > MAX_PATTERN_LENGTH) return undefined;

  let negated = false;
  if (pattern.startsWith("!")) {
    negated = true;
    pattern = pattern.slice(1);
  }
  let directoryOnly = false;
  if (pattern.endsWith("/")) {
    directoryOnly = true;
    pattern = pattern.slice(0, -1);
  }
  const anchored = pattern.includes("/");
  if (pattern.startsWith("/")) pattern = pattern.slice(1);
  if (pattern === "") return undefined;

  const body = globToRegex(pattern);
  const source = anchored ? `^${body}$` : `^(?:.*/)?${body}$`;
  try {
    return { regex: RE2JS.compile(source), negated, directoryOnly };
  } catch {
    return undefined; // malformed patterns are skipped, never fatal
  }
}

/**
 * Gitignore-subset matcher. Patterns are compiled with RE2 so hostile ignore
 * files cannot trigger catastrophic backtracking. The last matching pattern
 * wins, so `!pattern` can re-include a default exclusion.
 */
export class IgnoreMatcher {
  private readonly patterns: CompiledPattern[] = [];

  constructor(lines: readonly string[]) {
    for (const line of lines.slice(0, MAX_PATTERNS)) {
      const compiled = compile(line);
      if (compiled) this.patterns.push(compiled);
    }
  }

  static fromText(text: string): string[] {
    return text.split("\n").slice(0, MAX_PATTERNS);
  }

  /** @param relativePath path relative to the root, using `/` separators */
  ignores(relativePath: string, isDirectory: boolean): boolean {
    let ignored = false;
    for (const pattern of this.patterns) {
      if (pattern.directoryOnly && !isDirectory) continue;
      if (pattern.regex.matches(relativePath)) ignored = !pattern.negated;
    }
    return ignored;
  }
}
