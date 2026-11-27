import { BASE_CONFIDENCE, assignedValueCandidate } from "../scoring/assigned.js";
import type { Candidate, ExtractContext } from "../rules/types.js";
import type { Language } from "../types.js";
import { analyzeJson } from "./json.js";
import { fenceLanguage } from "./language.js";
import { analyzeTypeScript } from "./typescript.js";
import type { AssignedLiteral } from "./types.js";
import { analyzeYaml } from "./yaml.js";

export { detectLanguage } from "./language.js";

interface Segment {
  language: Language;
  start: number;
  end: number;
}

/**
 * Finds fenced code blocks (```lang … ```) in Markdown-like text such as LLM
 * prompts, in a single linear pass over the lines.
 */
export function findFencedBlocks(text: string): Segment[] {
  const segments: Segment[] = [];
  const fence = /^ {0,3}(`{3,}|~{3,})(.*)$/;
  let open: { marker: string; language: Language | undefined; contentStart: number } | undefined;
  let lineStart = 0;

  while (lineStart <= text.length) {
    let lineEnd = text.indexOf("\n", lineStart);
    if (lineEnd === -1) lineEnd = text.length;
    const line = text.slice(lineStart, lineEnd).replace(/\r$/, "");
    const match = fence.exec(line);

    if (open === undefined) {
      if (match && !(match[1]?.startsWith("`") && match[2]?.includes("`"))) {
        open = {
          marker: match[1] ?? "```",
          language: fenceLanguage(match[2] ?? ""),
          contentStart: lineEnd + 1,
        };
      }
    } else if (
      match &&
      match[1]?.[0] === open.marker[0] &&
      (match[1]?.length ?? 0) >= open.marker.length &&
      (match[2] ?? "").trim() === ""
    ) {
      if (open.language !== undefined && lineStart > open.contentStart) {
        segments.push({ language: open.language, start: open.contentStart, end: lineStart });
      }
      open = undefined;
    }
    if (lineEnd === text.length) break;
    lineStart = lineEnd + 1;
  }
  return segments;
}

function literalsFor(text: string, offset: number, language: Language): AssignedLiteral[] {
  switch (language) {
    case "javascript":
    case "typescript":
      return analyzeTypeScript(text, offset, language);
    case "json":
      return analyzeJson(text, offset);
    case "yaml":
      return analyzeYaml(text, offset);
    default:
      return [];
  }
}

/**
 * Runs the syntax-aware layer. Parser failures (malformed input, excessive
 * nesting…) are swallowed on purpose: the regex layer still covers the input,
 * and parser error messages may quote source code, so they are never surfaced.
 */
export interface AstAnalysis {
  candidates: Candidate[];
  /** Start offsets of YAML plain scalars: masks placed there may need quoting. */
  yamlPlainStarts: Set<number>;
}

export function astCandidates(
  input: string,
  language: Language,
  context: ExtractContext,
): AstAnalysis {
  const segments: Segment[] =
    language === "text" ? findFencedBlocks(input) : [{ language, start: 0, end: input.length }];

  const candidates: Candidate[] = [];
  const yamlPlainStarts = new Set<number>();
  for (const segment of segments) {
    let literals: AssignedLiteral[];
    try {
      literals = literalsFor(
        input.slice(segment.start, segment.end),
        segment.start,
        segment.language,
      );
    } catch {
      continue;
    }
    for (const literal of literals) {
      const raw = input.slice(literal.start, literal.end);
      if (raw.includes("\n")) continue;
      if (literal.yamlPlain) yamlPlainStarts.add(literal.start);
      const candidate = assignedValueCandidate(
        literal.name,
        literal.value,
        literal.start,
        BASE_CONFIDENCE.ast,
        "ast-sensitive-assignment",
        context,
        raw.length,
      );
      if (!candidate) continue;
      if (raw !== literal.value) {
        // Escaped source text: mask the whole raw span.
        candidate.start = literal.start;
        candidate.end = literal.end;
      }
      candidates.push(candidate);
    }
  }
  return { candidates, yamlPlainStarts };
}
