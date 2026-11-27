import {
  isPair,
  isScalar,
  parseAllDocuments,
  visit,
  type DocumentOptions,
  type ParseOptions,
  type Scalar,
  type SchemaOptions,
} from "yaml";
import type { AssignedLiteral } from "./types.js";

/**
 * Hardened YAML parsing (spec §4.2, OWASP A05/A08):
 * - `core` schema only, no custom tags (no `!!js/function`-style constructors);
 * - aliases are never expanded: the AST is visited directly and `toJS()` is
 *   never called, so "billion laughs" documents cannot blow up memory;
 * - documents with errors are skipped (the regex layer still runs).
 */
const YAML_OPTIONS: ParseOptions & DocumentOptions & SchemaOptions = {
  schema: "core",
  customTags: [],
  merge: false,
  uniqueKeys: false,
  strict: false,
  prettyErrors: false,
  keepSourceTokens: false,
};

export function analyzeYaml(text: string, offset: number): AssignedLiteral[] {
  const results: AssignedLiteral[] = [];
  const documents = parseAllDocuments(text, YAML_OPTIONS);
  const list = Array.isArray(documents) ? documents : [documents];

  for (const document of list) {
    if (document.errors.length > 0) continue;
    visit(document, {
      Scalar(key, node: Scalar, path) {
        if (key === "key") return;
        if (typeof node.value !== "string" || !node.range) return;

        // Nearest enclosing pair whose value contains this scalar.
        let name: string | undefined;
        for (let i = path.length - 1; i >= 0; i--) {
          const ancestor = path[i];
          if (isPair(ancestor) && isScalar(ancestor.key)) {
            name = String(ancestor.key.value);
            break;
          }
        }
        if (name === undefined) return;

        const [rangeStart, valueEnd] = node.range;
        let start = rangeStart;
        let end = valueEnd;
        const type = node.type;
        if (type === "QUOTE_DOUBLE" || type === "QUOTE_SINGLE") {
          start += 1;
          end -= 1;
        } else if (type !== "PLAIN") {
          return; // block scalars: multi-line content is handled by the regex layer
        }
        if (end <= start) return;
        results.push({
          name,
          value: node.value,
          start: offset + start,
          end: offset + end,
          ...(type === "PLAIN" ? { yamlPlain: true } : {}),
        });
      },
    });
  }
  return results;
}
