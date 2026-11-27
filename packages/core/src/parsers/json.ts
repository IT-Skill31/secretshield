import { visit, type JSONPath } from "jsonc-parser";
import type { AssignedLiteral } from "./types.js";

/** Nearest property name in a JSON path (array indexes are skipped). */
function nearestName(path: JSONPath): string | undefined {
  for (let i = path.length - 1; i >= 0; i--) {
    const segment = path[i];
    if (typeof segment === "string") return segment;
  }
  return undefined;
}

/**
 * JSON / JSONC analysis with `jsonc-parser`, which reports exact offsets and
 * tolerates comments, trailing commas and malformed documents.
 */
export function analyzeJson(text: string, offset: number): AssignedLiteral[] {
  const results: AssignedLiteral[] = [];
  visit(
    text,
    {
      onLiteralValue(value, valueOffset, length, _line, _column, pathSupplier) {
        if (typeof value !== "string" || length < 3) return;
        const name = nearestName(pathSupplier());
        if (name === undefined) return;
        results.push({
          name,
          value,
          start: offset + valueOffset + 1,
          end: offset + valueOffset + length - 1,
        });
      },
    },
    { allowTrailingComma: true, disallowComments: false },
  );
  return results;
}
