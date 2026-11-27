import { SecretShieldError } from "../errors.js";
import type { Candidate } from "../rules/types.js";
import type { SecretFinding } from "../types.js";

export const MAX_OBJECT_DEPTH = 64;
export const MAX_OBJECT_NODES = 100_000;

/** Keys that could alter prototypes when copied (OWASP A08 / API3). */
const FORBIDDEN_KEYS = new Set(["__proto__", "constructor", "prototype"]);

export interface ObjectRedactionHooks {
  /** Candidate for a string value held by a property named `name`, if sensitive. */
  namedCandidate(name: string, value: string): Candidate | undefined;
  mask(value: string, candidate: Candidate): string;
  /** Free-text redaction for strings under non-sensitive names. */
  redactText(value: string): { text: string; findings: SecretFinding[] };
  onFinding(
    candidate: Pick<Candidate, "ruleId" | "category" | "severity" | "confidence">,
    path: string,
    masked: string,
  ): void;
}

export function formatPath(parent: string, key: string | number): string {
  if (typeof key === "number") return `${parent}[${key}]`;
  if (/^[A-Za-z_$][\w$]*$/.test(key)) return `${parent}.${key}`;
  return `${parent}[${JSON.stringify(key.length > 128 ? `${key.slice(0, 128)}…` : key)}]`;
}

function isPlainLike(value: object): boolean {
  const proto = Object.getPrototypeOf(value) as unknown;
  return proto === Object.prototype || proto === null;
}

/**
 * Deep-copies `input`, masking sensitive string values. The input is never
 * mutated. Cycles become "[Circular]", excessive depth "[MaxDepth]". Class
 * instances are copied as plain objects (own enumerable properties only).
 */
export function redactObjectValue(input: unknown, hooks: ObjectRedactionHooks): unknown {
  const ancestors = new WeakSet<object>();
  let nodes = 0;

  const visit = (
    value: unknown,
    name: string | undefined,
    path: string,
    depth: number,
  ): unknown => {
    if (++nodes > MAX_OBJECT_NODES) throw new SecretShieldError("INPUT_TOO_LARGE");

    if (typeof value === "string") {
      if (name !== undefined) {
        const candidate = hooks.namedCandidate(name, value);
        if (candidate) {
          const secret = value.slice(candidate.start, candidate.end);
          const masked = hooks.mask(secret, candidate);
          hooks.onFinding(candidate, path, masked);
          return value.slice(0, candidate.start) + masked + value.slice(candidate.end);
        }
      }
      const { text, findings } = hooks.redactText(value);
      for (const finding of findings) hooks.onFinding(finding, path, finding.maskedValue);
      return text;
    }
    if (value === null || typeof value !== "object") return value; // primitives, functions

    if (depth >= MAX_OBJECT_DEPTH) return "[MaxDepth]";
    if (ancestors.has(value)) return "[Circular]";
    ancestors.add(value);
    try {
      if (Array.isArray(value)) {
        return value.map((item, index) => visit(item, name, formatPath(path, index), depth + 1));
      }
      if (value instanceof Date) return new Date(value.getTime());
      if (value instanceof RegExp) return new RegExp(value.source, value.flags);
      if (value instanceof ArrayBuffer) return value.slice(0);
      if (ArrayBuffer.isView(value)) {
        return new Uint8Array(value.buffer, value.byteOffset, value.byteLength).slice();
      }
      if (value instanceof Map) {
        const out = new Map<unknown, unknown>();
        for (const [key, item] of value) {
          const keyName = typeof key === "string" ? key : undefined;
          out.set(key, visit(item, keyName, formatPath(path, String(key)), depth + 1));
        }
        return out;
      }
      if (value instanceof Set) {
        const out = new Set<unknown>();
        let index = 0;
        for (const item of value) out.add(visit(item, name, formatPath(path, index++), depth + 1));
        return out;
      }

      const out: Record<string, unknown> =
        isPlainLike(value) && Object.getPrototypeOf(value) === null ? Object.create(null) : {};
      for (const key of Object.keys(value)) {
        if (FORBIDDEN_KEYS.has(key)) continue;
        let item: unknown;
        try {
          item = (value as Record<string, unknown>)[key];
        } catch {
          continue; // throwing getters are skipped
        }
        Object.defineProperty(out, key, {
          value: visit(item, key, formatPath(path, key), depth + 1),
          enumerable: true,
          writable: true,
          configurable: true,
        });
      }
      return out;
    } finally {
      ancestors.delete(value);
    }
  };

  return visit(input, undefined, "$", 0);
}
