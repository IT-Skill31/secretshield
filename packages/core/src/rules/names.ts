import type { SecretCategory } from "../types.js";

/**
 * Splits an identifier such as `passwordFieldLabel`, `CLIENT_SECRET` or
 * `db.password` into lowercase word tokens.
 */
export function tokenizeIdentifier(name: string): string[] {
  return name
    .replace(/([a-z0-9])([A-Z])/g, "$1 $2")
    .replace(/([A-Z]+)([A-Z][a-z])/g, "$1 $2")
    .toLowerCase()
    .split(/[^a-z0-9]+/)
    .filter((token) => token.length > 0);
}

/**
 * Trailing tokens that indicate the variable describes a secret rather than
 * holding one (e.g. `passwordFieldLabel`, `tokenType`, `secretName`).
 */
const BENIGN_LAST_TOKENS = new Set([
  "label",
  "field",
  "placeholder",
  "hint",
  "message",
  "msg",
  "text",
  "title",
  "description",
  "desc",
  "prompt",
  "input",
  "type",
  "types",
  "name",
  "names",
  "length",
  "len",
  "min",
  "max",
  "policy",
  "regex",
  "pattern",
  "rule",
  "rules",
  "error",
  "errors",
  "url",
  "uri",
  "endpoint",
  "path",
  "file",
  "route",
  "expires",
  "expiry",
  "expiration",
  "ttl",
  "count",
  "enabled",
  "required",
  "visible",
  "strength",
  "format",
  "version",
  "id",
  "ids",
  "index",
  "end",
  "start",
  "prefix",
  "suffix",
  "separator",
  "delimiter",
  "char",
  "chars",
  "re",
  "regexp",
  "level",
  "severity",
  "mode",
  "kind",
  "param",
  "env",
  "var",
  "location",
  "source",
]);

const PASSWORD_TOKENS = new Set(["password", "passwd", "pwd", "pass", "passphrase", "passcode"]);

/**
 * Classifies an identifier as a sensitive name. Returns `undefined` when the
 * name does not suggest a secret.
 */
export function classifySensitiveName(name: string): SecretCategory | undefined {
  // Package names and paths (`@scope/secret-utils`, `config/secrets`) are not variables.
  if (name.includes("/") || name.startsWith("@")) return undefined;
  const tokens = tokenizeIdentifier(name);
  if (tokens.length === 0) return undefined;
  const last = tokens[tokens.length - 1];
  if (last !== undefined && BENIGN_LAST_TOKENS.has(last)) return undefined;

  const joined = tokens.join("");

  if (joined.includes("privatekey")) return "private-key";
  if (joined.includes("secretaccesskey") || joined.includes("awssecret")) return "cloud-credential";
  if (joined.includes("clientsecret")) return "client-secret";
  if (
    joined.includes("accesstoken") ||
    joined.includes("refreshtoken") ||
    joined.includes("authtoken") ||
    joined.includes("bearertoken") ||
    joined.includes("oauthtoken") ||
    joined.includes("idtoken")
  ) {
    return "oauth-token";
  }
  if (tokens.some((t) => PASSWORD_TOKENS.has(t)) || joined.includes("password")) {
    return "password";
  }
  if (
    joined.includes("apikey") ||
    joined.includes("apisecret") ||
    joined.includes("accesskey") ||
    joined.includes("secretkey") ||
    joined.includes("signingkey") ||
    joined.includes("encryptionkey")
  ) {
    return "api-key";
  }
  if (tokens.includes("authorization") || tokens.includes("bearer")) return "oauth-token";
  if (tokens.includes("secret") || tokens.includes("secrets")) return "client-secret";
  if (tokens.includes("token")) return "oauth-token";
  if (tokens.includes("credential") || tokens.includes("credentials")) return "client-secret";
  return undefined;
}

/**
 * True when a value already contains a SecretShield mask (makes redaction
 * idempotent and lets validate() re-scan redacted output).
 */
export function isAlreadyRedacted(value: string): boolean {
  return /([*xX•_.-])\1{3}/.test(value) || /\[(?:REDACTED:|[A-Z_]{0,32}REDACTED\])/.test(value);
}

/**
 * Splits `Bearer <credential>` / `Basic <credential>` / `Token <credential>`
 * values. Returns the credential offset inside the value, or undefined.
 */
export function authSchemeCredentialOffset(value: string): number | undefined {
  const match = /^(?:Bearer|Basic|Token|Bot)[ \t]{1,4}(?=\S{8,}$)/i.exec(value);
  return match ? match[0].length : undefined;
}

const PLACEHOLDER_PATTERNS: readonly RegExp[] = [
  /^\$\{[^}]*\}$/, // ${ENV_VAR}
  /^\{\{[^}]*\}\}$/, // {{ template }}
  /^<[^>]*>$/, // <your-key>
  /^%[A-Za-z_]+%$/, // %VAR%
  /^\$[A-Z_][A-Z0-9_]*$/, // $ENV_VAR
  /^([x*.\-_#…])\1*$/i, // xxxx, ****, ...., …
  /^(?:changeme|change_me|password|secret|token|example|sample|dummy|test|null|none|nil|undefined|true|false|todo|redacted|hidden|empty|default)$/i,
  // Type names used as placeholders in schemas and docs (OpenAPI, TypeScript, JSON Schema)
  /^(?:string|number|integer|int|boolean|bool|object|array|any|unknown|str|uuid|date|datetime)$/i,
  /^(?:your|my|insert|enter|replace)[_-]/i,
];

/**
 * Returns true when a candidate value is obviously not a real secret
 * (placeholders, references, sentences, paths, identifiers).
 */
export function isLikelyNonSecretValue(value: string): boolean {
  if (/\s/.test(value)) return true; // sentences, e.g. "Enter your password"
  if (isAlreadyRedacted(value)) return true;
  if (PLACEHOLDER_PATTERNS.some((p) => p.test(value))) return true;
  if (/^(?:\/|\.\.?\/|~\/)/.test(value)) return true; // file paths
  if (/^[a-z][a-z0-9+.-]*:\/\/[^@]*$/i.test(value)) return true; // URL without credentials
  // Dotted identifier references such as config.password or process.env.TOKEN
  if (/^[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)+$/.test(value)) return true;
  // SCREAMING_CASE constant references
  if (/^[A-Z_][A-Z0-9_]*$/.test(value) && value.includes("_")) return true;
  // Regular-expression sources
  if (/^\(\?[:!=<]|^\^.*\$$|\[\^?[A-Za-z0-9]-[A-Za-z0-9]/.test(value)) return true;
  return false;
}

/**
 * True for alphabets and keyboard-like runs ("ABCDEFG…0123456789",
 * "abcdef123456"): most adjacent characters have consecutive codes.
 */
export function isSequential(value: string): boolean {
  if (value.length < 6) return false;
  let consecutive = 0;
  for (let i = 1; i < value.length; i++) {
    const delta = value.charCodeAt(i) - value.charCodeAt(i - 1);
    if (delta === 1 || delta === -1) consecutive++;
  }
  return consecutive / (value.length - 1) >= 0.6;
}
