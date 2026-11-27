# API guide

All methods run locally. Results never contain original secret values. Every error is a
`SecretShieldError` with a stable `code` and a generic message.

```ts
import { SecretShield, SecretShieldError } from "@nodesolve/secret-shield";
const shield = new SecretShield(/* options, see configuration.md */);
```

## Text

| Method                               | Returns        | Notes                                                 |
| ------------------------------------ | -------------- | ----------------------------------------------------- |
| `scan(text, { file?, language? })`   | `ScanResult`   | Detection only                                        |
| `redact(text, { file?, language? })` | `RedactResult` | Masked text + findings; fails closed                  |
| `redactPrompt(prompt)`               | `RedactResult` | Also parses fenced code blocks tagged ts, json, yaml… |

`language` is inferred from `file` (`.ts`, `.json`, `.yaml`, `.env`…) and defaults to `text`.

```ts
const result = shield.redact('const API_KEY = "sk_live_…";', { file: "config.ts" });
result.text; // 'const API_KEY = "sk_live_********";'
result.findings; // [{ id, ruleId, category, severity, confidence, line, column, endLine, endColumn, maskedValue }]
result.summary; // { total: 1, critical: 0, high: 1, medium: 0, low: 0 }
```

## Files and directories (read-only)

| Method                                              | Returns                                                                         |
| --------------------------------------------------- | ------------------------------------------------------------------------------- |
| `await scanFile(path, { maxFileSize?, language? })` | `FileScanResult`                                                                |
| `await redactFile(path, options?)`                  | `FileRedactResult` (`text` holds the redacted copy; the file is never modified) |
| `await scanDirectory(root, options?)`               | `DirectoryScanResult`                                                           |

`scanDirectory` options: `useIgnoreFile` (default `true`; set `false` for untrusted content),
`ignore` (extra patterns), `maxFiles`, `maxDepth`, `maxFileSize`, `concurrency`, `signal`
(`AbortSignal`) and `onProgress`.

Files that were not analysed are listed in `notScanned` with a reason (`ignored`, `binary`,
`too-large`, `symlink`, `unreadable`, `not-a-file`, `limit-reached`). **They must never be
presented as safe.**

## Objects

```ts
const { value, findings } = shield.redactObject({
  apiKey: "sk_live_…",
  username: "admin",
  password: "…",
});
// value → { apiKey: "sk_live_********", username: "admin", password: "********" }
// findings[0].path → "$.apiKey"
```

Returns a deep copy; the input is never mutated. Cycles become `"[Circular]"`, very deep nesting
`"[MaxDepth]"`, and `__proto__` / `constructor` / `prototype` keys are dropped. Useful to sanitise
configuration objects or log payloads before they leave the process.

## Rules

| Method                         | Purpose                                                        |
| ------------------------------ | -------------------------------------------------------------- |
| `registerRule(definition)`     | Add a custom RE2 rule (see [custom-rules.md](custom-rules.md)) |
| `removeRule(id)`               | Remove a custom rule                                           |
| `setRuleEnabled(id, enabled)`  | Enable/disable a built-in or custom rule                       |
| `listRules()`                  | All rules with their state                                     |
| `testRule(definition, sample)` | Run a rule alone on a sample without registering it            |

## Reports and validation

| Method                                                   | Purpose                                                         |
| -------------------------------------------------------- | --------------------------------------------------------------- |
| `generateReport(input, "json" \| "markdown" \| "sarif")` | Shareable report: no values, no masked values, no lengths       |
| `validate(redactResult)`                                 | Re-scans the redacted text and checks finding shape and summary |

## Error codes

`INVALID_INPUT`, `INPUT_TOO_LARGE`, `INVALID_OPTIONS`, `REDACTION_INCOMPLETE`, `INVALID_RULE`,
`DUPLICATE_RULE`, `RULE_NOT_FOUND`, `TOO_MANY_RULES`, `ABORTED`, `INTERNAL_ERROR`.
