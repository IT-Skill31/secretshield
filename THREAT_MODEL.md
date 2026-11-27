# SecretShield Threat Model

SecretShield handles the most sensitive data a developer has. A defect does not just miss a
secret — it can **leak** one. This document lists what we protect, from whom, and how.

## Assets

1. Secret values present in analysed content (API keys, passwords, tokens, private keys…).
2. The analysed source code and prompts themselves.
3. The integrity of the published packages and extension.

## Trust boundaries

| Boundary                                                                              | Untrusted side                             |
| ------------------------------------------------------------------------------------- | ------------------------------------------ |
| Content passed to `scan()` / `redact()` / files on disk                               | Arbitrary, possibly hostile input          |
| Workspace configuration (`.vscode/settings.json`, `.secretshieldignore`, rules files) | A cloned repository                        |
| Reports, diagnostics, logs, errors, clipboard                                         | Anything shared with other people or tools |
| Dependencies and CI                                                                   | Third-party code                           |

## Threats and mitigations

| #   | Threat                                                                      | Mitigation                                                                                                                                                                                                                 | Test                                                               |
| --- | --------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------ |
| T1  | Original value leaks through findings, reports, diagnostics, errors or logs | Findings hold positions and a masked value only; reports drop masked values and end positions; errors use fixed messages and never attach `cause`; the core has no logging (`no-console` lint rule)                        | `leakage.test.ts` canary, `object-report.test.ts`, extension tests |
| T2  | Redaction silently incomplete                                               | Every detected value ≥ 8 chars is propagated to all its occurrences and the output is verified; failure throws `REDACTION_INCOMPLETE` and returns nothing (fail closed). Secure Copy copies nothing on error               | `scenarios.test.ts`, `fuzz.test.ts`                                |
| T3  | Partial masks reveal too much                                               | Only public vendor prefixes are kept (never password characters); fixed-length masks hide the length; `full` strategy available                                                                                            | `scenarios.test.ts`                                                |
| T4  | Token correlation reveals secrets                                           | Tokens are sequential per operation, never hashes; the correlation map is cleared after each call                                                                                                                          | `object-report.test.ts`                                            |
| T5  | ReDoS through built-in or custom patterns                                   | Built-in patterns are bounded and tested against pathological input; custom rules and ignore globs are compiled with RE2 (linear time); input size limits                                                                  | `redos.test.ts`, `custom-rules.test.ts`, `files.test.ts`           |
| T6  | Hostile documents (YAML bombs, deep nesting, malformed code)                | YAML aliases are never expanded and custom tags are not constructed; parser failures fall back to regex; object depth/node limits; cycles handled                                                                          | `ast.test.ts`, `object-report.test.ts`, `fuzz.test.ts`             |
| T7  | Directory traversal / symlink escape during scans                           | Symbolic links and junctions are never followed; the root is resolved once; files are read through a handle with size checks                                                                                               | `files.test.ts`                                                    |
| T8  | A cloned repository disables detection or injects slow rules                | VS Code limited mode in untrusted workspaces (restricted settings, no ignore file); custom rules are saved to user settings only; CLI `--no-ignore-file`                                                                   | extension unit tests                                               |
| T9  | Data exfiltration over the network                                          | No network code in the core (lint rule bans network modules and `fetch`); no telemetry                                                                                                                                     | `network.test.ts`                                                  |
| T10 | Clipboard abuse                                                             | The clipboard is only read or written by explicit commands, after preview and confirmation                                                                                                                                 | integration tests                                                  |
| T11 | Markdown/HTML injection via file names in reports                           | File names are HTML-entity encoded and Markdown-escaped                                                                                                                                                                    | `object-report.test.ts`                                            |
| T12 | Prototype pollution through `redactObject`                                  | `__proto__`, `constructor`, `prototype` keys are dropped; properties are defined, not assigned; input never mutated                                                                                                        | `object-report.test.ts`                                            |
| T13 | Supply-chain compromise                                                     | Exact pinned dependencies and lockfile, `ignore-scripts`, actions pinned by SHA, least-privilege workflows, CodeQL, Dependabot, npm provenance via OIDC (no long-lived token), manual release approval, SBOM and checksums | CI                                                                 |

## Residual risks

- Detection is heuristic: unknown secret formats with non-descriptive names and low entropy will be
  missed. Users are told so in every report and in the extension.
- JavaScript cannot wipe strings from memory; secrets remain in process memory until garbage
  collected.
- The partial strategy reveals the vendor of a key (e.g. "this is a Stripe live key").
- A secret that was already shared must be rotated; redaction cannot revoke it.
