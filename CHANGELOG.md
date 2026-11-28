# Changelog

All notable changes are documented here. The project follows [Semantic Versioning](https://semver.org/).

## 0.1.0 — Unreleased

### Core (`@appystore/secret-shield`)

- Detection layers: known token formats, contextual name/value analysis, AST analysis for
  JavaScript/TypeScript (TypeScript Compiler API), JSON (jsonc-parser) and YAML, Shannon entropy,
  Authorization headers, connection-URI credentials, PEM private keys.
- Fenced code blocks in prompts are analysed with the matching parser.
- Masking strategies `partial` (public vendor prefixes only), `full` and `token`; fixed-length masks.
- Fail-closed verification of every redaction.
- `scan`, `redact`, `redactPrompt`, `scanFile`, `redactFile`, `scanDirectory`, `redactObject`,
  `registerRule`, `removeRule`, `setRuleEnabled`, `listRules`, `testRule`, `generateReport`
  (JSON, Markdown, SARIF) and `validate`.
- Custom rules compiled with RE2 (linear time).

### CLI (`@appystore/secret-shield-cli`)

- `secretshield scan`, `redact` and `rules` commands; SARIF output for code scanning.

### VS Code extension

- Secure Copy, Secure Prompt, Redact Selection, Preview Redaction, scans, diagnostics, reports and
  rule management; limited mode in untrusted workspaces.
