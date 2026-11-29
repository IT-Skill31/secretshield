# Changelog

All notable changes are documented here. The project follows [Semantic Versioning](https://semver.org/).

## 0.1.5 — 2026-11-29

- VS Code extension: new icon and dark Marketplace banner.
- Docs: install instructions and links for npm and the Marketplace.
- Release: `pnpm run release vX.Y.Z` creates the tag only from an up-to-date, clean main and
  after the preflight passes. npm packages are staged through trusted publishing (OIDC).
- 0.1.4 was tagged on a commit without the version bump; the preflight stopped it and nothing
  was published.

## 0.1.3 — 2026-11-29

- First published release. 0.1.0 to 0.1.2 were tagged but never fully published.
- The VS Code extension is listed as "SecretShield - Redact Secrets for AI" (the name
  "SecretShield" is used by another Marketplace extension).
- Release workflow: a preflight check (`pnpm run release:check vX.Y.Z`) catches publishing
  blockers before anything is published, and every publishing step can be re-run safely.

## 0.1.2 — 2026-11-29

- Tagged but not published on the Marketplace (display name taken). npm packages are now staged
  by the release workflow and approved by a maintainer on npmjs.com with 2FA.

## 0.1.1 — 2026-11-28

- Tagged but never published (npm required 2FA). Fixes the release workflow, which could not
  locate the npm tarballs for 0.1.0.
- Files are now opened before they are checked, removing a check-then-use race (CodeQL
  `js/file-system-race`) in file scanning and in the CLI `--rules` loader.

## 0.1.0 — 2026-11-28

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
