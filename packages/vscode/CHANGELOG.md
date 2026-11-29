# Changelog

## 0.1.5 — 2026-11-29

- Added an extension icon and a dark Marketplace banner.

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

## 0.1.0 — 2026-11-28

- Initial release: Secure Copy, Secure Prompt, Redact Selection, Preview Redaction.
- Scan file, selection and workspace (background worker, cancellable) with value-free diagnostics.
- Markdown security report, rule management with RE2 custom rules.
- Limited mode for untrusted workspaces.
