# Changelog

## 0.1.2 — 2026-11-29

- First published release. 0.1.0 and 0.1.1 were tagged but never published: npm now requires
  2FA approval for publishing, so the release workflow stages the packages and a maintainer
  approves them on npmjs.com.

## 0.1.1 — 2026-11-28

- Tagged but never published (npm required 2FA). Fixes the release workflow, which could not
  locate the npm tarballs for 0.1.0.

## 0.1.0 — 2026-11-28

- Initial release: Secure Copy, Secure Prompt, Redact Selection, Preview Redaction.
- Scan file, selection and workspace (background worker, cancellable) with value-free diagnostics.
- Markdown security report, rule management with RE2 custom rules.
- Limited mode for untrusted workspaces.
