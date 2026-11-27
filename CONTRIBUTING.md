# Contributing to SecretShield

Thanks for helping! SecretShield is a security tool, so a few rules are stricter than usual.

## Setup

Requires Node.js 22.12+ and pnpm 9.

```sh
pnpm install
pnpm run ci                                   # format, lint, typecheck, tests, build
pnpm --filter secretshield-vscode run test:integration   # VS Code integration tests
pnpm run docs                                 # API reference (TypeDoc) in docs/api
```

## Ground rules

1. **Never commit a real secret**, not even an expired one. Build test credentials at runtime
   (see `packages/core/test/helpers/fakes.ts`) or split them across string literals.
2. **No original value may reach any output** (findings, reports, errors, diagnostics, logs). Add a
   canary assertion when you touch an output path.
3. **No network access and no logging** in `packages/core`. The lint configuration enforces it.
4. **Every new pattern must be linear-time.** Bound every quantifier, avoid overlapping adjacent
   groups and add a pathological case to `packages/core/test/redos.test.ts`.
5. **Fail closed.** When in doubt, throw a `SecretShieldError` rather than return unverified text.
6. Dependencies are pinned to exact versions. Justify every new runtime dependency in the PR.
7. Code, comments, commit messages and documentation are written in English.

## Adding a detection rule

1. Add the rule to `packages/core/src/rules/builtin.ts` (or a public prefix to `prefixes.ts`).
2. Add positive and negative cases to `packages/core/test/corpus/corpus.ts`.
3. Run `pnpm --filter @nodesolve/secret-shield exec vitest run test/quality.test.ts --silent=false`
   and check that precision and recall stay above target for every category.

## Reporting vulnerabilities

Please follow [SECURITY.md](SECURITY.md) — do not open public issues for security problems.
