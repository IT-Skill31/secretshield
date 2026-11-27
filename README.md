# SecretShield

**The Security Layer Between Developers and AI.**

SecretShield detects and masks secrets — API keys, tokens, passwords, private keys, database
credentials — in code, files and prompts **locally, before** you share them with an LLM.

> Status: early development (v0.1). Not yet published.

## Packages

| Package                                     | Description                                                                         |
| ------------------------------------------- | ----------------------------------------------------------------------------------- |
| [`@nodesolve/secret-shield`](packages/core) | Core detection & redaction engine (TypeScript, zero runtime dependencies, offline). |
| `secretshield-vscode` _(planned)_           | VS Code extension: Secure Copy, scans, diagnostics, preview.                        |
| `@nodesolve/secret-shield-cli` _(planned)_  | Command-line scanner.                                                               |

## Quick example

```ts
import { SecretShield } from "@nodesolve/secret-shield";

const shield = new SecretShield();
const result = shield.redactPrompt(`
Can you review this code?
const API_KEY = "sk_live_...";
`);

console.log(result.text); // const API_KEY = "sk_live_********";
console.log(result.summary); // { total: 1, critical: 0, high: 1, medium: 0, low: 0 }
```

## Design principles

- **Local-first**: no network calls, no telemetry, no disk access in the core engine.
- **No leaks by construction**: findings carry positions and a masked value — never the original.
- **Fail closed**: if redaction cannot be verified, no text is returned.
- **Format-preserving**: only secret values change; quotes, spacing and comments stay intact.
- **Safe masking**: fixed-length masks (no length leak); only public vendor prefixes are kept.

## Development

Requires Node.js 22.12+ and pnpm 9.

```sh
pnpm install
pnpm run ci   # format check, lint, typecheck, tests, build
```

See [SECURITY.md](SECURITY.md) for the security policy and known limitations.

## License

[Apache-2.0](LICENSE)
