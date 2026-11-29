# SecretShield

**The Security Layer Between Developers and AI.**

SecretShield detects and masks secrets — API keys, tokens, passwords, private keys, database
credentials — in code, files and prompts **locally, before** you share them with an LLM.

> Status: v0.1, not yet published.

## Packages

| Package                                        | Description                                                                 |
| ---------------------------------------------- | --------------------------------------------------------------------------- |
| [`@appystore/secret-shield`](packages/core)    | Core engine: detection, redaction, reports (TypeScript, offline)            |
| [`@appystore/secret-shield-cli`](packages/cli) | `secretshield` command: scan, redact, SARIF reports for CI                  |
| [`secretshield-vscode`](packages/vscode)       | VS Code extension: Secure Copy, Secure Prompt, diagnostics, workspace scans |

## Quick example

```ts
import { SecretShield } from "@appystore/secret-shield";

const shield = new SecretShield();
const result = shield.redactPrompt(`
Can you review this code?
const API_KEY = "sk_live_...";
`);

console.log(result.text); // const API_KEY = "sk_live_********";
console.log(result.summary); // { total: 1, critical: 0, high: 1, medium: 0, low: 0 }
```

```sh
npx @appystore/secret-shield-cli scan . --format sarif --output secretshield.sarif
```

## Design principles

- **Local-first**: no network calls and no telemetry. The core engine never writes files.
- **No leaks by design**: findings hold positions and a masked value, never the original.
  Shareable reports drop the masked value and the secret length too.
- **Fail closed**: if redaction cannot be verified, no text is returned.
- **Format-preserving**: only secret values change; quotes, spacing and comments stay intact.
- **Safe masking**: fixed-length masks; only public vendor prefixes (`sk_live_`, `ghp_`…) are kept.
- **ReDoS-proof**: custom rules and ignore patterns run on RE2 (linear time).

## Documentation

- [Getting started](docs/getting-started.md) · [API guide](docs/api-guide.md) ·
  [Configuration](docs/configuration.md) · [Custom rules](docs/custom-rules.md) ·
  [How detection works](docs/detection.md)
- [Threat model](THREAT_MODEL.md) · [Security policy](SECURITY.md) ·
  [Contributing](CONTRIBUTING.md) · [Changelog](CHANGELOG.md)
- Runnable [examples](examples) · static [website](website/index.html)

## Development

Requires Node.js 22.12+ and pnpm 9.

```sh
pnpm install
pnpm run ci                                              # format, lint, typecheck, tests, build
pnpm run scan:self                                       # scan this repository with the CLI
pnpm --filter secretshield-vscode run test:integration   # VS Code integration tests
pnpm --filter secretshield-vscode run package            # build the .vsix
pnpm run docs                                            # API reference in docs/api
```

## License

[Apache-2.0](LICENSE). Documentation is licensed under CC BY 4.0.
