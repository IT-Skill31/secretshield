# Getting started

## Library

```sh
npm install @appystore/secret-shield
```

```ts
import { SecretShield } from "@appystore/secret-shield";

const shield = new SecretShield();
const { text, summary } = shield.redactPrompt(userPrompt);
// send `text` to your LLM provider — never the original prompt
```

Works with ESM (`import`) and CommonJS (`require`). Requires Node.js 22.12 or later.

## CLI

```sh
npx @appystore/secret-shield-cli scan .
npx @appystore/secret-shield-cli redact src/config.ts > config.redacted.ts
```

Use `--format sarif --output secretshield.sarif` to upload results to GitHub code scanning, and
`--fail-on high` to only fail CI on high and critical findings.

## VS Code

Install
[**SecretShield - Redact Secrets for AI**](https://marketplace.visualstudio.com/items?itemName=StackAPI.secretshield-vscode)
from the Marketplace (extension ID `StackAPI.secretshield-vscode`), or run:

```sh
code --install-extension StackAPI.secretshield-vscode
```

Then select code and run **SecretShield: Secure Copy**
(`Ctrl+Alt+Shift+C`). Review the redacted preview, confirm, and paste into your assistant.

## What to do when a secret is found

1. Do not share the original content.
2. If the secret was already shared (with an LLM, in a ticket, in a commit), **rotate it** —
   redaction cannot revoke a secret that has already left your machine.
3. Move the secret to an environment variable or a secret manager.
