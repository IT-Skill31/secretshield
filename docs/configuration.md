# Configuration

```ts
new SecretShield({
  detection: {
    regex: true, // pattern rules (built-in and custom)
    ast: true, // JS/TS, JSON and YAML analysis
    entropy: true, // entropy signal + high-entropy strings
    contextual: true, // sensitive names (password, apiKey, client_secret…)
    minConfidence: 40, // 0–100; findings below are ignored
  },
  masking: {
    strategy: "partial", // "partial" | "full" | "token"
    maskChar: "*", // one of * x X • _ - .
    maskLength: 8, // 4–64, independent of the secret length
  },
  limits: { maxInputLength: 5_000_000 },
  rules: { disabled: ["high-entropy-string"], custom: [/* CustomRuleDefinition */] },
});
```

## Masking strategies

| Strategy            | `sk_live_…`            | password                | Use when                                                                        |
| ------------------- | ---------------------- | ----------------------- | ------------------------------------------------------------------------------- |
| `partial` (default) | `sk_live_********`     | `********`              | Sharing code with an assistant: the LLM still knows which provider is used      |
| `full`              | `********`             | `********`              | Highly sensitive environments: no prefix at all                                 |
| `token`             | `[REDACTED:api-key#1]` | `[REDACTED:password#1]` | The LLM must tell secrets apart; identical values share a token within one call |

`partial` never keeps the first characters of a password or a generic secret: only prefixes that
are public by design (Stripe `sk_live_`, GitHub `ghp_`, AWS `AKIA`, Slack `xoxb-`, JWT `eyJ`…).
The spec's `preservePrefix` option was replaced by this behaviour on purpose.

In YAML files, masks that would change the document's meaning (`*` starts an alias, `[` a flow
sequence) are quoted automatically.

## Confidence levels

| Confidence | Level                       |
| ---------- | --------------------------- |
| 90–100     | `very-high`                 |
| 70–89      | `high`                      |
| 40–69      | `suspicious`                |
| 0–39       | `weak` (ignored by default) |

## Ignore file

`.secretshieldignore` at the scan root uses a gitignore subset: `*`, `**`, `?`, simple `[abc]`
classes, trailing `/` for directories, leading `/` to anchor, `!` to re-include. Patterns are
compiled with RE2. Default exclusions: VCS folders, `node_modules/`, `dist/`, `build/`, `out/`,
`coverage/`, framework caches, minified files, source maps and lockfiles.

Do not honour ignore files from untrusted repositories (`useIgnoreFile: false`, CLI
`--no-ignore-file`; automatic in the VS Code extension for untrusted workspaces).
