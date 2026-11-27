# @nodesolve/secret-shield

Detect and redact secrets **locally** before sharing code, files or prompts with an LLM.

- Offline: no network calls, no telemetry, no logging.
- Findings never contain the original secret value.
- Format-preserving redaction with fixed-length masks.
- Fails closed: if redaction cannot be verified, an error is thrown and no text is returned.

```ts
import { SecretShield } from "@nodesolve/secret-shield";

const shield = new SecretShield({
  masking: { strategy: "partial" }, // "partial" | "full" | "token"
});

const { text, findings, summary } = shield.redact(source);
```

### Masking strategies

| Strategy  | Example output                 | Notes                                                                                             |
| --------- | ------------------------------ | ------------------------------------------------------------------------------------------------- |
| `partial` | `sk_live_********`, `********` | Keeps only well-known **public** vendor prefixes. Passwords and generic secrets are fully masked. |
| `full`    | `********`                     | Never keeps any prefix.                                                                           |
| `token`   | `[REDACTED:api-key#1]`         | Identical values share the same token within one call.                                            |

Masks have a fixed length, so they do not reveal the length of the secret.

### Limitations

Detection is heuristic and cannot guarantee that every secret is found. If a secret was already
shared, redacting it afterwards does not revoke it — rotate it.

License: Apache-2.0
