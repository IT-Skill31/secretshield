# Security Policy

SecretShield is a security tool: a vulnerability in it can expose the very secrets it is meant to
protect. We take reports seriously.

## Reporting a vulnerability

**Do not open a public GitHub issue for security problems.**

Report vulnerabilities privately through
[GitHub Security Advisories](../../security/advisories/new) ("Report a vulnerability").
Please include:

- affected package and version (`@nodesolve/secret-shield`, VS Code extension, CLI);
- a minimal reproduction using **fake** credentials only;
- the impact you observed (e.g. original value present in output, ReDoS, crash).

We aim to acknowledge reports within 3 business days and to ship a fix or mitigation for
confirmed high/critical issues within 30 days. We will credit reporters who wish to be named.

## Supported versions

| Version | Supported         |
| ------- | ----------------- |
| 0.x     | Latest minor only |

## Security guarantees we test for

- Findings, reports, summaries, diagnostics and errors never contain an original secret value.
- No network access during local scans.
- Redaction fails closed: if the output cannot be verified, nothing is returned.
- Built-in patterns are tested against pathological inputs (ReDoS).

## Known limitations

- Detection is heuristic. SecretShield reduces the risk of accidental disclosure; it does not
  guarantee that every secret is found.
- Partial masking intentionally keeps **public vendor prefixes** (e.g. `sk_live_`). Use the
  `full` strategy in highly sensitive environments.
- JavaScript strings cannot be wiped from memory; secrets are held in memory only for the duration
  of one operation.
- If a secret was already shared with an LLM or any third party, redacting it afterwards does not
  revoke it. **Rotate the secret.**
