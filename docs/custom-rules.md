# Custom rules

Custom rules use **RE2 syntax**, which runs in linear time: no regular expression can cause
catastrophic backtracking (ReDoS). Lookarounds (`(?=`, `(?<=`) and backreferences (`\1`) are not
supported and are rejected with `INVALID_RULE`.

```ts
shield.registerRule({
  id: "internal-client-secret", // lowercase, digits, . _ - (max 64)
  name: "Internal Client Secret",
  category: "client-secret", // see SECRET_CATEGORIES
  severity: "critical", // low | medium | high | critical
  pattern: /INTERNAL_[A-Z0-9]{20,}/g, // or a string; flags i, m, s are supported
  confidence: 95, // 0–100
  enabled: true,
  // optional:
  secretGroup: 0, // capture group holding the secret
  maskPolicy: "full", // full | public-prefix | placeholder
  placeholder: "[INTERNAL_SECRET]", // required with maskPolicy "placeholder"
  keywords: ["internal_"], // lowercase pre-filter for speed
});
```

## Test before you register

```ts
const result = shield.testRule(definition, sampleText);
result.summary.total; // number of matches, values never returned
```

## Rules files (CLI and sharing)

A JSON array of definitions with string patterns:

```json
[
  {
    "id": "acme-key",
    "name": "ACME API key",
    "category": "api-key",
    "severity": "high",
    "pattern": "acme_key\\((\\w{12,})\\)",
    "secretGroup": 1,
    "confidence": 90
  }
]
```

```sh
secretshield scan . --rules secretshield-rules.json
```

In VS Code, use **SecretShield: Manage Rules**. Rules are stored in your **user** settings, never
in the workspace.

## Limits

At most 256 custom rules, 1,024 characters per pattern, 10,000 matches per rule and input.
