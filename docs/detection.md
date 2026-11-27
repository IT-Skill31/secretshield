# How detection works

```
input ─┬─ known formats (Stripe, GitHub, GitLab, AWS, Slack, Google, npm, Anthropic, OpenAI, JWT, PEM, URI credentials, Authorization headers)
       ├─ contextual assignments (regex): name = "value", NAME=value, name: value
       ├─ AST analysis: JS/TS (TypeScript Compiler API), JSON (jsonc-parser), YAML (yaml), fenced blocks in prompts
       ├─ entropy: Shannon entropy as a scoring signal + high-entropy quoted strings
       └─ custom RE2 rules
            │
            ▼
   candidates (offsets only) → confidence filter → strongest non-overlapping spans
            │
            ▼
   propagation to every verbatim occurrence → masking from source offsets → verification (fail closed)
```

## Scoring

Each candidate carries a confidence from 0 to 100:

| Evidence                                                  | Base  |
| --------------------------------------------------------- | ----- |
| Vendor-specific format (e.g. `ghp_…`, PEM block)          | 90–99 |
| Value assigned to a sensitive name, confirmed by a parser | 70    |
| Value assigned to a sensitive name, found by a regex      | 55–60 |
| High-entropy string with no sensitive name                | 45–55 |

Adjustments: `+10` for password names, `+15` for a public vendor prefix, `+5` for mixed letters
and digits, `+10/+15` for high entropy, `−15` for very low entropy. The strongest candidate wins
when spans overlap.

## False-positive filters

Values are ignored when they look like sentences, placeholders (`${VAR}`, `<your-key>`,
`changeme`, `string`), references (`process.env.X`, `CONSTANT_NAME`), paths, URLs without
credentials, regular expressions, alphabets, integrity hashes, UUIDs, hex digests or identifiers.
Names ending with `Label`, `Field`, `Placeholder`, `Url`, `Type`, `Name`, `Length`… are not treated
as secrets.

## Quality

The reference corpus (`packages/core/test/corpus`) is generated deterministically and evaluated on
every CI run with per-category precision and recall (targets: ≥ 95 % and ≥ 98 %). Because the
corpus and the rules were written by the same team, these numbers are an upper bound: real-world
precision and recall should be measured on representative projects before making public claims.

## Known limitations

- Secrets with neutral names, unknown formats and low entropy (e.g. `const x = "summer2024"`) are
  not detected.
- Python, PHP, Go, Java, Ruby and C# are covered by the regex and contextual layers, not by a
  dedicated parser (Tree-sitter support is planned).
- Multi-line values other than PEM blocks are not analysed by the contextual layer.
