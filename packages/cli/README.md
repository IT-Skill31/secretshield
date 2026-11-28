# @appystore/secret-shield-cli

Command-line scanner for [SecretShield](https://www.npmjs.com/package/@appystore/secret-shield):
detect and redact secrets **locally** before sharing code with an LLM or committing it.

```sh
npx @appystore/secret-shield-cli scan .                      # human-readable output
npx @appystore/secret-shield-cli scan . --format sarif -o secretshield.sarif
npx @appystore/secret-shield-cli redact src/config.ts        # print a redacted copy
pbpaste | npx @appystore/secret-shield-cli redact -          # redact a prompt from stdin
```

| Exit code | Meaning                                              |
| --------- | ---------------------------------------------------- |
| `0`       | No findings at or above `--fail-on` (default: `low`) |
| `1`       | Findings                                             |
| `2`       | Usage or runtime error (nothing is written)          |

- Nothing is sent over the network; no telemetry.
- Reports never contain secret values, masked values or secret lengths.
- `redact` never modifies the input file and refuses to overwrite existing files without `--force`.
- Paths listed as **not scanned** (ignored, binary, too large, symlinks…) were not analysed and must
  not be considered safe.

Run `secretshield --help` for every option. License: Apache-2.0.
