# Security Policy

## Threat Model & Safety Guarantees

`dotenv-drift-audit` is designed from the ground up as a zero-leak, offline, strictly read-only configuration auditor:

1. **Zero-Leak By Construction:** Raw `.env` and `.env.example` values are classified in transient local memory and discarded immediately. No raw secret value is ever stored on `EnvEntry`, `ParsedEnvFile`, `Finding`, or `AuditReport`, and raw values are never emitted in `table`, `json`, `sarif`, logs, or `stderr`. Automated canary tests enforce this invariant across every output format on every CI run.
2. **Zero Shell Execution:** `.env` values and CI workflow `run:` scripts are analyzed statically. Shell expansions (`$(...)`, backticks, `$VAR`) are never evaluated and subprocesses are never spawned.
3. **Zero Filesystem Writes & Zero Network Calls:** `dotenv-drift-audit` never writes, modifies, or deletes files, and never makes network requests.
4. **Bounded Reads & Path Scrubbing:** File reads are capped at 5 MiB, reject null-byte binary inputs, and scrub local user home directories (`C:\Users\<name>`, `/home/<name>`, `/Users/<name>`) and sensitive token patterns from error messages.
5. **Zero Runtime Dependencies:** Python standard library only.

## Supported Versions

| Version | Supported |
| :--- | :--- |
| `0.2.x` | Yes |
| `0.1.x` | Security fixes |

## Reporting a Vulnerability

Please report security issues privately via GitHub Private Vulnerability Reporting:
`https://github.com/Peyman-Neliman/dotenv-drift-audit/security/advisories/new`
