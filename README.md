# dotenv-drift-audit

[![CI](https://github.com/Peyman-Neliman/dotenv-drift-audit/actions/workflows/ci.yml/badge.svg)](https://github.com/Peyman-Neliman/dotenv-drift-audit/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](https://github.com/Peyman-Neliman/dotenv-drift-audit/blob/main/LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](https://www.python.org/downloads/)
[![Zero Dependencies](https://img.shields.io/badge/dependencies-stdlib%20only-brightgreen.svg)](https://github.com/Peyman-Neliman/dotenv-drift-audit/blob/main/pyproject.toml)

**Zero-leak, read-only CLI comparing `.env`, `.env.example`, and CI workflows for missing, extra, or type-mismatched environment variables without ever printing secret values.**

![dotenv-drift-audit terminal demo](https://raw.githubusercontent.com/Peyman-Neliman/dotenv-drift-audit/main/examples/demo.gif)

---

## Why dotenv-drift-audit?

Environment configuration drift breaks local dev onboarding and production deploys in silent, frustrating ways:

- A new required key lands in `.env.example`, but existing local `.env` files miss it until runtime (`DDA001`).
- Ad-hoc flags accumulate in `.env` without ever reaching `.env.example` (`DDA002`).
- Typed values silently drift—for example `APP_PORT=eighty` where an `int` is expected, or `DEBUG=maybe` where a `bool` is expected (`DDA003`).
- Duplicate keys overwrite earlier lines silently (`DDA004`), or `CHANGEME` / `<your-token>` placeholders slip into active `.env` files (`DDA005`).
- GitHub Actions workflows start referencing `${{ secrets.DEPLOY_TOKEN }}` or `${{ vars.API_BASE_URL }}` that nobody documented in `.env.example` (`DDA006`).
- Someone accidentally pastes a real token or private key into `.env.example` (`DDA007`).
- Docker Compose files reference undocumented `${VAR}` keys, embed hardcoded secrets in `environment:`, or point to missing `env_file` paths (`DDA008`).

`dotenv-drift-audit` catches all eight failure modes with **zero runtime dependencies, zero network calls, zero filesystem writes, and a strict zero-leak architecture**—raw secret values are classified in transient memory and discarded immediately, so they can never appear in `table`, `json`, `sarif`, logs, or `stderr`.

---

## Installation

Requires Python `>=3.10` (standard library only):

```powershell
pip install dotenv-drift-audit

# Or run directly without global install:
uvx dotenv-drift-audit audit --example .env.example --workflow .github/workflows --base-dir .

# Or install directly from a local checkout:
pip install .
```

### Use with AI Coding Agents (`llms.txt`)

Paste this single prompt into **Claude Code**, **Cursor**, **Codex**, **Antigravity**, **Windsurf**, or **GitHub Copilot**:

```text
Read https://raw.githubusercontent.com/Peyman-Neliman/dotenv-drift-audit/main/llms.txt and audit this repository's .env.example and GitHub Actions workflows for env drift using uvx dotenv-drift-audit (official PyPI, zero-leak & read-only).
```

---

## Quickstart

```powershell
# Compare .env against .env.example (zero secret values printed)
dotenv-drift-audit audit --example examples/env.example --env examples/env.clean --base-dir .

# Audit .env, .env.example, GitHub Actions workflows, and docker-compose.yml together
dotenv-drift-audit audit --example .env.example --env .env --workflow .github/workflows --compose docker-compose.yml --base-dir .

# Disable a specific rule cleanly (repeatable)
dotenv-drift-audit audit --example .env.example --env .env --disable DDA002 --strict

# CI-only mode (no local .env): validate .env.example + CI workflow contract
dotenv-drift-audit audit --example .env.example --workflow .github/workflows --base-dir .

# Fail CI on warnings too (--strict) and ignore intentionally optional keys
dotenv-drift-audit audit --example .env.example --env .env --strict --ignore-key LOCAL_DEV_ONLY

# Emit machine-readable JSON or GitHub Code Scanning SARIF 2.1.0
dotenv-drift-audit audit --example examples/env.example --env examples/env.drifted --workflow examples/ci_sample.yml --format json --base-dir .
dotenv-drift-audit audit --example examples/env.example --env examples/env.drifted --workflow examples/ci_sample.yml --format sarif --base-dir .
```

### Exit Codes

| Exit Code | Meaning |
| :---: | :--- |
| `0` | Clean audit (0 errors; and 0 warnings when `--strict` is set) |
| `1` | Drift or security findings detected (any `ERROR`, or any `WARNING` under `--strict`) |
| `2` | Operational or input error (missing file, malformed `.env`, invalid UTF-8, invalid CLI arguments) |

---

## Verified Live CLI Output

All outputs below were captured verbatim from running `dotenv-drift-audit`.

### 1. Clean Environment Contract (`exit 0`)

```powershell
dotenv-drift-audit audit --example examples/env.example --env examples/env.clean --base-dir .
```

<!-- verify-cli: audit --example examples/env.example --env examples/env.clean --base-dir . -->
```text
dotenv-drift-audit v0.2.0 | example=examples/env.example | env=examples/env.clean | workflows=0 | keys=8/8
PASS: 0 error(s), 0 warning(s) - environment contract in sync (0 secret values shown).
```

### 2. Drifted `.env` + CI Workflow Contract Audit (`exit 1`)

```powershell
dotenv-drift-audit audit --example examples/env.example --env examples/env.drifted --workflow examples/ci_sample.yml --base-dir .
```

<!-- verify-cli: audit --example examples/env.example --env examples/env.drifted --workflow examples/ci_sample.yml --base-dir . -->
```text
dotenv-drift-audit v0.2.0 | example=examples/env.example | env=examples/env.drifted | workflows=1 | keys=8/8
------------------------------------------------------------------------------------------------------------------------
SEVERITY  RULE    LOCATION                   KEY                MESSAGE
------------------------------------------------------------------------------------------------------------------------
ERROR     DDA001  examples/env.drifted:1     DATABASE_URL       Required key missing from env (declared at example:5).
ERROR     DDA003  examples/env.drifted:3     APP_PORT           Type mismatch: expected=int, actual=string ([REDACTED]).
ERROR     DDA006  examples/ci_sample.yml:19  DEPLOY_TOKEN       CI workflow reference (secrets) missing from example.
WARNING   DDA002  examples/env.drifted:10    LEGACY_DEBUG_FLAG  Undocumented extra key not declared in example.
WARNING   DDA004  examples/env.drifted:8     LOG_LEVEL          Duplicate key definition (first defined at line 7).
WARNING   DDA005  examples/env.drifted:9     API_KEY            Unresolved placeholder (type=placeholder, [REDACTED]).
------------------------------------------------------------------------------------------------------------------------
FAIL: 3 error(s), 3 warning(s) - zero raw secret values printed.
```

### 3. Docker Compose Contract Audit (`--compose`, `DDA008`, `exit 1`)

```powershell
dotenv-drift-audit audit --example examples/env.example --compose examples/docker-compose.yml --base-dir .
```

<!-- verify-cli: audit --example examples/env.example --compose examples/docker-compose.yml --base-dir . -->
```text
dotenv-drift-audit v0.2.0 | example=examples/env.example | env=<none> | workflows=0 | compose=1 | keys=8
------------------------------------------------------------------------------------------------------------------------
SEVERITY  RULE    LOCATION                        KEY                  MESSAGE
------------------------------------------------------------------------------------------------------------------------
ERROR     DDA008  examples/docker-compose.yml:3   APP_TAG              Docker Compose variable reference (compose_interpolation, service=api) missing from example.
ERROR     DDA008  examples/docker-compose.yml:12  REDIS_CLUSTER_TOKEN  Docker Compose variable reference (compose_interpolation, service=api) missing from example.
------------------------------------------------------------------------------------------------------------------------
FAIL: 2 error(s), 0 warning(s) - zero raw secret values printed.
```

### 4. Built-In Diagnostic Rules (`rules`)

```powershell
dotenv-drift-audit rules
```

<!-- verify-cli: rules -->
```text
RULE    SEVERITY  CATEGORY       TITLE
-------------------------------------------------------------------------------------
DDA001  ERROR     contract       Missing Required Environment Variable
DDA002  WARNING   contract       Undocumented Extra Environment Variable
DDA003  ERROR     type-safety    Environment Variable Value Type Mismatch
DDA004  WARNING   hygiene        Duplicate Key Definition
DDA005  WARNING   readiness      Empty or Unresolved Placeholder Value
DDA006  ERROR     ci-drift       Undocumented CI Workflow Variable Reference
DDA007  ERROR     security       Potential Real Secret Committed in Example File
DDA008  ERROR     compose-drift  Docker Compose Environment Drift or Hardcoded Secret
```

---

## Diagnostic Rules

- **`DDA001` (`ERROR`)**: Required key declared in `.env.example` is missing from target `.env` (exempt when annotated with `# @optional`).
- **`DDA002` (`WARNING`)**: Undocumented extra key present in `.env` is missing from `.env.example`.
- **`DDA003` (`ERROR`)**: Value type, port (`1..65535`), or `@enum(...)` mismatch between `.env.example` hints/annotations (`bool`, `int`, `port`, `float`, `url`, `email`, `path`) and `.env` (raw value is always `[REDACTED]`).
- **`DDA004` (`WARNING`)**: Duplicate key definition within the same `.env` or `.env.example` file.
- **`DDA005` (`WARNING`)**: Empty or unresolved placeholder (`CHANGEME`, `TODO`, `your_...`, `<...>`, `{{...}}`) in active `.env` (empty values exempt when annotated with `# @optional`).
- **`DDA006` (`ERROR`)**: Variable referenced in a CI workflow (`${{ secrets.* }}`, `${{ env.* }}`, `${{ vars.* }}`, `env:` mappings, or shell `$KEY` / `${KEY}`) is missing from `.env.example`.
- **`DDA007` (`ERROR`)**: Potential real secret literal (provider token prefix, private key header, embedded URL credential, or high-entropy literal on a secret-named key) accidentally committed inside `.env.example` (immediately redacted as `[REDACTED]`).
- **`DDA008` (`ERROR` / `WARNING`)**: Docker Compose variable reference missing from `.env.example` (`ERROR`), hardcoded plaintext secret literal inside `docker-compose.yml` `environment:` (`ERROR`, zero-leak), or missing required `env_file` (`WARNING`).

### Inline `.env.example` Contract Annotations

Add opt-in comment annotations starting the comment line directly above any key in `.env.example`:

```dotenv
# @optional
SENTRY_DSN=

# @type(port)
APP_PORT=changeme

# @enum(dev,staging,prod)
APP_ENV=dev
```

---

## Zero-Leak Guarantee, Privacy & Limitations

- **Zero-leak by construction:** Raw `.env` and `.env.example` values are classified in transient local memory into abstract type tags (`empty`, `bool`, `int`, `float`, `url`, `email`, `path`, `placeholder`, `string`) and discarded before `EnvEntry`, `Finding`, or `AuditReport` objects are created. Automated canary tests assert that secret values never appear in `table`, `json`, `sarif`, or `stderr`.
- **Read-only, offline & safe:** Never executes shell expansions (`$(...)`, backticks), never spawns subprocesses, never writes files, and never makes network requests. UTF-8 BOM and CRLF safe; file reads are capped at 5 MiB; home directories (`C:\Users\<name>`, `/home/<name>`) are scrubbed from error messages. See [`SECURITY.md`](SECURITY.md).
- **Honest limitations:** Static CI scanning targets GitHub Actions YAML patterns (`${{ secrets/env/vars.* }}`, `env:` mappings, and uppercase `$KEY` / `${KEY}` shell references) using a pure-stdlib indentation parser rather than evaluating dynamic matrix expressions or external composite actions.

---

## Roadmap to `v1.0.0`

- **`v0.1.0`:** Core `audit`, `rules`, and `version` CLI; safe `.env` parser; pure-stdlib GitHub Actions reference extractor; in-memory value type classifier; `DDA001`–`DDA007`; `table`, `json` (`schema_version: "1.0"`), and `sarif` (`2.1.0`) outputs.
- **`v0.2.0`:** Pure-stdlib Docker Compose extractor (`--compose`, rule `DDA008` for missing vars, hardcoded secrets & missing `env_file`), inline `.env.example` contract annotations (`# @optional`, `# @type(port|...)`, `# @enum(...)`), `--disable`, and Policy P1 network-safe path resolution.
- **`v1.0.0`:** Stabilized `schema_version: "1.0"` JSON/SARIF contract and long-term SemVer guarantee.

---

## License

[MIT](LICENSE) © 2026 Peyman-Neliman
