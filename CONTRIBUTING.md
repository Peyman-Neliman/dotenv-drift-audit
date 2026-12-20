# Contributing to dotenv-drift-audit

Thank you for contributing to **dotenv-drift-audit**!

## Development Setup

Requires Python `>=3.10`. Use an isolated virtual environment:

```powershell
python -m venv .venv
.venv\Scripts\python.exe -m pip install -e ".[dev]"
```

## Running Local Verification

```powershell
$env:PYTHONUTF8 = "1"
.venv\Scripts\ruff.exe check src tests
.venv\Scripts\ruff.exe format --check src tests
.venv\Scripts\mypy.exe --strict src tests
.venv\Scripts\pytest.exe --cov=src/dotenv_drift_audit --cov-report=term-missing --cov-fail-under=90
.venv\Scripts\pip-audit.exe --local --skip-editable
```

## Engineering Invariants

1. **Zero-Leak Guarantee:** Raw `.env` and `.env.example` values MUST NEVER be persisted in models, findings, logs, `stderr`, `table`, `json`, or `sarif` output. Every rule or parser change must preserve full secret canary non-leak tests.
2. **Read-Only & Offline:** Never execute shell expansions, never write files, and never perform network calls.
3. **Zero Runtime Dependencies:** Python standard library only (including CI workflow YAML scanning).
4. **Cross-Platform Determinism:** Keep outputs UTF-8 BOM safe, CRLF-tolerant, and path-normalized across Windows, Linux, and macOS.
