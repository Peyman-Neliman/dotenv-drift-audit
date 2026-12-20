# Changelog

All notable changes to `dotenv-drift-audit` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.1] - 2026-12-20

### Fixed
- UTF-16 `.env` / workflow files (Windows PowerShell 5.1 `>` / `Out-File`) now get an actionable "not valid UTF-8 (it is UTF-16 ...)" error instead of "Binary or null-byte content detected".

## [0.1.0] - 2026-12-20

### Added
- Zero-leak, zero-dependency, read-only CLI (`dotenv-drift-audit audit`, `rules`, `version`) comparing `.env`, `.env.example`, and CI workflows.
- Safe `.env` parser supporting `KEY=VALUE`, `export KEY=VALUE`, single/double-quoted and multiline quoted values, inline `#` comments, empty values, duplicate key tracking, UTF-8 BOM, and CRLF line endings without executing shell expansions or storing raw values.
- Pure-stdlib static CI workflow extractor scanning `.github/workflows/*.yml` / `*.yaml` for `${{ secrets.KEY }}`, `${{ env.KEY }}`, `${{ vars.KEY }}`, `env:` mapping keys, and shell `$KEY` / `${KEY}` references.
- In-memory deterministic value type classifier (`empty`, `bool`, `int`, `float`, `url`, `email`, `path`, `placeholder`, `string`) and accidental secret-literal detector.
- Seven built-in diagnostic rules (`DDA001`–`DDA007`) covering missing keys, extra keys, type mismatches, duplicate keys, unresolved placeholders, CI workflow contract drift, and potential real secrets committed in `.env.example`.
- Deterministic `table`, schema-versioned `json` (`schema_version: "1.0"`), and GitHub Code Scanning `sarif` (`2.1.0`) formatters with `--strict`, `--ignore-key`, and `--base-dir` options.
- Aggressive zero-leak canary test suite across `table`, `json`, `sarif`, and `stderr`, Windows UTF-8 stream reconfiguration, and hardened SHA-pinned CI/OIDC release workflows.
