# Changelog

All notable changes to `dotenv-drift-audit` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.2.0] - 2026-12-31

### Added
- Pure-stdlib indentation-aware Docker Compose static extractor (`--compose FILE_OR_DIR`, zero PyYAML runtime dependency; supports flow/block mappings, anchors/`x-` merge keys, block scalars, and JSON Compose files) and new rule `DDA008` (`compose-drift`): flags undocumented `${VAR}` interpolations and pass-through `environment` keys (`ERROR`), hardcoded plaintext secrets inside compose `environment:` (`ERROR`, zero-leak), and missing required `env_file` paths (`WARNING`).
- Inline `.env.example` contract annotations (`# @optional`, `# @type(int|float|bool|url|email|port|path|string)`, `# @enum(a,b,c)` — must start the comment line directly above the key) with zero-leak port (`1..65535`) and enum validation under `DDA003` and optional suppression of `DDA001`/`DDA005`.
- Repeatable `--disable RULE_ID` CLI flag to suppress specific rules cleanly.

### Security & Hardening
- Policy P1 network-safe path resolution (`_paths.py`): blocks UNC (`\\server\share`), `\\wsl$\`, NT `GLOBALROOT`/MUP prefixes, mapped Windows remote drives (`GetDriveTypeW == 4`), and skips symlinks/NTFS junctions during directory collection with zero OS probes on network shares.
- Bounded 5 MiB reads across `.env`, workflow, and compose files; linear-time secret redaction and invisible Unicode Tag / Bidi / ANSI output sanitization (`sanitize_output`); silent exit `2` on closed pipes (`BrokenPipeError`).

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
