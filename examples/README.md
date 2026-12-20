# Synthetic Examples for `dotenv-drift-audit`

All files in this directory are **100% synthetic** and contain zero real credentials.
Filenames intentionally avoid the `.env` prefix so standard `.gitignore` rules do not ignore example fixtures.

## Files

- [`env.example`](env.example) — Reference environment variable contract with typed hints (`int`, `bool`, `url`, `email`) and a safe secret placeholder (`your_api_key_here`).
- [`env.clean`](env.clean) — Clean environment file matching `env.example` with synthetic non-placeholder values (`exit 0`).
- [`env.drifted`](env.drifted) — Intentionally drifted file demonstrating `DDA001` (missing `DATABASE_URL`), `DDA002` (extra `LEGACY_DEBUG_FLAG`), `DDA003` (`APP_PORT` type mismatch), `DDA004` (duplicate `LOG_LEVEL`), and `DDA005` (unresolved `API_KEY` placeholder).
- [`ci_sample.yml`](ci_sample.yml) — Synthetic GitHub Actions workflow referencing `DEPLOY_TOKEN` via `${{ secrets.DEPLOY_TOKEN }}`, demonstrating `DDA006` (undocumented CI contract drift).

## Try Them Locally

```powershell
# 1. Clean audit (exit 0)
dotenv-drift-audit audit --example examples/env.example --env examples/env.clean --base-dir .

# 2. Full drift + CI workflow audit (exit 1, zero raw values exposed)
dotenv-drift-audit audit --example examples/env.example --env examples/env.drifted --workflow examples/ci_sample.yml --base-dir .

# 3. Emit SARIF 2.1.0 for GitHub Code Scanning
dotenv-drift-audit audit --example examples/env.example --env examples/env.drifted --workflow examples/ci_sample.yml --format sarif --base-dir .
```
