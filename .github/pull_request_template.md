## Summary

- What does this PR change and why?

## Quality & Safety Checklist

- [ ] Zero runtime dependencies preserved (stdlib-only)
- [ ] Zero-leak guarantee preserved (raw `.env`/`.env.example` values never stored or emitted in `table`, `json`, `sarif`, or `stderr`)
- [ ] Zero filesystem writes and zero shell execution preserved
- [ ] `ruff check src tests` and `ruff format --check src tests` pass
- [ ] `mypy --strict src tests` passes
- [ ] `pytest --cov=src/dotenv_drift_audit --cov-fail-under=90` passes offline (including canary non-leak tests)
