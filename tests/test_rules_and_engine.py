"""Tests for core audit engine and all diagnostic rules DDA001-DDA007."""

from __future__ import annotations

from pathlib import Path

import pytest

from dotenv_drift_audit.engine import audit_environment
from dotenv_drift_audit.models import ExitCode, InputError, Severity


def test_audit_clean_contract_passes(tmp_path: Path) -> None:
    example = tmp_path / "env.example"
    env = tmp_path / "env.local"
    wf = tmp_path / "ci.yml"

    example.write_text(
        "APP_PORT=8080\n"
        "DEBUG=false\n"
        "RATE_LIMIT=1.5\n"
        "API_URL=https://api.example.com\n"
        "ADMIN_EMAIL=ops@example.com\n"
        "CERT_PATH=/etc/certs/app.pem\n"
        "API_KEY=your_api_key_here\n",
        encoding="utf-8",
    )
    # RATE_LIMIT=2 tests int-to-float widening compatibility
    env.write_text(
        "APP_PORT=9000\n"
        "DEBUG=true\n"
        "RATE_LIMIT=2\n"
        "API_URL=https://prod.example.com\n"
        "ADMIN_EMAIL=admin@example.com\n"
        "CERT_PATH=/var/run/app.pem\n"
        "API_KEY=FAKE_EXAMPLE_SECRET_0000000000\n",
        encoding="utf-8",
    )
    wf.write_text(
        "name: CI\njobs:\n  test:\n    steps:\n"
        "      - env:\n          API_KEY: ${{ secrets.API_KEY }}\n"
        "        run: echo $APP_PORT\n",
        encoding="utf-8",
    )

    report = audit_environment(
        example_path=example,
        env_path=env,
        workflow_paths=[wf],
        base_dir=tmp_path,
    )
    assert report.exit_code is ExitCode.CLEAN
    assert report.status_label == "PASS"
    assert report.findings == ()
    assert report.example_path == "env.example"
    assert report.env_path == "env.local"
    assert report.workflow_paths == ("ci.yml",)
    assert report.workflow_ref_count == 2


def test_audit_triggers_all_seven_rules_dda001_through_dda007(tmp_path: Path) -> None:
    example = tmp_path / "env.example"
    env = tmp_path / "env.drifted"
    wf_dir = tmp_path / "workflows"
    wf_dir.mkdir()
    wf = wf_dir / "deploy.yml"

    example.write_text(
        "APP_PORT=8080\n"
        "DEBUG=false\n"
        "DATABASE_URL=postgresql://app:password@localhost:5432/appdb\n"
        "API_KEY=your_api_key_here\n"
        "EMPTY_ALLOWED=\n"
        "DUP_EX=1\n"
        "DUP_EX=2\n"
        "LEAKED_TOKEN=" + "ghp_" + "FAKE0000000000000000000000\n",
        encoding="utf-8",
    )
    env.write_text(
        "APP_PORT=not_an_int\n"
        "DEBUG=false\n"
        "API_KEY=CHANGEME\n"
        "EMPTY_ALLOWED=\n"
        "DUP_EX=2\n"
        "LEAKED_TOKEN=FAKE_EXAMPLE_SECRET_0000000000\n"
        "EXTRA_KEY=hello\n"
        "EXTRA_KEY=world\n",
        encoding="utf-8",
    )
    wf.write_text(
        "name: Deploy\njobs:\n  d:\n    steps:\n"
        "      - env:\n          CI_ONLY_SECRET: ${{ secrets.CI_ONLY_SECRET }}\n"
        "        run: echo $CI_ONLY_SECRET\n",
        encoding="utf-8",
    )

    report = audit_environment(
        example_path=example,
        env_path=env,
        workflow_paths=[wf_dir, wf],  # duplicate workflow path should deduplicate cleanly
        base_dir=tmp_path,
    )
    rule_ids = {f.rule_id for f in report.findings}
    assert rule_ids == {
        "DDA001",
        "DDA002",
        "DDA003",
        "DDA004",
        "DDA005",
        "DDA006",
        "DDA007",
    }
    assert report.exit_code is ExitCode.DRIFT
    assert report.status_label == "FAIL"
    assert len(report.workflow_paths) == 1

    # Check DDA006 prioritized 'secrets' as primary source even though mapping & shell also matched
    dda006 = [f for f in report.findings if f.rule_id == "DDA006"]
    assert len(dda006) == 1
    assert dda006[0].key == "CI_ONLY_SECRET"
    assert dda006[0].evidence["source"] == "secrets"

    # Check DDA003 details without leaking raw value
    dda003 = [f for f in report.findings if f.rule_id == "DDA003"]
    assert len(dda003) == 1
    assert dda003[0].evidence["expected_type"] == "int"
    assert dda003[0].evidence["actual_type"] == "string"
    assert "not_an_int" not in dda003[0].message

    # Check DDA005 covers both empty and unresolved placeholder
    dda005_keys = {f.key for f in report.findings if f.rule_id == "DDA005"}
    assert dda005_keys == {"API_KEY", "EMPTY_ALLOWED"}


def test_audit_ignore_key_strict_and_example_only_mode(tmp_path: Path) -> None:
    example = tmp_path / "env.example"
    env = tmp_path / "env.warn"
    example.write_text("APP_ENV=dev\n", encoding="utf-8")
    env.write_text("APP_ENV=prod\nEXTRA_FLAG=true\n", encoding="utf-8")

    # Warnings only: exit 0 without --strict, exit 1 with --strict
    normal = audit_environment(example_path=example, env_path=env, base_dir=tmp_path)
    assert normal.warning_count == 1
    assert normal.error_count == 0
    assert normal.exit_code is ExitCode.CLEAN
    assert normal.status_label == "WARN"

    strict_rep = audit_environment(
        example_path=example, env_path=env, strict=True, base_dir=tmp_path
    )
    assert strict_rep.exit_code is ExitCode.DRIFT
    assert strict_rep.status_label == "FAIL"

    # Ignoring EXTRA_FLAG makes audit completely clean
    ignored_rep = audit_environment(
        example_path=example,
        env_path=env,
        strict=True,
        ignore_keys=["EXTRA_FLAG", "  "],
        base_dir=tmp_path,
    )
    assert ignored_rep.exit_code is ExitCode.CLEAN
    assert ignored_rep.ignored_keys == ("EXTRA_FLAG",)

    # Example-only mode (CI mode without local .env)
    ex_only = audit_environment(example_path=Path("env.example"), base_dir=tmp_path)
    assert ex_only.env_path is None
    assert ex_only.env_key_count == 0
    assert ex_only.exit_code is ExitCode.CLEAN

    # Invalid base_dir raises InputError
    with pytest.raises(InputError, match="Base directory not found"):
        audit_environment(example_path=example, base_dir=tmp_path / "missing_dir")


def test_audit_severity_sorting_is_deterministic(tmp_path: Path) -> None:
    example = tmp_path / "env.example"
    env = tmp_path / "env.local"
    example.write_text("Z_KEY=1\nA_KEY=2\n", encoding="utf-8")
    env.write_text("EXTRA_B=1\nEXTRA_A=2\n", encoding="utf-8")

    report = audit_environment(example_path=example, env_path=env, base_dir=tmp_path)
    severities = [f.severity for f in report.findings]
    assert severities == [Severity.ERROR, Severity.ERROR, Severity.WARNING, Severity.WARNING]
    assert [f.key for f in report.findings[:2]] == ["A_KEY", "Z_KEY"]
