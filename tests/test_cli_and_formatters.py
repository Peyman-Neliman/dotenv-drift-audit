"""Tests for CLI subcommands, exit codes, and table/JSON/SARIF formatters."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from dotenv_drift_audit import __version__
from dotenv_drift_audit.cli import main
from dotenv_drift_audit.formatters import render_sarif, render_table
from dotenv_drift_audit.models import AuditReport, ExitCode, Finding, Severity

REPO_ROOT = Path(__file__).resolve().parents[1]


def test_cli_version_rules_and_usage(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["--version"]) == 0
    assert __version__ in capsys.readouterr().out

    assert main(["version"]) == 0
    assert capsys.readouterr().out.strip() == f"dotenv-drift-audit {__version__}"

    assert main([]) == int(ExitCode.ERROR)
    assert "usage:" in capsys.readouterr().out.lower()

    assert main(["audit"]) == int(ExitCode.ERROR)
    assert capsys.readouterr().err

    assert main(["rules"]) == 0
    rules_out = capsys.readouterr().out
    for code in ("DDA001", "DDA002", "DDA003", "DDA004", "DDA005", "DDA006", "DDA007", "DDA008"):
        assert code in rules_out

    assert main(["rules", "--format", "json"]) == 0
    rules_json = json.loads(capsys.readouterr().out)
    assert rules_json["schema_version"] == "1.0"
    assert len(rules_json["rules"]) == 8


def test_cli_audit_on_synthetic_examples_all_formats(capsys: pytest.CaptureFixture[str]) -> None:
    # 1. Clean example passes (exit 0)
    rc_clean = main(
        [
            "audit",
            "--example",
            "examples/env.example",
            "--env",
            "examples/env.clean",
            "--base-dir",
            str(REPO_ROOT),
        ]
    )
    assert rc_clean == int(ExitCode.CLEAN)
    out_clean = capsys.readouterr().out
    assert "PASS:" in out_clean

    # 2. Drifted + workflow fails (exit 1) in table, json, and sarif
    common_args = [
        "audit",
        "--example",
        "examples/env.example",
        "--env",
        "examples/env.drifted",
        "--workflow",
        "examples/ci_sample.yml",
        "--base-dir",
        str(REPO_ROOT),
    ]

    assert main([*common_args, "--format", "table"]) == int(ExitCode.DRIFT)
    table_out = capsys.readouterr().out
    assert "FAIL:" in table_out
    assert "DDA001" in table_out
    assert "DDA003" in table_out
    assert "DDA006" in table_out

    assert main([*common_args, "--format", "json"]) == int(ExitCode.DRIFT)
    payload = json.loads(capsys.readouterr().out)
    assert payload["schema_version"] == "1.0"
    assert payload["tool"] == "dotenv-drift-audit"
    assert payload["status"] == "FAIL"
    assert payload["exit_code"] == 1
    assert payload["summary"]["errors"] == 3
    assert payload["summary"]["warnings"] == 3

    assert main([*common_args, "--format", "sarif"]) == int(ExitCode.DRIFT)
    sarif = json.loads(capsys.readouterr().out)
    assert sarif["version"] == "2.1.0"
    assert sarif["$schema"].endswith("sarif-2.1.0.json")
    run = sarif["runs"][0]
    assert run["tool"]["driver"]["name"] == "dotenv-drift-audit"
    assert len(run["tool"]["driver"]["rules"]) == 8
    assert len(run["results"]) == 6
    assert {r["level"] for r in run["results"]} == {"error", "warning"}


def test_cli_strict_ignore_and_operational_errors(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    ex = tmp_path / "env.example"
    env = tmp_path / "env.local"
    ex.write_text("APP_ENV=dev\n", encoding="utf-8")
    env.write_text("APP_ENV=prod\nEXTRA_ONLY=1\n", encoding="utf-8")

    # Warning-only returns 0 normally
    assert main(["audit", "--example", str(ex), "--env", str(env)]) == int(ExitCode.CLEAN)
    assert "WARN:" in capsys.readouterr().out

    # Warning-only returns 1 under --strict
    assert main(["audit", "--example", str(ex), "--env", str(env), "--strict"]) == int(
        ExitCode.DRIFT
    )
    assert "FAIL (strict):" in capsys.readouterr().out

    # Ignoring the extra key returns 0 even under --strict
    assert main(
        [
            "audit",
            "--example",
            str(ex),
            "--env",
            str(env),
            "--strict",
            "--ignore-key",
            "EXTRA_ONLY",
        ]
    ) == int(ExitCode.CLEAN)
    assert "PASS:" in capsys.readouterr().out

    # Missing file returns exit 2 with redacted ERROR on stderr
    assert main(["audit", "--example", str(tmp_path / "missing.example")]) == int(ExitCode.ERROR)
    err = capsys.readouterr().err
    assert "ERROR:" in err


def test_render_info_finding_sarif_note_and_example_only_table() -> None:
    report = AuditReport(
        tool_version=__version__,
        example_path=".env.example",
        env_path=None,
        workflow_paths=(),
        strict=False,
        ignored_keys=(),
        example_key_count=1,
        env_key_count=0,
        workflow_ref_count=0,
        findings=(
            Finding(
                rule_id="DDA004",
                severity=Severity.INFO,
                path=".env.example",
                line=2,
                key="SAMPLE_KEY",
                message="Informational note.",
                remediation="No action needed.",
            ),
        ),
    )
    assert report.info_count == 1
    sarif = json.loads(render_sarif(report))
    assert sarif["runs"][0]["results"][0]["level"] == "note"
    table = render_table(report)
    assert "env=<none>" in table
    assert "INFO" in table


def test_utf16_env_and_workflow_files_get_an_actionable_error(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    example = tmp_path / ".env.example"
    example.write_text("API_URL=https://example.com\n", encoding="utf-8")
    env16 = tmp_path / ".env"
    env16.write_bytes(b"\xff\xfe" + "API_URL=https://example.com\n".encode("utf-16-le"))
    assert main(["audit", "--example", str(example), "--env", str(env16)]) == int(ExitCode.ERROR)
    assert "File is not valid UTF-8 (it is UTF-16" in capsys.readouterr().err

    wf16 = tmp_path / "ci.yml"
    wf16.write_bytes(b"\xff\xfe" + "on: push\n".encode("utf-16-le"))
    assert main(["audit", "--example", str(example), "--workflow", str(wf16)]) == int(
        ExitCode.ERROR
    )
    assert "Workflow file is not valid UTF-8 (it is UTF-16" in capsys.readouterr().err
