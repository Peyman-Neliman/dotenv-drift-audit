"""Aggressive zero-leak canary and redaction tests across all outputs and stderr."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from dotenv_drift_audit.cli import main
from dotenv_drift_audit.engine import audit_environment
from dotenv_drift_audit.formatters import render_json, render_sarif, render_table
from dotenv_drift_audit.models import ExitCode
from dotenv_drift_audit.redactor import REDACTED, redact_path, redact_text


def test_canary_secrets_never_leak_in_table_json_sarif_or_stderr(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    canary_env_secret = "CANARY_SECRET_DO_NOT_LEAK_99"
    canary_example_secret = "CANARY_EXAMPLE_SECRET_DO_NOT_LEAK_88"
    canary_gh_token = "ghp_" + "CANARY0000000000000000000000"
    canary_stripe = "sk_live_" + "CANARY00000000000000000000"
    canary_db_pass = "CANARY_DB_PASS_DO_NOT_LEAK_77"
    canary_pem_body = "CANARY_PEM_BODY_DO_NOT_LEAK_66"
    canary_placeholder = "your_CANARY_PLACEHOLDER_DO_NOT_LEAK_55"
    canary_extra = "CANARY_EXTRA_VALUE_DO_NOT_LEAK_44"

    all_canaries = (
        canary_env_secret,
        canary_example_secret,
        canary_gh_token,
        canary_stripe,
        canary_db_pass,
        canary_pem_body,
        canary_placeholder,
        canary_extra,
    )

    pem_header = "-----BEGIN " + "RSA PRIVATE KEY-----"
    pem_footer = "-----END " + "RSA PRIVATE KEY-----"

    example_file = tmp_path / "env.example"
    env_file = tmp_path / "env.active"
    wf_file = tmp_path / "deploy.yml"

    example_file.write_text(
        "APP_PORT=8080\n"
        f"LEAKED_API_SECRET={canary_example_secret}\n"
        f"LEAKED_GH_TOKEN={canary_gh_token}\n"
        f"LEAKED_STRIPE_KEY={canary_stripe}\n"
        f"DATABASE_URL=postgresql://app:{canary_db_pass}@db.example.com:5432/app\n"
        f'LEAKED_PEM="{pem_header}\\n{canary_pem_body}\\n{pem_footer}"\n'
        "PLACEHOLDER_KEY=your_api_key_here\n"
        "REQUIRED_MISSING_KEY=https://example.com\n",
        encoding="utf-8",
    )
    env_file.write_text(
        f"APP_PORT={canary_env_secret}\n"
        f"LEAKED_API_SECRET={canary_env_secret}\n"
        f"LEAKED_GH_TOKEN={canary_gh_token}\n"
        f"LEAKED_STRIPE_KEY={canary_stripe}\n"
        f"DATABASE_URL=postgresql://app:{canary_db_pass}@db.example.com:5432/app\n"
        f'LEAKED_PEM="{pem_header}\\n{canary_pem_body}\\n{pem_footer}"\n'
        f"PLACEHOLDER_KEY={canary_placeholder}\n"
        f"UNDOCUMENTED_SECRET={canary_extra}\n"
        f"UNDOCUMENTED_SECRET={canary_extra}\n",
        encoding="utf-8",
    )
    wf_file.write_text(
        "name: Release\njobs:\n  r:\n    steps:\n"
        "      - env:\n          CI_DRIFT_KEY: ${{ secrets.CI_DRIFT_KEY }}\n"
        "        run: echo ok\n",
        encoding="utf-8",
    )

    report = audit_environment(
        example_path=example_file,
        env_path=env_file,
        workflow_paths=[wf_file],
        base_dir=tmp_path,
    )

    # Confirm all expected findings fired (including DDA003, DDA005, DDA007)
    found_rules = {f.rule_id for f in report.findings}
    assert {"DDA001", "DDA002", "DDA003", "DDA004", "DDA005", "DDA006", "DDA007"} <= found_rules

    table_out = render_table(report)
    json_out = render_json(report)
    sarif_out = render_sarif(report)

    assert REDACTED in table_out
    assert REDACTED in json_out
    assert REDACTED in sarif_out

    for artifact in (table_out, json_out, sarif_out, repr(report)):
        for canary in all_canaries:
            assert canary not in artifact, f"Canary leaked: {canary}"
            assert canary[:14] not in artifact, f"Canary prefix leaked: {canary[:14]}"

    # End-to-end CLI check across all formats (stdout + stderr)
    for fmt in ("table", "json", "sarif"):
        rc = main(
            [
                "audit",
                "--example",
                str(example_file),
                "--env",
                str(env_file),
                "--workflow",
                str(wf_file),
                "--format",
                fmt,
                "--base-dir",
                str(tmp_path),
            ]
        )
        assert rc == int(ExitCode.DRIFT)
        captured = capsys.readouterr()
        combined = captured.out + captured.err
        for canary in all_canaries:
            assert canary not in combined
        if fmt == "json":
            assert json.loads(captured.out)["schema_version"] == "1.0"
        elif fmt == "sarif":
            assert json.loads(captured.out)["version"] == "2.1.0"


def test_canary_never_leaks_on_malformed_env_stderr(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    canary = "CANARY_MALFORMED_SECRET_DO_NOT_LEAK_33"
    bad_env = tmp_path / "broken.env"
    bad_env.write_text(f"MALFORMED_LINE_{canary}\n", encoding="utf-8")

    rc = main(["audit", "--example", str(bad_env)])
    assert rc == int(ExitCode.ERROR)
    captured = capsys.readouterr()
    assert canary not in captured.out
    assert canary not in captured.err
    assert "ERROR:" in captured.err


def test_redactor_scrubs_home_paths_and_secret_patterns() -> None:
    assert redact_path("") == ""
    assert redact_text("") == ""

    assert redact_path(r"C:\Users\AliceDev\repo\.env") == r"~\repo\.env"
    assert redact_path("C:/Users/AliceDev/repo/.env") == "~/repo/.env"
    assert redact_path("/home/alicedev/repo/.env") == "~/repo/.env"
    assert redact_path("/Users/alicedev/repo/.env") == "~/repo/.env"

    fake_gh_inline = "ghp_" + "CANARY0000000000000000000000"
    dirty = (
        "Failed reading C:\\Users\\AliceDev\\.env with "
        "Bearer CANARY_BEARER_DO_NOT_LEAK_11 and "
        '{"api_key": "CANARY_JSON_DO_NOT_LEAK_22"} and '
        "postgres://u:CANARY_URL_DO_NOT_LEAK_33@host/db and "
        f"{fake_gh_inline} and "
        "API_TOKEN=CANARY_KV_DO_NOT_LEAK_44"
    )
    clean = redact_text(dirty)
    for leaked in (
        "AliceDev",
        "CANARY_BEARER_DO_NOT_LEAK_11",
        "CANARY_JSON_DO_NOT_LEAK_22",
        "CANARY_URL_DO_NOT_LEAK_33",
        fake_gh_inline,
        "CANARY_KV_DO_NOT_LEAK_44",
    ):
        assert leaked not in clean
    assert REDACTED in clean
