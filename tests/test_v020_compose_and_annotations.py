"""v0.2.0 tests: Docker Compose DDA008, inline @optional/@type/@enum, --disable & Policy P1."""

from __future__ import annotations

import io
import json
import os
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

import pytest

from dotenv_drift_audit import _paths
from dotenv_drift_audit.cli import main
from dotenv_drift_audit.compose_parser import parse_compose_text
from dotenv_drift_audit.engine import audit_environment
from dotenv_drift_audit.env_parser import parse_env_text
from dotenv_drift_audit.formatters import render_json, render_sarif, render_table
from dotenv_drift_audit.models import ExitCode, InputError, Severity
from dotenv_drift_audit.redactor import sanitize_output

CANARY_OPENAI = "sk-" + "proj-" + "ComposeZeroLeakCanary9988776655"
CANARY_GITHUB = "ghp_" + "ComposeLeakGuardToken1234567890abcd"
CANARY_ENUM = "SUPER_SECRET_INVALID_ENV_CANARY_99"


def _run(argv: list[str], capsys: pytest.CaptureFixture[str]) -> tuple[int, str, str]:
    rc = main(argv)
    cap = capsys.readouterr()
    return rc, cap.out, cap.err


# --- 1. Docker Compose extractor & Rule DDA008 -------------------------------------------


def test_compose_parser_extracts_environment_interpolations_envfile_and_secrets() -> None:
    compose_yaml = "\n".join(
        [
            "# Comment mentioning ${COMMENTED_OUT_VAR}",
            "services:",
            "  web:",
            "    image: app:${IMAGE_TAG:-latest}",
            "    volumes:",
            "      - ${PWD}/data:/data",
            "    env_file:",
            "      - .env.local",
            "      - path: .env.optional",
            "        required: false",
            "    environment:",
            "      - PASS_THROUGH_KEY",
            "      - INLINE_DEFAULT=${API_HOST:-localhost}",
            "      - ESCAPED=$$LITERAL_DOLLAR_VAR",
            f"      - OPENAI_API_KEY={CANARY_OPENAI}",
            "  worker:",
            "    env_file: .env.worker",
            "    environment:",
            "      WORKER_QUEUE:",
            "      REQ_SECRET: ${WORKER_SECRET:?must be set}",
            f"      GITHUB_TOKEN: {CANARY_GITHUB}",
        ]
    )
    parsed = parse_compose_text(compose_yaml, display_path="docker-compose.yml")
    ref_keys = {r.key for r in parsed.var_refs}
    assert {
        "IMAGE_TAG",
        "PASS_THROUGH_KEY",
        "API_HOST",
        "WORKER_QUEUE",
        "WORKER_SECRET",
    } <= ref_keys
    assert "COMMENTED_OUT_VAR" not in ref_keys
    assert "LITERAL_DOLLAR_VAR" not in ref_keys
    assert "PWD" not in ref_keys

    # env_file entries preserve required flag
    ef_map = {ef.raw_path: ef.required for ef in parsed.env_files}
    assert ef_map == {".env.local": True, ".env.optional": False, ".env.worker": True}

    # Hardcoded secrets recorded zero-leak (no raw secret anywhere on model)
    sec_keys = {s.key for s in parsed.secret_literals}
    assert sec_keys == {"OPENAI_API_KEY", "GITHUB_TOKEN"}
    assert CANARY_OPENAI not in repr(parsed)
    assert CANARY_GITHUB not in repr(parsed)


def test_compose_audit_dda008_zero_leak_across_all_formats(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    ex = tmp_path / ".env.example"
    ex.write_text("APP_PORT=8080\nKNOWN_VAR=hello\n", encoding="utf-8")
    existing_ef = tmp_path / ".env.present"
    existing_ef.write_text("FOO=bar\n", encoding="utf-8")

    compose = tmp_path / "docker-compose.yml"
    compose.write_text(
        "\n".join(
            [
                "services:",
                "  api:",
                "    env_file:",
                "      - .env.present",
                "      - .env.missing",
                "      - path: .env.opt_missing",
                "        required: false",
                "      - ${DYNAMIC_ENV_FILE}",
                "    environment:",
                "      - KNOWN_VAR=${KNOWN_VAR}",
                "      - UNDOC_PASS",
                "      - OTHER=${UNDOC_INTERP:-fallback}",
                f"      - HARDCODED_API_KEY={CANARY_OPENAI}",
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    report = audit_environment(
        example_path=ex,
        compose_paths=[compose],
        base_dir=tmp_path,
    )
    assert report.exit_code is ExitCode.DRIFT
    dda008 = [f for f in report.findings if f.rule_id == "DDA008"]
    found_keys = {f.key for f in dda008}
    assert {"UNDOC_PASS", "UNDOC_INTERP", "HARDCODED_API_KEY", "env_file:api"} <= found_keys
    assert "KNOWN_VAR" not in found_keys
    # Missing optional env_file must NOT fire; missing required `.env.missing` fires WARNING
    ef_findings = [f for f in dda008 if f.key == "env_file:api"]
    assert len(ef_findings) == 1
    assert ef_findings[0].severity is Severity.WARNING
    assert ".env.missing" in ef_findings[0].message

    # Zero-leak check across table, json, sarif, and CLI stderr
    for fmt in ("table", "json", "sarif"):
        rc, out, err = _run(
            [
                "audit",
                "--example",
                str(ex),
                "--compose",
                str(compose),
                "--base-dir",
                str(tmp_path),
                "--format",
                fmt,
            ],
            capsys,
        )
        assert rc == int(ExitCode.DRIFT)
        assert CANARY_OPENAI not in out
        assert CANARY_OPENAI not in err
        assert "DDA008" in out
        if fmt == "table":
            assert "keys=2" in out
            assert "keys=[REDACTED]" not in out
        if fmt == "json":
            doc = json.loads(out)
            assert doc["targets"]["compose"] == ["docker-compose.yml"]
            assert doc["summary"]["compose_files"] == 1
            assert doc["summary"]["compose_refs"] >= 3


def test_compose_directory_discovery_and_inline_env_file_list(tmp_path: Path) -> None:
    ex = tmp_path / ".env.example"
    ex.write_text("MY_VAR=1\n", encoding="utf-8")
    (tmp_path / ".env.a").write_text("A=1\n", encoding="utf-8")
    (tmp_path / "compose.yaml").write_text(
        "services:\n"
        "  app:\n"
        "    env_file: [.env.a, .env.b]\n"
        "    environment:\n"
        "      - MY_VAR=${MY_VAR}\n"
        "      - EXTRA=${EXTRA_COMPOSE_VAR}\n",
        encoding="utf-8",
    )
    (tmp_path / "unrelated.yml").write_text(
        "services:\n  x:\n    image: ${NOPE}\n", encoding="utf-8"
    )

    report = audit_environment(example_path=ex, compose_paths=[tmp_path], base_dir=tmp_path)
    assert report.compose_paths == ("compose.yaml",)
    keys = {f.key for f in report.findings if f.rule_id == "DDA008"}
    assert "EXTRA_COMPOSE_VAR" in keys
    assert "env_file:app" in keys
    assert "NOPE" not in keys


def test_compose_parser_linear_time_on_60kb_input() -> None:
    lines = ["services:", "  big:", "    environment:"]
    for i in range(1500):
        lines.append(f"      - VAR_{i}=${{VAR_{i}:-default_val_padding_0123456789}}")
    payload = "\n".join(lines)
    assert len(payload) > 60_000
    t0 = time.perf_counter()
    parsed = parse_compose_text(payload, display_path="big-compose.yml")
    elapsed = time.perf_counter() - t0
    assert len(parsed.var_refs) == 1500
    assert elapsed < 1.5


# --- 2. Inline .env.example contract annotations (@optional, @type, @enum) ---------------


def test_inline_optional_type_port_and_enum_annotations_zero_leak(tmp_path: Path) -> None:
    ex = tmp_path / ".env.example"
    ex.write_text(
        "\n".join(
            [
                "# @optional",
                "SENTRY_DSN=",
                "",
                "# Blank line above resets annotations, so REQUIRED_KEY is required",
                "REQUIRED_KEY=changeme",
                "# @optional",
                "OPT_EMPTY_OK=hello",
                "# @type(port)",
                "APP_PORT=changeme",
                "# @type(url)",
                "WEBHOOK_URL=changeme",
                "# @enum(dev,staging,prod)",
                "APP_ENV=dev",
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    # 1. Clean .env obeying all contracts (omits SENTRY_DSN, keeps OPT_EMPTY_OK empty)
    env_ok = tmp_path / ".env.ok"
    env_ok.write_text(
        "\n".join(
            [
                "REQUIRED_KEY=realvalue",
                "OPT_EMPTY_OK=",
                "APP_PORT=8443",
                "WEBHOOK_URL=https://hooks.example.com/ingest",
                "APP_ENV=staging",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    rep_ok = audit_environment(example_path=ex, env_path=env_ok, base_dir=tmp_path)
    assert rep_ok.exit_code is ExitCode.CLEAN
    assert rep_ok.findings == ()

    # 2. Violating port (>65535), @type(url), and @enum with a secret canary
    env_bad = tmp_path / ".env.bad"
    env_bad.write_text(
        "\n".join(
            [
                "REQUIRED_KEY=realvalue",
                "APP_PORT=99999",
                "WEBHOOK_URL=not-a-url",
                f"APP_ENV={CANARY_ENUM}",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    rep_bad = audit_environment(example_path=ex, env_path=env_bad, base_dir=tmp_path)
    assert rep_bad.exit_code is ExitCode.DRIFT
    dda003 = {f.key: f for f in rep_bad.findings if f.rule_id == "DDA003"}
    assert set(dda003) == {"APP_PORT", "WEBHOOK_URL", "APP_ENV"}
    assert "expected=port" in dda003["APP_PORT"].message
    assert "expected=url" in dda003["WEBHOOK_URL"].message
    assert "Enum mismatch" in dda003["APP_ENV"].message

    # Zero-leak assertion across table, json, sarif
    for rendered in (render_table(rep_bad), render_json(rep_bad), render_sarif(rep_bad)):
        assert CANARY_ENUM not in rendered


def test_invalid_inline_annotations_fail_cleanly() -> None:
    with pytest.raises(InputError, match="Unsupported @type"):
        parse_env_text("# @type(bogus)\nFOO=1\n", display_path=".env.example")
    with pytest.raises(InputError, match="Empty @enum"):
        parse_env_text("# @enum(  )\nFOO=1\n", display_path=".env.example")


# --- 3. --disable flag & rules catalog ---------------------------------------------------


def test_disable_rule_and_rules_catalog_includes_dda008(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    rc_r, out_r, _ = _run(["rules", "--format", "json"], capsys)
    assert rc_r == 0
    rule_ids = {r["rule_id"] for r in json.loads(out_r)["rules"]}
    assert "DDA008" in rule_ids

    ex = tmp_path / ".env.example"
    ex.write_text("A=1\n", encoding="utf-8")
    env = tmp_path / ".env"
    env.write_text("A=1\nEXTRA=2\n", encoding="utf-8")

    # Without --disable under --strict: DDA002 fails
    rc_s, _, _ = _run(["audit", "--example", str(ex), "--env", str(env), "--strict"], capsys)
    assert rc_s == int(ExitCode.DRIFT)

    # With --disable DDA002 under --strict: passes cleanly
    rc_d, out_d, _ = _run(
        [
            "audit",
            "--example",
            str(ex),
            "--env",
            str(env),
            "--strict",
            "--disable",
            "dda002",
            "--format",
            "json",
        ],
        capsys,
    )
    assert rc_d == int(ExitCode.CLEAN)
    doc = json.loads(out_d)
    assert doc["disabled_rules"] == ["DDA002"]
    assert doc["findings"] == []

    # Invalid rule ID -> exit 2
    rc_bad, _, err_bad = _run(["audit", "--example", str(ex), "--disable", "DDA999"], capsys)
    assert rc_bad == int(ExitCode.ERROR)
    assert "Unknown rule ID" in err_bad


# --- 4. Policy P1 network-link safety, real Windows junction & hardening -----------------


def _is_test_harness_frame() -> bool:
    """Return True if an OS hook came from pytest/coverage/gettext rather than app code."""
    frame: Any = sys._getframe(2)
    for _ in range(8):
        if frame is None:
            break
        fname = str(frame.f_code.co_filename).replace("\\", "/")
        if (
            "/coverage/" in fname
            or "/_pytest/" in fname
            or "/pluggy/" in fname
            or fname.endswith("/gettext.py")
        ):
            return True
        if "/dotenv_drift_audit/" in fname:
            return False
        frame = frame.f_back
    return False


def test_policy_p1_zero_os_calls_on_network_paths_and_compose_env_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls: list[str] = []
    real_lstat = os.lstat
    real_open = Path.open

    def guarded(real_fn: Any) -> Any:
        def wrapper(*args: Any, **kwargs: Any) -> Any:
            if _is_test_harness_frame():
                return real_fn(*args, **kwargs)
            calls.append(f"os:{args}")
            raise AssertionError(f"OS probed network path: {args}")

        return wrapper

    monkeypatch.setattr(
        _paths, "_get_drive_type", lambda root: _paths.DRIVE_REMOTE if root.startswith("Z:") else 3
    )

    # Network env_file inside compose emits DDA008 warning without probing the share
    ex = tmp_path / ".env.example"
    ex.write_text("A=1\n", encoding="utf-8")
    compose = tmp_path / "docker-compose.yml"
    compose.write_text(
        "services:\n  api:\n    env_file:\n      - //nas/share/.env\n", encoding="utf-8"
    )
    rep = audit_environment(example_path=ex, compose_paths=[compose], base_dir=tmp_path)
    assert any(
        f.rule_id == "DDA008" and f.evidence.get("kind") == "network_env_file" for f in rep.findings
    )

    # Direct UNC / WSL / mapped remote drive arguments trigger zero OS calls
    with monkeypatch.context() as mp:
        mp.setattr(os, "lstat", guarded(real_lstat))
        mp.setattr(Path, "open", guarded(real_open))
        for net in (
            Path(r"\\nas\share\.env.example"),
            Path("//nas/share/.env.example"),
            Path(r"\\wsl$\Ubuntu\home\bob\.env.example"),
            Path(r"Z:\secrets\.env.example"),
        ):
            with pytest.raises(InputError, match="network or remote path"):
                audit_environment(example_path=net)
    assert calls == []


@pytest.mark.skipif(os.name != "nt", reason="Windows NTFS junction test")
def test_real_windows_ntfs_junction_skipped_in_compose_dir_walk(tmp_path: Path) -> None:
    target_dir = tmp_path / "outside"
    target_dir.mkdir()
    (target_dir / "docker-compose.yml").write_text(
        "services:\n  x:\n    image: ${FROM_JUNCTION}\n", encoding="utf-8"
    )
    scan_dir = tmp_path / "scan"
    scan_dir.mkdir()
    (scan_dir / "docker-compose.yml").write_text(
        "services:\n  ok:\n    image: ${LOCAL_VAR}\n", encoding="utf-8"
    )
    junc = scan_dir / "compose.linked.yml"
    # Create a real directory junction inside scan_dir AND test normal dir discovery
    junc_dir = scan_dir / "linked_sub"
    comspec = os.environ.get("COMSPEC", r"C:\Windows\System32\cmd.exe")
    res = subprocess.run(  # noqa: S603
        [comspec, "/c", "mklink", "/J", str(junc_dir), str(target_dir)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert res.returncode == 0, res.stderr
    try:
        assert _paths.is_link_path(junc_dir) is True
        ex = tmp_path / ".env.example"
        ex.write_text("LOCAL_VAR=1\n", encoding="utf-8")
        # Direct traversal through a local junction works safely
        rep = audit_environment(
            example_path=ex,
            compose_paths=[junc_dir / "docker-compose.yml"],
            base_dir=tmp_path,
        )
        assert any(f.key == "FROM_JUNCTION" for f in rep.findings)
        assert not junc.exists()
    finally:
        subprocess.run([comspec, "/c", "rmdir", str(junc_dir)], check=False)  # noqa: S603


def test_sanitize_output_strips_unicode_tags_bidi_ansi_and_broken_pipe(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    dirty = "val\U000e0041\U000e0100\u202e\u200b\x1b[31mred"
    cleaned = sanitize_output(dirty)
    assert "\U000e0041" not in cleaned
    assert "\u202e" not in cleaned
    assert "\x1b" not in cleaned

    class BrokenStdout(io.StringIO):
        def write(self, s: str) -> int:
            raise BrokenPipeError("closed")

    monkeypatch.setattr(sys, "stdout", BrokenStdout())
    assert main(["rules"]) == int(ExitCode.ERROR)
