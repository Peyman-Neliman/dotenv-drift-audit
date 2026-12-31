"""Regression tests for the Wave 6 pre-push audit (compose layouts, secrets, hardening)."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from dotenv_drift_audit import _paths, cli
from dotenv_drift_audit.cli import main
from dotenv_drift_audit.compose_parser import parse_compose_text
from dotenv_drift_audit.engine import audit_environment
from dotenv_drift_audit.env_parser import parse_env_text
from dotenv_drift_audit.models import ExitCode, InputError, ParsedComposeFile
from dotenv_drift_audit.redactor import redact_text
from dotenv_drift_audit.workflow_parser import parse_workflow_text

SRC = Path(__file__).resolve().parents[1] / "src"
SECRET = "ghp_" + "Wave6AuditCanaryToken1234567890ab"


def _run(argv: list[str], capsys: pytest.CaptureFixture[str]) -> tuple[int, str, str]:
    rc = main(argv)
    cap = capsys.readouterr()
    return rc, cap.out, cap.err


def _facts(parsed: ParsedComposeFile) -> tuple[set[str], set[str], set[tuple[str, bool]]]:
    return (
        {r.key for r in parsed.var_refs if r.source == "compose_env_passthrough"},
        {s.key for s in parsed.secret_literals},
        {(e.raw_path, e.required) for e in parsed.env_files},
    )


# --- Compose layouts that used to be skipped silently ------------------------------------

LAYOUTS = {
    "list at the indentation of its key": """\
services:
  web:
    environment:
    - HOST_VAR
    - TOK=@S@
    env_file:
    - .env.x
""",
    "service anchor": """\
services:
  web: &web
    environment: {HOST_VAR: , TOK: @S@}
    env_file: [
      .env.x
    ]
""",
    "block anchor and value on the next line": """\
services:
  web:
    environment: &env
      HOST_VAR:
      TOK:
        @S@
    env_file: &files
      - path: .env.x
""",
    "quoted keys": """\
services:
  "web":
    'environment':
      "HOST_VAR": null
      "TOK": "@S@"
    "env_file": ".env.x"  # note
""",
    "indented document, CRLF, comments": (
        "  services:\r\n    web:\r\n# note\r\n      environment:\r\n        - HOST_VAR\r\n"
        "        - TOK=@S@\r\n\r\n      env_file:\r\n        - .env.x\r\n"
    ),
    "shared x- block": """\
x-env: &shared
  HOST_VAR:
  TOK: @S@
x-app: &app
  env_file: .env.x
services:
  web:
    <<: *app
    environment:
      <<: *shared
      LOCAL: "1"
""",
    "JSON document": (
        '{"services": {"web": {"environment": ["HOST_VAR", "TOK=@S@"],\n'
        ' "env_file": [".env.x"]}}}\n'
    ),
}


@pytest.mark.parametrize("name", LAYOUTS)
def test_every_compose_layout_yields_the_same_findings(name: str) -> None:
    parsed = parse_compose_text(LAYOUTS[name].replace("@S@", SECRET), "docker-compose.yml")
    assert _facts(parsed) == ({"HOST_VAR"}, {"TOK"}, {(".env.x", True)})
    assert {s.service for s in parsed.secret_literals} == {"web"}
    assert SECRET not in repr(parsed)


def test_hardcoded_secret_in_yaml_dump_style_fails_the_audit(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    (tmp_path / ".env.example").write_text("A=1\n", encoding="utf-8")
    compose = tmp_path / "docker-compose.yml"
    compose.write_text(
        f"services:\n  web:\n    environment:\n    - GITHUB_TOKEN={SECRET}\n", encoding="utf-8"
    )
    argv = ["audit", "--example", str(tmp_path / ".env.example"), "--compose", str(compose)]
    for fmt in ("table", "json", "sarif"):
        rc, out, err = _run([*argv, "--format", fmt], capsys)
        assert rc == int(ExitCode.DRIFT)
        assert "GITHUB_TOKEN" in out and SECRET not in out + err


def test_env_file_map_items_keep_path_and_required_in_any_order() -> None:
    text = """\
services:
  web:
    env_file:
      - required: false
        path: .env.a
      - {path: .env.b, required: false}
      - path: .env.c
"""
    assert _facts(parse_compose_text(text, "c.yml"))[2] == {
        (".env.a", False),
        (".env.b", False),
        (".env.c", True),
    }


@pytest.mark.parametrize(
    ("value", "flagged"),
    [
        (
            "|\n        -----BEGIN " + "RSA PRIVATE KEY-----\n        MIIEpAIBAAKCAQEA7bq2\n",
            True,
        ),
        (
            ">-\n        -----BEGIN " + "PRIVATE KEY-----\n        MIIEpAIBAAKCAQEA7bq2\n",
            True,
        ),
        ("${API_TOKEN:-@S@}", True),
        ("${API_TOKEN:-${FALLBACK:-@S@}}", True),
        ("https://${USER_NAME}:xK9mQ2vL7pR4tW8z@example.com/", True),
        ("${API_TOKEN:?API_TOKEN must be set in .env, see README}", False),
        ("postgres://app:${DB_PASS}@db/app", False),
        ("${API_TOKEN}-${REGION}-longsuffix0123456789", False),
    ],
)
def test_secrets_in_block_scalars_and_defaults(value: str, flagged: bool) -> None:
    text = f"services:\n  web:\n    environment:\n      API_TOKEN: {value}\n".replace("@S@", SECRET)
    parsed = parse_compose_text(text, "c.yml")
    assert _facts(parsed)[1] == ({"API_TOKEN"} if flagged else set())
    assert SECRET not in repr(parsed) and "MIIEpAIB" not in repr(parsed)


def test_interpolation_finds_nested_names_and_ignores_comments() -> None:
    text = "services:\n  web:\n    image: ${A1:-${B1:-$C1}} # ${NO}\n    x: it's ${D1} # ${NO}\n"
    parsed = parse_compose_text(text, "c.yml")
    assert [(r.key, r.line, r.service) for r in parsed.var_refs] == [
        ("A1", 3, "web"),
        ("B1", 3, "web"),
        ("C1", 3, "web"),
        ("D1", 4, "web"),
    ]
    workflow = parse_workflow_text("run: echo ${A1:-${B1}}\n", "ci.yml")
    assert {r.key for r in workflow.references} == {"A1", "B1"}


def test_broken_yaml_never_hides_later_services() -> None:
    for broken in ("{a: 'x''", '"open', "[a, b", "{a: [}", "&a", "*missing"):
        text = f"x-a: {broken}\nservices:\n  web:\n    environment:\n    - TOK={SECRET}\n"
        assert _facts(parse_compose_text(text, "c.yml"))[1] == {"TOK"}, broken
    with pytest.raises(InputError, match=r"nests deeper than 64 levels at c\.yml:1"):
        parse_compose_text("- " * 1000, "c.yml")


# --- Annotations, locations, inaccessible paths ------------------------------------------


def test_prose_that_mentions_an_annotation_does_not_exempt_the_next_key(tmp_path: Path) -> None:
    example, env = tmp_path / ".env.example", tmp_path / ".env"
    example.write_text(
        "# Keys marked @optional may be omitted.\nDATABASE_URL=x\n## @optional @type(int)\nN=1\n",
        encoding="utf-8",
    )
    env.write_text("\n", encoding="utf-8")
    report = audit_environment(example, env)
    assert [(f.rule_id, f.key) for f in report.findings] == [("DDA001", "DATABASE_URL")]


def test_file_names_with_secret_words_keep_their_line_number(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    (tmp_path / "auth.env").write_text("A=1\n", encoding="utf-8")
    (tmp_path / "keycloak.yml").write_text("services:\n  a:\n    image: ${NEW}\n", encoding="utf-8")
    argv = ["audit", "--base-dir", str(tmp_path), "--example", "auth.env"]
    rc, out, _ = _run([*argv, "--compose", "keycloak.yml"], capsys)
    assert rc == int(ExitCode.DRIFT) and "keycloak.yml:3 " in out
    (tmp_path / "auth.env").write_text("A=1\noops\n", encoding="utf-8")
    rc, _, err = _run(argv, capsys)
    assert rc == int(ExitCode.ERROR) and "auth.env:2" in err
    assert redact_text("password:12345") == "password:[REDACTED]"


def test_inaccessible_paths_are_reported_not_raised(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    example = tmp_path / ".env.example"
    example.write_text("A=1\n", encoding="utf-8")
    compose = tmp_path / "compose.yml"
    compose.write_text("services:\n  a:\n    env_file: locked/.env\n", encoding="utf-8")
    real_exists = Path.exists

    def exists(self: Path) -> bool:
        if "locked" in str(self):
            raise PermissionError(13, "Permission denied")
        return real_exists(self)

    monkeypatch.setattr(Path, "exists", exists)
    argv = ["audit", "--example", str(example)]
    rc, out, _ = _run([*argv, "--compose", str(compose)], capsys)
    assert rc == int(ExitCode.CLEAN) and "env_file not accessible: locked/.env" in out
    for extra in (["--env", "locked"], ["--compose", "locked"], ["--workflow", "locked"]):
        rc, _, err = _run([*argv, *extra], capsys)
        assert rc == int(ExitCode.ERROR), extra
        assert "Unable to access" in err and "Permission denied" in err


def test_unexpected_errors_exit_2_with_a_redacted_line(
    capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    def boom(**_kwargs: object) -> None:
        raise RuntimeError("bad state in C:\\Users\\bob\\x")

    monkeypatch.setattr(cli, "audit_environment", boom)
    rc, out, err = _run(["audit", "--example", "x"], capsys)
    assert (rc, out) == (int(ExitCode.ERROR), "")
    assert err.startswith("ERROR: internal error (RuntimeError)") and "bob" not in err


def test_nt_namespace_spellings_of_a_share_are_never_probed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    share = r"\\?\GLOBALROOT\Device\Mup\nas\share\.env"
    assert _paths.is_network_path(share)
    assert _paths.is_network_path(r"\??\GLOBALROOT\??\UNC\nas\share\.env")
    local = r"\\?\Volume{0f1e2d3c}\cfg\.env"
    assert not _paths.is_network_path(local) and _paths._strip_win_device_prefix(local) == local

    (tmp_path / ".env.example").write_text("A=1\n", encoding="utf-8")
    compose = tmp_path / "compose.yml"
    compose.write_text(f"services:\n  a:\n    env_file: '{share}'\n", encoding="utf-8")
    probed: list[str] = []
    real_lstat = os.lstat

    def spy(path: Any, *args: Any, **kwargs: Any) -> os.stat_result:
        probed.append(str(path))
        return real_lstat(path, *args, **kwargs)

    monkeypatch.setattr(os, "lstat", spy)
    report = audit_environment(tmp_path / ".env.example", compose_paths=[compose])
    assert [f.evidence["kind"] for f in report.findings] == ["network_env_file"]
    assert not [p for p in probed if "GLOBALROOT" in p]


@pytest.mark.parametrize(
    "template",
    [
        "credentials: password = %s",
        "credentials: password: %s",
        "credentials: {password: %s}",
        "key: password=%s",
        "api_key: 'x' = %s",
        "{'password': '%s'}",
        r"{\"password\": \"%s\"}",
        r'{"password": "a\"%s"}',
        "password => '%s'",
        'password := "%s"',
        r"password = 'it\'s %s'",
        'password="%s',
        "token = %sKey==",
        "Cookie: theme=dark; sessionid=%s",
        "redis://:%s@cache:6379",
        "postgres://app:P@%s@db/x",
    ],
)
def test_secrets_written_as_assignments_are_redacted(template: str) -> None:
    assert "hunter2Pw" not in redact_text(template % "hunter2Pw")


def test_ordinary_text_is_not_redacted() -> None:
    for text in (
        "Cannot read 'tokenizer.gguf': Permission denied",
        "unknown field 'token': expected a number",
        "see https://example.com/a?mail=bob@example.com",
        "key: 3 of 5, keys = [1, 2]",
    ):
        assert redact_text(text) == text


# --- Hostile input stays linear ----------------------------------------------------------

ENV = "services:\n  a:\n    environment:\n      JWT_SECRET: "


@pytest.mark.parametrize(
    ("scan", "text"),
    [
        (lambda t: parse_compose_text(t, "c"), ENV + "${A:" * 15_000),
        (lambda t: parse_compose_text(t, "c"), ENV + "-eyJ" * 15_000),
        (lambda t: parse_compose_text(t, "c"), "a: b" + " " * 60_000 + "x"),
        (lambda t: parse_workflow_text(t, "w"), "run: " + "${AB:" * 12_000),
        (lambda t: parse_workflow_text(t, "w"), "run: " + "${{" * 20_000),
        (lambda t: parse_env_text(t, "e"), "# @enum(" + " " * 60_000 + "x\nA=1\n"),
        (lambda t: parse_env_text(t, "e"), "# " + "@enum(" * 10_000 + "\nA=1\n"),
        (redact_text, "key." * 15_000),
        (redact_text, "a" * 60_000),
        (redact_text, "a://b:" * 10_000),
        (redact_text, "a://b:c@" * 7_500),
        (redact_text, 'key="\\' * 10_000),
        (redact_text, "key = " * 10_000),
        (redact_text, "key:((" * 10_000),
        (redact_text, "\\" * 60_000),
    ],
)
def test_hostile_60kb_lines_are_linear(scan: Callable[[str], object], text: str) -> None:
    start = time.perf_counter()
    scan(text)
    assert time.perf_counter() - start < 1.0


def test_shared_nodes_are_scanned_once() -> None:
    rows = "".join(f"  s{i}:\n    environment: *e\n" for i in range(900))
    text = "x-e: &e\n" + "".join(f"  K{i}: v\n" for i in range(2500)) + "services:\n" + rows
    start = time.perf_counter()
    parse_compose_text(text, "c.yml")
    assert time.perf_counter() - start < 1.0


def test_real_closed_pipe_exits_2_silently() -> None:
    read_end, write_end = os.pipe()
    os.close(read_end)
    env = {k: v for k, v in os.environ.items() if k != "PYTHONUNBUFFERED"}
    env["PYTHONPATH"] = str(SRC)
    try:
        proc = subprocess.run(
            [sys.executable, "-m", "dotenv_drift_audit", "rules", "--format", "json"],
            stdout=write_end,
            stderr=subprocess.PIPE,
            env=env,
            check=False,
        )
    finally:
        os.close(write_end)
    assert (proc.returncode, proc.stderr) == (int(ExitCode.ERROR), b"")


def test_json_shape_is_unchanged_for_compose_runs(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    (tmp_path / "e").write_text("A=1\n", encoding="utf-8")
    (tmp_path / "compose.yml").write_text(LAYOUTS["quoted keys"], encoding="utf-8")
    argv = ["audit", "--base-dir", str(tmp_path), "--example", "e", "--compose", "compose.yml"]
    _rc, out, _err = _run([*argv, "--format", "json"], capsys)
    doc = json.loads(out)
    assert doc["schema_version"] == "1.0"
    assert set(doc["summary"]) >= {"compose_files", "compose_refs", "total_findings"}
