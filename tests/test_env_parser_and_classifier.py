"""Tests for zero-leak .env parser and in-memory value type classifier."""

from __future__ import annotations

from pathlib import Path

import pytest

from dotenv_drift_audit import env_parser
from dotenv_drift_audit.classifier import classify_value, shannon_entropy, types_compatible
from dotenv_drift_audit.env_parser import parse_env_file, parse_env_text
from dotenv_drift_audit.models import InputError, ValueType


def test_parse_env_supports_export_quotes_comments_empty_duplicates_and_bom(
    tmp_path: Path,
) -> None:
    content = (
        "# header comment\r\n"
        "\r\n"
        "export APP_ENV=production # trailing comment\r\n"
        'DOUBLE_QUOTED="line1\\nline2\\t\\"ok\\"\\\\end" # after quote\r\n'
        "SINGLE_QUOTED='literal $HOME # not a comment'\r\n"
        'MULTILINE="first line\r\nsecond line"\r\n'
        "HASH_NO_SPACE=#ff00aa\r\n"
        "EMPTY_PLAIN=\r\n"
        "EMPTY_COMMENT= # empty with comment\r\n"
        'EMPTY_QUOTED=""\r\n'
        "DUP_KEY=8080\r\n"
        "DUP_KEY=9090\r\n"
        "APP_PORT=8080\r\n"
        "RATE_LIMIT=1.5\r\n"
        "DEBUG=yes\r\n"
        "API_URL=https://api.example.com/v1\r\n"
        "CONTACT=ops@example.com\r\n"
        "CERT_PATH=/etc/ssl/cert.pem\r\n"
        "WIN_PATH=C:\\ProgramData\\app\\config.json\r\n"
        "API_KEY=your_api_key_here\r\n"
    )
    env_file = tmp_path / "sample.env"
    env_file.write_bytes(b"\xef\xbb\xbf" + content.encode("utf-8"))

    parsed = parse_env_file(env_file, display_path="sample.env")
    assert parsed.has_bom is True
    assert parsed.path == "sample.env"
    assert parsed.effective_by_key["APP_ENV"].has_export_prefix is True
    assert parsed.effective_by_key["APP_ENV"].value_type is ValueType.STRING
    assert parsed.effective_by_key["DOUBLE_QUOTED"].was_quoted is True
    assert parsed.effective_by_key["SINGLE_QUOTED"].was_quoted is True
    assert parsed.effective_by_key["MULTILINE"].line == 6
    assert parsed.effective_by_key["HASH_NO_SPACE"].value_type is ValueType.STRING
    assert parsed.effective_by_key["EMPTY_PLAIN"].is_empty is True
    assert parsed.effective_by_key["EMPTY_COMMENT"].is_empty is True
    assert parsed.effective_by_key["EMPTY_QUOTED"].is_empty is True
    assert parsed.first_line_by_key["DUP_KEY"] == 12
    assert parsed.duplicate_lines["DUP_KEY"] == (13,)
    assert parsed.effective_by_key["DUP_KEY"].line == 13
    assert parsed.effective_by_key["APP_PORT"].value_type is ValueType.INT
    assert parsed.effective_by_key["RATE_LIMIT"].value_type is ValueType.FLOAT
    assert parsed.effective_by_key["DEBUG"].value_type is ValueType.BOOL
    assert parsed.effective_by_key["API_URL"].value_type is ValueType.URL
    assert parsed.effective_by_key["CONTACT"].value_type is ValueType.EMAIL
    assert parsed.effective_by_key["CERT_PATH"].value_type is ValueType.PATH
    assert parsed.effective_by_key["WIN_PATH"].value_type is ValueType.PATH
    assert parsed.effective_by_key["API_KEY"].value_type is ValueType.PLACEHOLDER
    assert parsed.effective_by_key["API_KEY"].is_placeholder is True


def test_parse_env_never_stores_raw_values_on_entries() -> None:
    canary = "CANARY_SECRET_DO_NOT_LEAK_99"
    parsed = parse_env_text(f"API_SECRET={canary}\n", display_path="mem.env")
    entry = parsed.effective_by_key["API_SECRET"]
    assert canary not in repr(entry)
    assert canary not in repr(parsed)
    assert not hasattr(entry, "value")
    assert not hasattr(entry, "raw_value")


@pytest.mark.parametrize(
    ("key", "raw", "expected_type", "expected_ph", "expected_secret"),
    [
        ("K", "", ValueType.EMPTY, False, False),
        ("K", "   ", ValueType.EMPTY, False, False),
        ("K", "CHANGEME", ValueType.PLACEHOLDER, True, False),
        ("K", "TODO", ValueType.PLACEHOLDER, True, False),
        ("K", "<your-secret>", ValueType.PLACEHOLDER, True, False),
        ("K", "{{API_TOKEN}}", ValueType.PLACEHOLDER, True, False),
        ("K", "${UPSTREAM_KEY}", ValueType.PLACEHOLDER, True, False),
        ("K", "your_webhook_key", ValueType.PLACEHOLDER, True, False),
        ("K", "replace_with_token", ValueType.PLACEHOLDER, True, False),
        ("K", "secret_here", ValueType.PLACEHOLDER, True, False),
        ("K", "true", ValueType.BOOL, False, False),
        ("K", "FALSE", ValueType.BOOL, False, False),
        ("K", "off", ValueType.BOOL, False, False),
        ("K", "0", ValueType.INT, False, False),
        ("K", "-42", ValueType.INT, False, False),
        ("K", "3.14", ValueType.FLOAT, False, False),
        ("K", "1e-5", ValueType.FLOAT, False, False),
        ("K", "https://example.com/api", ValueType.URL, False, False),
        ("K", "postgresql://u:password@localhost:5432/db", ValueType.URL, False, False),
        ("K", "postgresql://u:<password>@localhost:5432/db", ValueType.URL, True, False),
        ("K", "ops@example.com", ValueType.EMAIL, False, False),
        ("K", "./data/cache", ValueType.PATH, False, False),
        ("K", "../secrets/cert.pem", ValueType.PATH, False, False),
        ("K", "~/config/app.toml", ValueType.PATH, False, False),
        ("K", "\\\\fileserver\\share\\data", ValueType.PATH, False, False),
        ("K", "00700", ValueType.STRING, False, False),
        ("AUTH_TYPE", "bearer-token", ValueType.STRING, False, False),
        ("API_SECRET", "CANARY_SECRET_DO_NOT_LEAK_99", ValueType.STRING, False, True),
        ("ANY_KEY", "ghp_" + "FAKE0000000000000000000000", ValueType.STRING, False, True),
        ("ANY_KEY", "AKIA" + "FAKECANARY000000", ValueType.STRING, False, True),
        ("ANY_KEY", "sk_live_" + "FAKE00000000000000000000", ValueType.STRING, False, True),
        (
            "ANY_KEY",
            "Bearer CANARY_BEARER_DO_NOT_LEAK_9999",
            ValueType.STRING,
            False,
            True,
        ),
        (
            "DATABASE_URL",
            "postgresql://u:CANARY_DB_SECRET_DO_NOT_LEAK_99@db.example.com:5432/app",
            ValueType.URL,
            False,
            True,
        ),
    ],
)
def test_classifier_matrix(
    key: str,
    raw: str,
    expected_type: ValueType,
    expected_ph: bool,
    expected_secret: bool,
) -> None:
    vtype, is_ph, is_sec, reason = classify_value(key, raw)
    assert vtype is expected_type
    assert is_ph is expected_ph
    assert is_sec is expected_secret
    if expected_secret:
        assert reason is not None
    else:
        assert reason is None


def test_classifier_private_key_and_entropy_helpers() -> None:
    assert shannon_entropy("") == 0.0
    assert shannon_entropy("aaaa") == 0.0
    assert shannon_entropy("abcd") == pytest.approx(2.0)

    pem = "-----BEGIN " + "RSA PRIVATE KEY-----\nFAKE_CANARY_0000000000"
    vtype, is_ph, is_sec, reason = classify_value("TLS_KEY", pem)
    assert vtype is ValueType.STRING
    assert is_ph is False
    assert is_sec is True
    assert reason == "private_key_material"

    # Malformed URL bracket triggers urlsplit ValueError fallback cleanly
    vtype2, _, is_sec2, _ = classify_value("BAD_URL", "http://[::1:bad/path")
    assert vtype2 is ValueType.URL
    assert is_sec2 is False

    # Type compatibility helper
    assert types_compatible(ValueType.INT, ValueType.INT) is True
    assert types_compatible(ValueType.FLOAT, ValueType.INT) is True
    assert types_compatible(ValueType.INT, ValueType.FLOAT) is False
    assert types_compatible(ValueType.BOOL, ValueType.STRING) is False


def test_parse_env_error_cases_never_leak_raw_line(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    with pytest.raises(InputError, match="File not found"):
        parse_env_file(tmp_path / "missing.env")

    with pytest.raises(InputError, match="Expected a file"):
        parse_env_file(tmp_path)

    bin_file = tmp_path / "bin.env"
    bin_file.write_bytes(b"KEY=val\x00bad")
    with pytest.raises(InputError, match="Binary or null-byte"):
        parse_env_file(bin_file)

    bad_utf8 = tmp_path / "bad_utf8.env"
    bad_utf8.write_bytes(b"KEY=\xff\xfe")
    with pytest.raises(InputError, match="not valid UTF-8"):
        parse_env_file(bad_utf8)

    big_file = tmp_path / "big.env"
    big_file.write_text("A=1\n", encoding="utf-8")
    monkeypatch.setattr(env_parser, "MAX_ENV_BYTES", 2)
    with pytest.raises(InputError, match="exceeds maximum supported size"):
        parse_env_file(big_file)

    canary = "CANARY_PARSE_ERROR_DO_NOT_LEAK_42"
    with pytest.raises(InputError) as exc_missing_eq:
        parse_env_text(f"{canary}\n", display_path="bad.env")
    assert canary not in str(exc_missing_eq.value)

    with pytest.raises(InputError) as exc_bad_key:
        parse_env_text(f"123BAD={canary}\n", display_path="bad.env")
    assert canary not in str(exc_bad_key.value)

    with pytest.raises(InputError) as exc_unterm:
        parse_env_text("APP_TOKEN=" + f'"{canary}\nstill open\n', display_path="bad.env")
    assert canary not in str(exc_unterm.value)

    with pytest.raises(InputError) as exc_trailing:
        parse_env_text("APP_TOKEN=" + f'"{canary}" trailing_junk\n', display_path="bad.env")
    assert canary not in str(exc_trailing.value)
