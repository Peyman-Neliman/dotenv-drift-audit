"""In-memory value type classifier and secret-literal detector.

Raw secret values are analyzed strictly in transient local variables and discarded
immediately; only abstract ValueType tags and boolean/reason metadata are returned.
"""

from __future__ import annotations

import math
import re
from collections import Counter
from urllib.parse import urlsplit

from dotenv_drift_audit.models import ValueType

_EXACT_PLACEHOLDERS: frozenset[str] = frozenset(
    {
        "changeme",
        "change_me",
        "change-me",
        "todo",
        "tbd",
        "fixme",
        "placeholder",
        "replace_me",
        "replace-me",
        "replaceme",
        "xxx",
        "xxxx",
        "xxxxx",
        "xxxxxx",
        "insert_here",
        "enter_here",
        "unset",
        "redacted",
    }
)

_PLACEHOLDER_PREFIXES: tuple[str, ...] = (
    "your_",
    "your-",
    "replace_with_",
    "replace-with-",
    "insert_",
    "enter_your_",
    "put_your_",
    "set_your_",
    "todo_",
    "todo:",
)

_PLACEHOLDER_SUFFIXES: tuple[str, ...] = (
    "_here",
    "-here",
    "_changeme",
    "-changeme",
    "_placeholder",
    "-placeholder",
)

_ANGLE_PLACEHOLDER_RE = re.compile(r"^<[^<>\s][^<>]*>$")
_BRACE_PLACEHOLDER_RE = re.compile(r"^(?:\{\{[^{}]+\}\}|\$\{[A-Za-z_][A-Za-z0-9_.:-]*\})$")
_INLINE_PLACEHOLDER_RE = re.compile(
    r"(?:<[A-Za-z][A-Za-z0-9_.-]{1,40}>|\{\{[A-Za-z0-9_.-]+\}\}|\b(?:changeme|your_[a-z0-9_]+|replace_me)\b)",
    re.IGNORECASE,
)

_BOOL_VALUES: frozenset[str] = frozenset({"true", "false", "yes", "no", "on", "off"})
_INT_RE = re.compile(r"^[+-]?(?:0|[1-9][0-9]*)$")
_FLOAT_RE = re.compile(r"^[+-]?(?:[0-9]+\.[0-9]+|[0-9]+(?:\.[0-9]+)?[eE][+-]?[0-9]+)$")
_URL_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.-]*://[^\s]+$")
_EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$")
_WIN_PATH_RE = re.compile(r"^(?:[A-Za-z]:[\\/]|\\\\[^\\\s]+\\)")

_PRIVATE_KEY_RE = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")
_PROVIDER_SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "github_token",
        re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b"),
    ),
    ("aws_access_key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("pypi_token", re.compile(r"\bpypi-AgEI[A-Za-z0-9_-]{20,}\b")),
    ("npm_token", re.compile(r"\bnpm_[A-Za-z0-9]{36}\b")),
    ("slack_token", re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b")),
    ("stripe_key", re.compile(r"\b[sr]k_(?:live|test)_[0-9A-Za-z]{20,}\b")),
    (
        "ai_api_key",
        re.compile(r"\bsk-(?:(?:proj-|ant-)[A-Za-z0-9_-]{20,}|[A-Za-z0-9]{24,})\b"),
    ),
    ("huggingface_token", re.compile(r"\bhf_[A-Za-z0-9]{20,}\b")),
    (
        "jwt_token",
        # Enters each run once and looks ahead for `eyJ`, so a long run of `-eyJ` stays linear.
        re.compile(
            r"(?<![A-Za-z0-9_-])(?=[A-Za-z0-9_-]*?\beyJ[A-Za-z0-9_-]{10})"
            r"[A-Za-z0-9_-]+\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"
        ),
    ),
)

_BEARER_RE = re.compile(r"(?i)^Bearer\s+([A-Za-z0-9._~+/=-]{16,})$")
_SENSITIVE_KEY_RE = re.compile(
    r"(?i)(?:SECRET|TOKEN|API_?KEY|ACCESS_KEY|AUTH_KEY|PRIVATE_KEY|PASSWORD|PASSWD|"
    r"CREDENTIAL|SIGNING_KEY|ENCRYPTION_KEY|MASTER_KEY|JWT_SECRET|DB_PASS|WEBHOOK_SECRET)"
)
_COMMON_EXAMPLE_PASSWORDS: frozenset[str] = frozenset(
    {
        "pass",
        "password",
        "passwd",
        "secret",
        "postgres",
        "mysql",
        "redis",
        "root",
        "admin",
        "user",
        "dev",
        "local",
        "test",
        "example",
        "changeme",
        "placeholder",
        "1234",
        "123456",
    }
)


def is_sensitive_key(key: str) -> bool:
    """Return True if a variable name suggests that its value is a credential."""
    return _SENSITIVE_KEY_RE.search(key) is not None


def shannon_entropy(text: str) -> float:
    """Compute Shannon entropy (bits per character) for an in-memory string."""
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def _is_whole_placeholder(val: str) -> bool:
    low = val.lower()
    if low in _EXACT_PLACEHOLDERS:
        return True
    if _ANGLE_PLACEHOLDER_RE.match(val) or _BRACE_PLACEHOLDER_RE.match(val):
        return True
    if any(low.startswith(prefix) for prefix in _PLACEHOLDER_PREFIXES):
        return True
    return " " not in val and any(low.endswith(suffix) for suffix in _PLACEHOLDER_SUFFIXES)


def _is_path_value(val: str) -> bool:
    if "://" in val:
        return False
    if val.startswith(("/", "./", "../", "~/")):
        return True
    return bool(_WIN_PATH_RE.match(val))


def _detect_url_secret(val: str) -> str | None:
    try:
        parsed = urlsplit(val)
    except ValueError:
        return None
    pwd = parsed.password
    if not pwd:
        return None
    low = pwd.lower()
    if low in _COMMON_EXAMPLE_PASSWORDS or _is_whole_placeholder(pwd):
        return None
    if _INLINE_PLACEHOLDER_RE.search(pwd):
        return None
    if len(pwd) >= 12 and shannon_entropy(pwd) >= 3.0:
        return "url_embedded_credential"
    return None


def _detect_string_secret(key: str, val: str, has_inline_placeholder: bool) -> str | None:
    if _PRIVATE_KEY_RE.search(val):
        return "private_key_material"

    for reason, pattern in _PROVIDER_SECRET_PATTERNS:
        if pattern.search(val):
            return reason

    bearer_match = _BEARER_RE.match(val)
    if bearer_match:
        tok = bearer_match.group(1)
        if not _is_whole_placeholder(tok) and shannon_entropy(tok) >= 3.2:
            return "bearer_token"

    if has_inline_placeholder or not is_sensitive_key(key):
        return None

    if re.fullmatch(r"[a-z_-]+", val) and len(val) < 20:
        return None

    ent = shannon_entropy(val)
    if (len(val) >= 16 and ent >= 3.2) or (len(val) >= 24 and ent >= 2.8):
        return "high_entropy_secret_literal"

    return None


def classify_value(key: str, raw_value: str) -> tuple[ValueType, bool, bool, str | None]:
    """Classify a raw env value in memory without persisting the value.

    Returns ``(value_type, is_placeholder, looks_like_secret, secret_reason)``.
    """
    val = raw_value.strip()
    if not val:
        return (ValueType.EMPTY, False, False, None)

    if _is_whole_placeholder(val):
        return (ValueType.PLACEHOLDER, True, False, None)

    if _URL_RE.match(val):
        has_inline_ph = bool(_INLINE_PLACEHOLDER_RE.search(val))
        sec_reason = None if has_inline_ph else _detect_url_secret(val)
        return (ValueType.URL, has_inline_ph, sec_reason is not None, sec_reason)

    if val.lower() in _BOOL_VALUES:
        return (ValueType.BOOL, False, False, None)

    if _INT_RE.match(val):
        return (ValueType.INT, False, False, None)

    if _FLOAT_RE.match(val):
        return (ValueType.FLOAT, False, False, None)

    if _EMAIL_RE.match(val):
        return (ValueType.EMAIL, False, False, None)

    if _is_path_value(val):
        return (ValueType.PATH, False, False, None)

    has_inline_ph = bool(_INLINE_PLACEHOLDER_RE.search(val))
    sec_reason = _detect_string_secret(key, val, has_inline_ph)
    return (ValueType.STRING, has_inline_ph, sec_reason is not None, sec_reason)


def types_compatible(expected: ValueType, actual: ValueType) -> bool:
    """Return True if an active env value type satisfies a typed example hint."""
    if expected is actual:
        return True
    return expected is ValueType.FLOAT and actual is ValueType.INT
