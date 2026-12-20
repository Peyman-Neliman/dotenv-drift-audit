"""Zero-leak, read-only `.env` and `.env.example` file parser.

Supports `KEY=VALUE`, `export KEY=VALUE`, single/double-quoted values (including
multiline quotes), inline `#` comments, empty values, duplicate key tracking,
UTF-8 BOM, and CRLF line endings. Never executes shell expansions and never
stores raw values on returned models or in error messages.
"""

from __future__ import annotations

import re
from pathlib import Path

from dotenv_drift_audit.classifier import classify_value
from dotenv_drift_audit.models import EnvEntry, InputError, ParsedEnvFile, ValueType
from dotenv_drift_audit.redactor import redact_path

MAX_ENV_BYTES = 5 * 1024 * 1024

_EXPORT_PREFIX_RE = re.compile(r"^export[ \t]+(.+)$")
_KEY_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.-]*$")


def _unescape_double_quoted(raw: str) -> str:
    """Unescape standard double-quoted sequences without shell expansion."""
    out: list[str] = []
    i = 0
    length = len(raw)
    escapes = {"n": "\n", "r": "\r", "t": "\t", '"': '"', "\\": "\\"}
    while i < length:
        ch = raw[i]
        if ch == "\\" and i + 1 < length:
            nxt = raw[i + 1]
            if nxt in escapes:
                out.append(escapes[nxt])
                i += 2
                continue
        out.append(ch)
        i += 1
    return "".join(out)


def _strip_unquoted_inline_comment(raw: str) -> str:
    """Strip inline `# comment` only when `#` is preceded by whitespace."""
    for idx, ch in enumerate(raw):
        if ch == "#" and idx > 0 and raw[idx - 1] in (" ", "\t"):
            return raw[:idx].rstrip()
    return raw.strip()


def _parse_quoted_value(
    first_rest: str,
    lines: list[str],
    line_idx: int,
    quote: str,
    display_path: str,
    start_line: int,
) -> tuple[str, int]:
    """Parse a single- or double-quoted value, supporting multiline strings."""
    buf: list[str] = []
    current = first_rest[1:]
    idx = line_idx
    allow_escapes = quote == '"'

    while True:
        pos = 0
        closed = False
        while pos < len(current):
            ch = current[pos]
            if allow_escapes and ch == "\\" and pos + 1 < len(current):
                buf.append(ch)
                buf.append(current[pos + 1])
                pos += 2
                continue
            if ch == quote:
                trailing = current[pos + 1 :].strip()
                if trailing and not trailing.startswith("#"):
                    raise InputError(
                        f"Unexpected trailing characters after closing quote at "
                        f"{display_path}:{idx + 1}"
                    )
                closed = True
                break
            buf.append(ch)
            pos += 1

        if closed:
            raw_joined = "".join(buf)
            value = _unescape_double_quoted(raw_joined) if allow_escapes else raw_joined
            return value, idx

        idx += 1
        if idx >= len(lines):
            raise InputError(f"Unterminated quoted value starting at {display_path}:{start_line}")
        buf.append("\n")
        current = lines[idx]


def parse_env_text(text: str, display_path: str, has_bom: bool = False) -> ParsedEnvFile:
    """Parse `.env` text into zero-leak metadata entries."""
    lines = text.splitlines()
    entries: list[EnvEntry] = []
    effective_by_key: dict[str, EnvEntry] = {}
    first_line_by_key: dict[str, int] = {}
    dup_acc: dict[str, list[int]] = {}

    i = 0
    total_lines = len(lines)
    while i < total_lines:
        start_line = i + 1
        raw_line = lines[i]
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            i += 1
            continue

        has_export = False
        candidate = stripped
        exp_match = _EXPORT_PREFIX_RE.match(candidate)
        if exp_match:
            has_export = True
            candidate = exp_match.group(1).lstrip()

        if "=" not in candidate:
            raise InputError(f"Malformed env entry (missing '=') at {display_path}:{start_line}")

        key_part, value_part = candidate.split("=", 1)
        key = key_part.strip()
        if not _KEY_RE.match(key):
            raise InputError(f"Invalid environment variable key at {display_path}:{start_line}")

        val_lead = value_part.lstrip(" \t")
        was_quoted = False
        if val_lead.startswith(('"', "'")):
            was_quoted = True
            quote_char = val_lead[0]
            raw_value, i = _parse_quoted_value(
                val_lead, lines, i, quote_char, display_path, start_line
            )
        elif value_part != val_lead and val_lead.startswith("#"):
            raw_value = ""
        else:
            raw_value = _strip_unquoted_inline_comment(val_lead)

        value_type, is_placeholder, looks_like_secret, secret_reason = classify_value(
            key, raw_value
        )
        # Explicitly drop reference to raw_value immediately after classification.
        raw_value = ""

        entry = EnvEntry(
            key=key,
            line=start_line,
            value_type=value_type,
            is_empty=value_type is ValueType.EMPTY,
            is_placeholder=is_placeholder,
            looks_like_secret=looks_like_secret,
            secret_reason=secret_reason,
            has_export_prefix=has_export,
            was_quoted=was_quoted,
        )
        entries.append(entry)
        effective_by_key[key] = entry
        if key not in first_line_by_key:
            first_line_by_key[key] = start_line
        else:
            dup_acc.setdefault(key, []).append(start_line)

        i += 1

    duplicate_lines = {k: tuple(v) for k, v in dup_acc.items()}
    return ParsedEnvFile(
        path=display_path,
        has_bom=has_bom,
        line_count=total_lines,
        entries=tuple(entries),
        effective_by_key=effective_by_key,
        first_line_by_key=first_line_by_key,
        duplicate_lines=duplicate_lines,
    )


def parse_env_file(path: Path, display_path: str | None = None) -> ParsedEnvFile:
    """Safely read and parse an env file from disk with bounded size and UTF-8 BOM support."""
    shown = display_path if display_path is not None else redact_path(str(path))
    if not path.exists():
        raise InputError(f"File not found: {shown}")
    if not path.is_file():
        raise InputError(f"Expected a file, got directory or special path: {shown}")

    try:
        size = path.stat().st_size
    except OSError as exc:
        raise InputError(f"Unable to stat {shown}: {exc}") from exc

    if size > MAX_ENV_BYTES:
        raise InputError(
            f"Env file exceeds maximum supported size ({MAX_ENV_BYTES} bytes): {shown}"
        )

    try:
        raw_bytes = path.read_bytes()
    except OSError as exc:
        raise InputError(f"Unable to read {shown}: {exc}") from exc

    if raw_bytes.startswith((b"\xff\xfe", b"\xfe\xff")):
        raise InputError(
            "File is not valid UTF-8 (it is UTF-16, typical of Windows "
            f"PowerShell 5.1 '>' or Out-File; re-save it as UTF-8): {shown}"
        )
    if b"\x00" in raw_bytes:
        raise InputError(f"Binary or null-byte content detected in env file: {shown}")

    has_bom = raw_bytes.startswith(b"\xef\xbb\xbf")
    payload = raw_bytes[3:] if has_bom else raw_bytes
    try:
        text = payload.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise InputError(f"File is not valid UTF-8: {shown}") from exc

    return parse_env_text(text, display_path=shown, has_bom=has_bom)
