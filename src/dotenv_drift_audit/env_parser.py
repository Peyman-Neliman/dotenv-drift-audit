"""Zero-leak, read-only `.env` and `.env.example` file parser.

Supports `KEY=VALUE`, `export KEY=VALUE`, single/double-quoted values (including
multiline quotes), inline `#` comments, empty values, duplicate key tracking,
UTF-8 BOM, and CRLF line endings. Never executes shell expansions and never
stores raw values on returned models or in error messages.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from pathlib import Path

from dotenv_drift_audit._paths import read_bounded_utf8
from dotenv_drift_audit.classifier import classify_value
from dotenv_drift_audit.models import EnvEntry, InputError, ParsedEnvFile, ValueType
from dotenv_drift_audit.redactor import redact_path

MAX_ENV_BYTES = 5 * 1024 * 1024

_EXPORT_PREFIX_RE = re.compile(r"^export[ \t]+(.+)$")
_KEY_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.-]*$")
_ANNOTATION_OPTIONAL_RE = re.compile(r"(?i)@optional\b")
_ANNOTATION_TYPE_RE = re.compile(r"(?i)@type\(\s*([A-Za-z0-9_-]+)\s*\)")
_ANNOTATION_ENUM_RE = re.compile(r"(?i)@enum\(([^)]*)\)")

_DECLARED_TYPES: dict[str, ValueType] = {
    "bool": ValueType.BOOL,
    "int": ValueType.INT,
    "port": ValueType.PORT,
    "float": ValueType.FLOAT,
    "url": ValueType.URL,
    "email": ValueType.EMAIL,
    "path": ValueType.PATH,
    "string": ValueType.STRING,
}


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


def _is_valid_port_value(value_type: ValueType, raw_value: str) -> bool:
    if value_type is not ValueType.INT:
        return False
    try:
        port_num = int(raw_value.strip())
    except ValueError:
        return False
    return 1 <= port_num <= 65535


def parse_env_text(
    text: str,
    display_path: str,
    has_bom: bool = False,
    enum_contracts: Mapping[str, tuple[str, ...]] | None = None,
) -> ParsedEnvFile:
    """Parse `.env` text into zero-leak metadata entries."""
    lines = text.splitlines()
    entries: list[EnvEntry] = []
    effective_by_key: dict[str, EnvEntry] = {}
    first_line_by_key: dict[str, int] = {}
    dup_acc: dict[str, list[int]] = {}

    pending_optional = False
    pending_type: ValueType | None = None
    pending_enum: tuple[str, ...] = ()

    i = 0
    total_lines = len(lines)
    while i < total_lines:
        start_line = i + 1
        raw_line = lines[i]
        stripped = raw_line.strip()
        if not stripped:
            pending_optional = False
            pending_type = None
            pending_enum = ()
            i += 1
            continue
        if stripped.startswith("#"):
            comment_body = stripped.lstrip("#").strip()
            if not comment_body.startswith("@"):
                # Prose that only mentions an annotation ("keys marked @optional may ...").
                i += 1
                continue
            if _ANNOTATION_OPTIONAL_RE.search(comment_body):
                pending_optional = True
            type_m = _ANNOTATION_TYPE_RE.search(comment_body)
            if type_m:
                type_name = type_m.group(1).strip().lower()
                if type_name not in _DECLARED_TYPES:
                    valid = ", ".join(sorted(_DECLARED_TYPES))
                    raise InputError(
                        f"Unsupported @type({type_name}) annotation at {display_path}:{start_line} "
                        f"(supported: {valid})"
                    )
                pending_type = _DECLARED_TYPES[type_name]
            # Searching up to the last `)` keeps a run of unclosed `@enum(` linear.
            enum_m = _ANNOTATION_ENUM_RE.search(comment_body, 0, comment_body.rfind(")") + 1)
            if enum_m:
                items = tuple(p.strip() for p in enum_m.group(1).split(",") if p.strip())
                if not items:
                    raise InputError(f"Empty @enum() annotation at {display_path}:{start_line}")
                pending_enum = items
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
        valid_port = _is_valid_port_value(value_type, raw_value)
        enum_mismatch = False
        if (
            enum_contracts is not None
            and key in enum_contracts
            and value_type is not ValueType.EMPTY
            and not is_placeholder
        ):
            enum_mismatch = raw_value.strip() not in enum_contracts[key]
        # Explicitly drop reference to raw_value immediately after in-memory classification.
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
            is_optional=pending_optional,
            declared_type=pending_type,
            allowed_values=pending_enum,
            is_valid_port=valid_port,
            enum_mismatch=enum_mismatch,
        )
        pending_optional = False
        pending_type = None
        pending_enum = ()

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


def parse_env_file(
    path: Path,
    display_path: str | None = None,
    enum_contracts: Mapping[str, tuple[str, ...]] | None = None,
) -> ParsedEnvFile:
    """Safely read and parse an env file from disk with bounded size and UTF-8 BOM support."""
    shown = display_path if display_path is not None else redact_path(str(path))
    text, has_bom = read_bounded_utf8(
        path,
        max_bytes=MAX_ENV_BYTES,
        shown=shown,
        label="env file",
        not_found_label="File",
        utf8_label="File",
    )
    return parse_env_text(
        text,
        display_path=shown,
        has_bom=has_bom,
        enum_contracts=enum_contracts,
    )
