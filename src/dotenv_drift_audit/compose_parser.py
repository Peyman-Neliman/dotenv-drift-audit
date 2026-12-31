"""Pure-stdlib static Docker Compose extractor (zero PyYAML runtime dependency).

Extracts:
- `services.<svc>.environment` (list `- KEY=VAL` / `- KEY` items and `KEY: VAL` map items)
- `services.<svc>.env_file` (string, list of strings, or `{path: ..., required: ...}` map items)
- `${VAR}`, `${VAR:-default}`, `${VAR-default}`, `${VAR:?err}`, `${VAR:+alt}` interpolations
  anywhere in the compose file (skipping comments and `$$VAR` escapes)
- Hardcoded plaintext real secrets inside `environment:` (classified in transient memory,
  never stored or printed — zero-leak by construction).

`_YamlSubset` reads the YAML that Compose files use: block and flow collections, lists at the
indentation of their key, quoted, folded and block scalars, anchors, aliases, and merge keys.
"""

from __future__ import annotations

import os
import re
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path

from dotenv_drift_audit._paths import (
    is_link_stat,
    list_directory,
    path_kind,
    read_bounded_utf8,
    safe_resolve,
)
from dotenv_drift_audit.classifier import classify_value, is_sensitive_key
from dotenv_drift_audit.models import (
    ComposeEnvFileRef,
    ComposeSecretLiteral,
    ComposeVarRef,
    InputError,
    ParsedComposeFile,
)
from dotenv_drift_audit.redactor import redact_path

MAX_COMPOSE_BYTES = 5 * 1024 * 1024
_MAX_YAML_DEPTH = 64
_MAX_MERGE_HOPS = 16

_KEY_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_ENV_KEY_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.-]*$")
# Only the opening of an expression: its default stays in the text, so nested names are found.
_INTERP_BRACED_RE = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)(?=[:?+}-])")
_INTERP_BARE_RE = re.compile(r"(?<!\$)\$([A-Z_][A-Z0-9_]{1,})\b")
_EXPR_TOKEN_RE = re.compile(
    r"\$\{[A-Za-z_][A-Za-z0-9_]*(:?[-+?])?|(?<!\$)\$[A-Z_][A-Z0-9_]{1,}\b|[{}]"
)

_BLOCK_SCALAR_RE = re.compile(r"[|>][+-]?[1-9]?[+-]?(?:[ \t]+#.*)?$")
_KEY_END_RE = re.compile(r":(?=[ \t]|$)|[ \t]#")
_COMMENT_RE = re.compile(r"(?:^|[ \t])#")
_FLOW_END_RE = re.compile(r"[,\[\]{}]|:(?=[ \t,\[\]{}]|$)|[ \t]#")
_NAME_END_RE = re.compile(r"[ \t,\[\]{}]")
_DOUBLE_QUOTED_RE = re.compile(r'[^"\\]*(?:\\.[^"\\]*)*')
_SINGLE_QUOTED_RE = re.compile(r"[^']*(?:''[^']*)*")
_ESCAPE_RE = re.compile(r"\\(x[0-9A-Fa-f]{2}|u[0-9A-Fa-f]{4}|U[0-9A-Fa-f]{8}|.)")
_SIMPLE_ESCAPES = {"n": "\n", "r": "\r", "t": "\t", "0": ""}

_BUILTIN_COMPOSE_KEYS: frozenset[str] = frozenset(
    {
        "HOME",
        "HOSTNAME",
        "LANG",
        "LC_ALL",
        "PATH",
        "PWD",
        "SHELL",
        "TEMP",
        "TERM",
        "TMP",
        "TMPDIR",
        "TZ",
        "UID",
        "GID",
        "USER",
        "USERNAME",
    }
)

_COMPOSE_NAME_RE = re.compile(
    r"^(?:docker-compose(?:\.[A-Za-z0-9_.-]+)?|compose(?:\.[A-Za-z0-9_.-]+)?)\.ya?ml$",
    re.IGNORECASE,
)


def _line_indent(raw_line: str) -> int:
    expanded = raw_line.replace("\t", "  ")
    return len(expanded) - len(expanded.lstrip(" "))


def _strip_yaml_comment(line: str) -> str:
    """Cut a trailing `# comment`. Quotes count only where a value starts, not in `it's`."""
    quote = ""
    last = ""  # last character that is not whitespace
    i = 0
    while i < len(line):
        ch = line[i]
        gap = i == 0 or line[i - 1] in " \t"
        if quote:
            if ch == "\\" and quote == '"':
                i += 1
            elif ch == quote:
                if quote == "'" and line[i + 1 : i + 2] == "'":
                    i += 1
                else:
                    quote = ""
        elif ch == "#" and gap:
            return line[:i].rstrip()
        elif ch in "'\"" and (not last or last in "[{," or (gap and last in ":-?")):
            quote = ch
        if ch not in " \t":
            last = ch
        i += 1
    return line


@dataclass(slots=True)
class _Node:
    """One YAML node: `map`, `seq`, `scalar`, or `null`. An alias is the anchored node itself."""

    kind: str
    line: int
    text: str = ""
    plain: bool = False
    entries: list[tuple[str, int, _Node]] = field(default_factory=list)
    items: list[_Node] = field(default_factory=list)


@dataclass(slots=True)
class _FlowFrame:
    node: _Node
    anchor: str = ""
    next_anchor: str = ""
    key: str | None = None
    key_line: int = 0
    value: _Node | None = None

    def flush(self) -> None:
        """Store the finished `key: value`, `key`, or list element."""
        if self.key is not None:
            entry = (self.key, self.key_line, self.value or _Node("null", self.key_line))
            if self.node.kind == "map":
                self.node.entries.append(entry)
            else:
                self.node.items.append(_Node("map", self.key_line, entries=[entry]))
        elif self.value is not None:
            if self.node.kind == "map":
                line = self.value.line
                self.node.entries.append((self.value.text, line, _Node("null", line)))
            else:
                self.node.items.append(self.value)
        self.key, self.value = None, None


def _is_item(code: str) -> bool:
    return code == "-" or code.startswith(("- ", "-\t"))


def _is_empty(rest: str) -> bool:
    return not rest or rest.startswith("#")


def _unescape(match: re.Match[str]) -> str:
    code = match.group(1)
    if len(code) == 1:
        return _SIMPLE_ESCAPES.get(code, code)
    number = int(code[1:], 16)
    return chr(number) if 0 < number <= 0x10FFFF else ""


def _decode_quoted(quote: str, body: str) -> str:
    return _ESCAPE_RE.sub(_unescape, body) if quote == '"' else body.replace("''", "'")


def _cut_comment(rest: str) -> tuple[str, bool]:
    match = _COMMENT_RE.search(rest)
    return (rest[: match.start()].rstrip(), True) if match else (rest, False)


def _split_properties(rest: str) -> tuple[str, str]:
    """Split a leading `&anchor` and/or `!tag` off a value: `(anchor, remaining text)`."""
    anchor = ""
    for _ in range(2):
        if rest[:1] not in ("&", "!"):
            break
        end = _NAME_END_RE.search(rest)
        stop = end.start() if end else len(rest)
        if rest[0] == "&":
            anchor = rest[1:stop]
        rest = rest[stop:].lstrip()
    return anchor, rest


def _split_key(code: str) -> tuple[str, str] | None:
    """Split a `key: value` row; None when the row is not a block mapping entry."""
    _anchor, code = _split_properties(code)
    if not code or code[0] in "[{#|>@`%" or _is_item(code):
        return None
    if code[0] in "\"'":
        body = (_DOUBLE_QUOTED_RE if code[0] == '"' else _SINGLE_QUOTED_RE).match(code, 1)
        end = body.end() if body else len(code)
        tail = code[end + 1 :].lstrip()
        if body is None or code[end : end + 1] != code[0] or not tail.startswith(":"):
            return None
        return _decode_quoted(code[0], body.group()), tail[1:].strip()
    match = _KEY_END_RE.search(code)
    if match is None or code[match.start()] != ":":
        return None
    return code[: match.start()].rstrip(), code[match.end() :].strip()


class _YamlSubset:
    """Small indentation-aware YAML reader. Rows it cannot place are skipped, never fatal."""

    def __init__(self, lines: list[str], shown: str) -> None:
        self._rows = [(_line_indent(raw), raw.strip()) for raw in lines]
        self._shown = shown
        self._at = 0
        self._end = 0
        self._anchors: dict[str, _Node] = {}
        self._multiline_flow = True

    def documents(self) -> Iterator[_Node]:
        """Yield the root node of every `---` separated document."""
        starts = [0]
        for i, (indent, code) in enumerate(self._rows):
            if indent == 0 and (code in ("---", "...") or code.startswith("--- ")):
                self._rows[i] = (0, code[4:].strip())
                starts.append(i)
        for start, end in zip(starts, [*starts[1:], len(self._rows)], strict=True):
            self._at, self._end, self._anchors = start, end, {}
            yield self._block(0, 0)

    def _skip(self) -> int:
        """Move to the next row that is neither blank nor a comment."""
        while self._at < self._end and _is_empty(self._rows[self._at][1]):
            self._at += 1
        return self._at

    def _too_deep(self, row: int) -> InputError:
        return InputError(
            f"Compose file nests deeper than {_MAX_YAML_DEPTH} levels at {self._shown}:{row + 1}"
        )

    def _block(self, floor: int, depth: int) -> _Node:
        """Parse the node on the next row, which must be indented by at least `floor`."""
        i = self._skip()
        if i >= self._end or self._rows[i][0] < floor:
            return _Node("null", i + 1)
        if depth > _MAX_YAML_DEPTH:
            raise self._too_deep(i)
        indent, code = self._rows[i]
        if _is_item(code):
            return self._sequence(indent, depth)
        if _split_key(code) is not None:
            return self._mapping(indent, depth)
        return self._value(i, code, floor - 1, depth)

    def _sequence(self, indent: int, depth: int) -> _Node:
        node = _Node("seq", self._at + 1)
        while (i := self._skip()) < self._end:
            row_indent, code = self._rows[i]
            if row_indent > indent:
                self._at = i + 1
                continue
            if row_indent < indent or not _is_item(code):
                break
            rest = code[1:].lstrip()
            if _is_item(rest) or _split_key(rest) is not None:
                # Compact nested collection: the rest of the row starts it at its own column.
                self._rows[i] = (indent + len(code) - len(rest), rest)
                node.items.append(self._block(indent + 1, depth + 1))
            else:
                node.items.append(self._value(i, rest, indent, depth + 1))
        return node

    def _mapping(self, indent: int, depth: int) -> _Node:
        node = _Node("map", self._at + 1)
        while (i := self._skip()) < self._end:
            row_indent, code = self._rows[i]
            if row_indent < indent:
                break
            pair = _split_key(code) if row_indent == indent else None
            if pair is None:
                self._at = i + 1
                continue
            value = self._value(i, pair[1], indent, depth + 1, in_map=True)
            node.entries.append((pair[0], i + 1, value))
        return node

    def _value(
        self, i: int, rest: str, parent_indent: int, depth: int, *, in_map: bool = False
    ) -> _Node:
        """Parse what follows `key:` or `- ` on row `i`, including its continuation rows."""
        anchor, rest = _split_properties(rest)
        self._at = i + 1
        if _is_empty(rest):
            j = self._skip()
            # A list may sit at the indentation of its key.
            same_level = in_map and j < self._end and self._rows[j][0] == parent_indent
            if same_level and _is_item(self._rows[j][1]):
                node = self._sequence(parent_indent, depth)
            else:
                node = self._block(parent_indent + 1, depth)
        elif rest[0] == "*":
            end = _NAME_END_RE.search(rest)
            node = self._anchors.get(rest[1 : end.start() if end else None]) or _Node("null", i + 1)
        elif _BLOCK_SCALAR_RE.match(rest):
            node = self._block_scalar(i, rest, parent_indent)
        elif rest[0] in "\"'":
            text, row, _pos = self._quoted(i, rest, 0)
            self._at = row + 1
            node = _Node("scalar", i + 1, text)
        elif rest[0] in "[{":
            node = self._flow(i, rest)
        else:
            node = self._plain(i, rest, parent_indent)
        if anchor:
            self._anchors[anchor] = node
        return node

    def _block_scalar(self, i: int, header: str, parent_indent: int) -> _Node:
        parts: list[str] = []
        while self._at < self._end:
            indent, code = self._rows[self._at]
            if code and indent <= parent_indent:
                break
            parts.append(code)
            self._at += 1
        text = ("\n" if header[0] == "|" else " ").join(parts)
        return _Node("scalar", i + 1, text.rstrip())

    def _plain(self, i: int, rest: str, parent_indent: int) -> _Node:
        text, ended = _cut_comment(rest)
        parts = [text]
        while not ended and self._at < self._end:
            indent, code = self._rows[self._at]
            if code and (indent <= parent_indent or code.startswith("#")):
                break
            text, ended = _cut_comment(code)
            parts.append(text)
            self._at += 1
        return _Node("scalar", i + 1, " ".join(p for p in parts if p), plain=True)

    def _quoted(self, i: int, text: str, pos: int) -> tuple[str, int, int]:
        """Read the quoted scalar at `text[pos]`: `(value, last row, position after it)`."""
        quote = text[pos]
        pattern = _DOUBLE_QUOTED_RE if quote == '"' else _SINGLE_QUOTED_RE
        first, row, start = text, i, pos + 1
        parts: list[str] = []
        while True:
            match = pattern.match(text, start)
            end = match.end() if match else start
            body = text[start:end]
            if text[end : end + 1] == quote:
                parts.append(body)
                return _decode_quoted(quote, "".join(parts)), row, end + 1
            # Lines fold to a space, or to nothing after a trailing backslash.
            parts.append(body if text[end:] == "\\" else body + " ")
            row += 1
            if row >= self._end:
                # Not valid YAML: keep the first line and go on, so later rows are still read.
                return first[pos + 1 :], i, len(first)
            text, start = self._rows[row][1], 0

    def _flow(self, i: int, rest: str) -> _Node:
        """Parse a `[...]` or `{...}` collection that starts on row `i`."""
        frames: list[_FlowFrame] = []
        row, text, pos = i, rest, 0
        while True:
            if text[pos : pos + 1] in ("", "#"):  # end of the row, or a comment
                row += 1
                if row >= self._end or not self._multiline_flow:
                    # Not valid YAML: skip this collection only, and do not scan ahead again.
                    self._multiline_flow = False
                    self._at = i + 1
                    return _Node("null", i + 1)
                text, pos = self._rows[row][1], 0
                continue
            char = text[pos]
            top = frames[-1] if frames else None
            # A plain scalar goes on until the next indicator, even on a later row.
            folded = top is not None and top.value is not None and top.value.plain
            if char in " \t" or (char == "?" and text[pos + 1 : pos + 2] in ("", " ", "\t")):
                pos += 1
            elif char in "[{":
                if len(frames) >= _MAX_YAML_DEPTH:
                    raise self._too_deep(row)
                kind = "seq" if char == "[" else "map"
                frames.append(_FlowFrame(_Node(kind, row + 1), top.next_anchor if top else ""))
                pos += 1
            elif top is None:  # pragma: no cover - callers start on a bracket
                pos += 1
            elif char in "]}":
                top.flush()
                frames.pop()
                pos += 1
                if top.anchor:
                    self._anchors[top.anchor] = top.node
                if not frames:
                    self._at = row + 1
                    return top.node
                frames[-1].value, frames[-1].next_anchor = top.node, ""
            elif char == ",":
                top.flush()
                pos += 1
            elif char == ":" and (top.value is not None or _FLOW_END_RE.match(text, pos)):
                top.key = top.value.text if top.value is not None else ""
                top.key_line = top.value.line if top.value is not None else row + 1
                top.value = None
                pos += 1
            elif char in "&!" and not folded:
                end = _NAME_END_RE.search(text, pos)
                stop = end.start() if end else len(text)
                if char == "&":
                    top.next_anchor = text[pos + 1 : stop]
                pos = stop
            else:
                node, row_after, pos = self._flow_scalar(row, text, pos, plain_only=folded)
                if row_after != row:
                    row, text = row_after, self._rows[row_after][1]
                if folded and top.value is not None:
                    top.value.text += f" {node.text}"
                else:
                    top.value = node
                if top.next_anchor:
                    self._anchors[top.next_anchor], top.next_anchor = node, ""

    def _flow_scalar(
        self, row: int, text: str, pos: int, *, plain_only: bool
    ) -> tuple[_Node, int, int]:
        if text[pos] in "\"'" and not plain_only:
            value, last_row, after = self._quoted(row, text, pos)
            return _Node("scalar", row + 1, value), last_row, after
        if text[pos] == "*" and not plain_only:
            end = _NAME_END_RE.search(text, pos)
            stop = end.start() if end else len(text)
            return self._anchors.get(text[pos + 1 : stop]) or _Node("null", row + 1), row, stop
        end = _FLOW_END_RE.search(text, pos + 1)
        stop = end.start() if end else len(text)
        return _Node("scalar", row + 1, text[pos:stop].rstrip(), plain=True), row, stop


def _unquote(val: str) -> str:
    s = val.strip()
    if len(s) >= 2 and s[0] == s[-1] and s[0] in ("'", '"'):
        return s[1:-1]
    return s


def _mask_escaped_dollars(text: str) -> str:
    """Replace Docker Compose `$$` escape sequences so `$$VAR` is never misread as `$VAR`."""
    return text.replace("$$", "  ")


def _extract_interpolations(
    line: str, display_path: str, line_no: int, service: str
) -> list[ComposeVarRef]:
    masked = _mask_escaped_dollars(line)
    refs: list[ComposeVarRef] = []
    seen: set[str] = set()
    # An expression has to close on its line. Stopping at the last `}` keeps the scan linear.
    braced = _INTERP_BRACED_RE.finditer(masked, 0, masked.rfind("}") + 1)
    for match in (*braced, *_INTERP_BARE_RE.finditer(masked)):
        key = match.group(1)
        if key not in _BUILTIN_COMPOSE_KEYS and key not in seen:
            seen.add(key)
            refs.append(
                ComposeVarRef(
                    key=key,
                    path=display_path,
                    line=line_no,
                    source="compose_interpolation",
                    service=service,
                )
            )
    return refs


@dataclass(slots=True)
class _Literal:
    """Literal text at one nesting level of a value; `whole` when no expression was cut out."""

    chunks: list[str] = field(default_factory=list)
    keep: bool = True
    whole: bool = True
    braces: int = 0


def _literal_parts(value: str) -> list[tuple[str, bool]]:
    """Return the text a reader of the file can see: around `${...}`, and every default in it.

    The message of `${VAR:?message}` is left out: it documents a variable and is not a value.
    """
    masked = _mask_escaped_dollars(value)
    levels = [_Literal()]
    done: list[_Literal] = []
    pos = 0
    for match in _EXPR_TOKEN_RE.finditer(masked):
        level = levels[-1]
        level.chunks.append(masked[pos : match.start()])
        pos = match.end()
        part = match.group()
        if part.startswith("${"):
            level.whole = False
            operator = match.group(1) or "?"
            levels.append(_Literal(keep=not operator.endswith("?")))
        elif part.startswith("$"):
            level.whole = False
        elif len(levels) > 1 and part == "}" and level.braces == 0:
            done.append(levels.pop())
        else:
            level.braces += 1 if part == "{" else -1
            level.chunks.append(part)
    levels[-1].chunks.append(masked[pos:])
    return [("".join(p.chunks), p.whole) for p in (*levels, *done) if p.keep]


def _secret_reason(key: str, value: str) -> str | None:
    """Classify a compose environment literal in transient memory; never keep the value."""
    for text, whole in _literal_parts(_unquote(value)):
        if not text.strip():
            continue
        _vtype, _is_ph, looks_secret, reason = classify_value(key, text)
        # Entropy says nothing about the leftovers of a value that is mostly expressions.
        if looks_secret and (whole or reason != "high_entropy_secret_literal"):
            return reason or "secret_literal"
    return None


class _ComposeCollector:
    """Collect service metadata. Nodes shared through anchors are visited once."""

    def __init__(self, display_path: str) -> None:
        self._path = display_path
        self.passthrough: list[ComposeVarRef] = []
        self.env_files: list[ComposeEnvFileRef] = []
        self.secrets: list[ComposeSecretLiteral] = []
        self.marks: list[tuple[int, str]] = []  # (first line, service that owns it)
        self._nodes: list[_Node] = []  # keeps ids stable while they are used as cache keys
        self._seen: set[int] = set()
        self._found: dict[tuple[int, str], _Node | None] = {}
        self._reasons: dict[tuple[int, bool], str | None] = {}

    def add_document(self, root: _Node) -> None:
        self._nodes.append(root)
        for key, line, value in root.entries:
            self.marks.append((line, ""))
            if key == "services":
                for service, service_line, node in value.entries:
                    self.marks.append((service_line, service))
                    self._add_service(service, node)

    def _first_visit(self, node: _Node) -> bool:
        if id(node) in self._seen:
            return False
        self._seen.add(id(node))
        return True

    def _find(self, node: _Node, name: str, hops: int = 0) -> _Node | None:
        """Look up a service key, falling back to `<<:` merged mappings."""
        cache_key = (id(node), name)
        if cache_key in self._found:
            return self._found[cache_key]
        found: _Node | None = None
        for key, _line, value in node.entries:
            if key == name:
                found = value
        if found is None and hops < _MAX_MERGE_HOPS:
            for key, _line, value in node.entries:
                if key == "<<" and found is None:
                    for parent in value.items or [value]:
                        found = found or self._find(parent, name, hops + 1)
        self._found[cache_key] = found
        return found

    def _add_service(self, service: str, node: _Node) -> None:
        environment = self._find(node, "environment")
        if environment is not None:
            self._add_environment(service, environment)
        env_file = self._find(node, "env_file")
        if env_file is not None:
            for item in env_file.items if env_file.kind == "seq" else [env_file]:
                if self._first_visit(item):
                    self._add_env_file(service, item)

    def _add_environment(self, service: str, environment: _Node) -> None:
        pending = [environment]
        while pending:
            node = pending.pop()
            if not self._first_visit(node):
                continue
            for key, line, value in node.entries:
                if key == "<<":
                    pending.extend(value.items or [value])
                elif value.kind == "null" or (
                    value.plain and value.text.lower() in ("", "null", "~")
                ):
                    self._add_passthrough(service, key, line)
                elif value.kind == "scalar":
                    self._add_literal(service, key, line, value)
            for item in node.items:
                if item.kind == "map":
                    pending.append(item)
                    continue
                key, has_value, value_text = item.text.partition("=")
                if has_value:
                    literal = _Node("scalar", item.line, value_text)
                    self._nodes.append(literal)
                    self._add_literal(service, key.strip(), item.line, literal)
                else:
                    self._add_passthrough(service, key.strip(), item.line)

    def _add_passthrough(self, service: str, key: str, line: int) -> None:
        if _KEY_NAME_RE.match(key) and key not in _BUILTIN_COMPOSE_KEYS:
            self.passthrough.append(
                ComposeVarRef(
                    key=key,
                    path=self._path,
                    line=line,
                    source="compose_env_passthrough",
                    service=service,
                )
            )

    def _add_literal(self, service: str, key: str, line: int, value: _Node) -> None:
        if not _ENV_KEY_RE.match(key):
            return
        cache_key = (id(value), is_sensitive_key(key))
        if cache_key not in self._reasons:
            self._reasons[cache_key] = _secret_reason(key, value.text)
        reason = self._reasons[cache_key]
        if reason is not None:
            self.secrets.append(
                ComposeSecretLiteral(
                    key=key, path=self._path, line=line, service=service, reason=reason
                )
            )

    def _add_env_file(self, service: str, item: _Node) -> None:
        raw_path, required, line = item.text, True, item.line
        for key, entry_line, value in item.entries:
            if key == "path":
                raw_path, line = value.text, entry_line
            elif key == "required":
                required = value.text.lower() != "false"
        if raw_path:
            self.env_files.append(
                ComposeEnvFileRef(
                    raw_path=raw_path,
                    path=self._path,
                    line=line,
                    service=service,
                    required=required,
                )
            )


def parse_compose_text(
    text: str,
    display_path: str,
    has_bom: bool = False,
    source_dir: Path | None = None,
) -> ParsedComposeFile:
    """Statically parse a Docker Compose YAML file using pure stdlib (zero-leak)."""
    lines = text.splitlines()
    collector = _ComposeCollector(display_path)
    for root in _YamlSubset(lines, display_path).documents():
        collector.add_document(root)

    # `${VAR}` / `$VAR` interpolations count anywhere in the file, not only in services.
    var_refs: list[ComposeVarRef] = []
    marks = sorted(collector.marks, key=lambda mark: mark[0], reverse=True)
    service = ""
    for line_no, raw_line in enumerate(lines, start=1):
        while marks and marks[-1][0] <= line_no:
            service = marks.pop()[1]
        if "$" in raw_line and not raw_line.lstrip().startswith("#"):
            code = _strip_yaml_comment(raw_line)
            var_refs.extend(_extract_interpolations(code, display_path, line_no, service))
    var_refs.extend(collector.passthrough)
    var_refs.sort(key=lambda ref: ref.line)

    return ParsedComposeFile(
        path=display_path,
        source_dir=str(source_dir) if source_dir is not None else "",
        has_bom=has_bom,
        line_count=len(lines),
        var_refs=tuple(var_refs),
        env_files=tuple(collector.env_files),
        secret_literals=tuple(collector.secrets),
    )


def parse_compose_file(path: Path, display_path: str | None = None) -> ParsedComposeFile:
    """Safely read and statically scan a Docker Compose YAML file."""
    shown = display_path if display_path is not None else redact_path(str(path))
    resolved = safe_resolve(path)
    text, has_bom = read_bounded_utf8(
        resolved,
        max_bytes=MAX_COMPOSE_BYTES,
        shown=shown,
        label="compose file",
    )
    return parse_compose_text(
        text,
        display_path=shown,
        has_bom=has_bom,
        source_dir=resolved.parent,
    )


def collect_compose_files(target: Path) -> list[Path]:
    """Resolve a compose file or directory into a sorted list of compose YAML paths (Policy P1)."""
    shown = redact_path(str(target))
    resolved = safe_resolve(target)
    kind = path_kind(resolved, shown)
    if not kind:
        raise InputError(f"Compose path not found: {shown}")
    if kind == "file":
        return [resolved]
    if kind == "dir":
        found: list[Path] = []
        for entry in list_directory(resolved, shown):
            try:
                st = os.lstat(entry)
            except OSError:
                continue
            if is_link_stat(st):
                continue
            if entry.is_file() and _COMPOSE_NAME_RE.match(entry.name):
                found.append(entry)
        return found
    raise InputError(f"Unsupported compose path: {shown}")
