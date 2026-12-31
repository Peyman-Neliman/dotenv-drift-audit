"""Pure-stdlib static CI workflow variable extractor (zero external YAML dependency).

Extracts references to `${{ secrets.KEY }}`, `${{ env.KEY }}`, `${{ vars.KEY }}`,
YAML `env:` mapping keys, and shell `$KEY` / `${KEY}` references inside `run:` steps.
"""

from __future__ import annotations

import os
import re
from pathlib import Path

from dotenv_drift_audit._paths import (
    is_link_stat,
    list_directory,
    path_kind,
    read_bounded_utf8,
    safe_resolve,
)
from dotenv_drift_audit.models import InputError, ParsedWorkflowFile, WorkflowRef
from dotenv_drift_audit.redactor import redact_path

MAX_WORKFLOW_BYTES = 5 * 1024 * 1024

_GHA_EXPR_BLOCK_RE = re.compile(r"\$\{\{(.*?)\}\}")
_GHA_CONTEXT_REF_RE = re.compile(r"\b(secrets|env|vars)\.([A-Za-z_][A-Za-z0-9_]*)\b")
_ENV_BLOCK_START_RE = re.compile(r"^(?:-\s+)?env\s*:\s*(?:#.*)?$")
_MAPPING_KEY_RE = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*)\s*:")
_RUN_BLOCK_START_RE = re.compile(r"^(?:-\s+)?run\s*:\s*[|>][+-]?\d*\s*(?:#.*)?$")
_RUN_INLINE_RE = re.compile(r"^(?:-\s+)?run\s*:\s*(.+)$")
# Only the opening of an expression: its default stays in the text, so nested names are found.
_SHELL_BRACED_RE = re.compile(r"\$\{([A-Z_][A-Z0-9_]{1,})(?=[:?+}-])")
_SHELL_PLAIN_RE = re.compile(r"(?<!\$)\$([A-Z_][A-Z0-9_]{1,})\b")

_BUILTIN_CI_KEYS: frozenset[str] = frozenset(
    {
        "CI",
        "GITHUB_TOKEN",
        "HOME",
        "LANG",
        "LC_ALL",
        "PATH",
        "PWD",
        "PYTHONDONTWRITEBYTECODE",
        "PYTHONUNBUFFERED",
        "PYTHONUTF8",
        "SHELL",
        "TEMP",
        "TERM",
        "TMP",
        "TMPDIR",
        "TZ",
        "USER",
        "USERNAME",
        "VIRTUAL_ENV",
    }
)

_BUILTIN_CI_PREFIXES: tuple[str, ...] = (
    "GITHUB_",
    "RUNNER_",
    "ACTIONS_",
    "INPUT_",
    "PIP_",
)


def is_builtin_ci_key(key: str) -> bool:
    """Return True if key is a standard OS or GitHub Actions runner built-in."""
    if key in _BUILTIN_CI_KEYS:
        return True
    return any(key.startswith(prefix) for prefix in _BUILTIN_CI_PREFIXES)


def _line_indent(raw_line: str) -> int:
    expanded = raw_line.replace("\t", "  ")
    return len(expanded) - len(expanded.lstrip(" "))


def _strip_yaml_comment(line: str) -> str:
    """Strip an unquoted trailing `# comment` from a YAML line."""
    in_single = False
    in_double = False
    i = 0
    while i < len(line):
        ch = line[i]
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            if i == 0 or line[i - 1] != "\\":
                in_double = not in_double
        elif ch == "#" and not in_single and not in_double and (i == 0 or line[i - 1] in " \t"):
            return line[:i].rstrip()
        i += 1
    return line


def _expression_end(line: str) -> int:
    """End of the last `}}`: scanning no further keeps unclosed `${{` runs linear."""
    return line.rfind("}}") + 2 if "}}" in line else 0


def _extract_gha_refs(line: str, display_path: str, line_no: int) -> list[WorkflowRef]:
    refs: list[WorkflowRef] = []
    for block_match in _GHA_EXPR_BLOCK_RE.finditer(line, 0, _expression_end(line)):
        expr = block_match.group(1)
        for ref_match in _GHA_CONTEXT_REF_RE.finditer(expr):
            source, key = ref_match.group(1), ref_match.group(2)
            if not is_builtin_ci_key(key):
                refs.append(WorkflowRef(key=key, path=display_path, line=line_no, source=source))
    return refs


def _extract_shell_refs(line: str, display_path: str, line_no: int) -> list[WorkflowRef]:
    # Mask GitHub Actions `${{ ... }}` expressions before scanning shell `$VAR` / `${VAR}`
    end = _expression_end(line)
    cleaned = _GHA_EXPR_BLOCK_RE.sub(" ", line[:end]) + line[end:]
    refs: list[WorkflowRef] = []
    seen_on_line: set[str] = set()
    braced = _SHELL_BRACED_RE.finditer(cleaned, 0, cleaned.rfind("}") + 1)
    for match in (*braced, *_SHELL_PLAIN_RE.finditer(cleaned)):
        key = match.group(1)
        if not is_builtin_ci_key(key) and key not in seen_on_line:
            seen_on_line.add(key)
            refs.append(WorkflowRef(key=key, path=display_path, line=line_no, source="shell"))
    return refs


def parse_workflow_text(text: str, display_path: str, has_bom: bool = False) -> ParsedWorkflowFile:
    """Parse a CI workflow YAML document statically using stdlib only."""
    lines = text.splitlines()
    refs: list[WorkflowRef] = []
    env_block_indent: int | None = None
    run_block_indent: int | None = None

    for line_no, raw_line in enumerate(lines, start=1):
        stripped = raw_line.strip()
        if not stripped:
            continue

        indent = _line_indent(raw_line)

        if run_block_indent is not None and indent <= run_block_indent:
            run_block_indent = None
        if (
            env_block_indent is not None
            and not stripped.startswith("#")
            and indent <= env_block_indent
        ):
            env_block_indent = None

        if run_block_indent is not None:
            if not stripped.startswith("#"):
                refs.extend(_extract_gha_refs(raw_line, display_path, line_no))
                refs.extend(_extract_shell_refs(raw_line, display_path, line_no))
            continue

        if stripped.startswith("#"):
            continue

        no_comment = _strip_yaml_comment(raw_line)
        code = no_comment.strip()
        if not code:
            continue

        refs.extend(_extract_gha_refs(no_comment, display_path, line_no))

        if env_block_indent is not None and indent > env_block_indent:
            map_match = _MAPPING_KEY_RE.match(code)
            if map_match:
                key = map_match.group(1)
                if not is_builtin_ci_key(key):
                    refs.append(
                        WorkflowRef(key=key, path=display_path, line=line_no, source="mapping")
                    )
            continue

        if _ENV_BLOCK_START_RE.match(code):
            env_block_indent = no_comment.replace("\t", "  ").find("env")
            continue

        if _RUN_BLOCK_START_RE.match(code):
            run_block_indent = no_comment.replace("\t", "  ").find("run")
            continue

        inline_run = _RUN_INLINE_RE.match(code)
        if inline_run:
            refs.extend(_extract_shell_refs(inline_run.group(1), display_path, line_no))

    return ParsedWorkflowFile(
        path=display_path,
        has_bom=has_bom,
        line_count=len(lines),
        references=tuple(refs),
    )


def parse_workflow_file(path: Path, display_path: str | None = None) -> ParsedWorkflowFile:
    """Safely read and statically scan a single workflow YAML file."""
    shown = display_path if display_path is not None else redact_path(str(path))
    text, has_bom = read_bounded_utf8(
        path,
        max_bytes=MAX_WORKFLOW_BYTES,
        shown=shown,
        label="workflow file",
        not_found_label="Workflow path",
    )
    return parse_workflow_text(text, display_path=shown, has_bom=has_bom)


def collect_workflow_files(target: Path) -> list[Path]:
    """Resolve a workflow file or directory into a sorted list of YAML paths (Policy P1)."""
    shown = redact_path(str(target))
    resolved = safe_resolve(target)
    kind = path_kind(resolved, shown)
    if not kind:
        raise InputError(f"Workflow path not found: {shown}")
    if kind == "file":
        return [resolved]
    if kind == "dir":
        found: list[Path] = []
        for p in list_directory(resolved, shown):
            try:
                st = os.lstat(p)
            except OSError:
                continue
            if is_link_stat(st):
                continue
            if p.is_file() and p.suffix.lower() in {".yml", ".yaml"}:
                found.append(p)
        return found
    raise InputError(f"Unsupported workflow path: {shown}")
