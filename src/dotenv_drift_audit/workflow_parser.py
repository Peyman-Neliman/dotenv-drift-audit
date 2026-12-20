"""Pure-stdlib static CI workflow variable extractor (zero external YAML dependency).

Extracts references to `${{ secrets.KEY }}`, `${{ env.KEY }}`, `${{ vars.KEY }}`,
YAML `env:` mapping keys, and shell `$KEY` / `${KEY}` references inside `run:` steps.
"""

from __future__ import annotations

import re
from pathlib import Path

from dotenv_drift_audit.models import InputError, ParsedWorkflowFile, WorkflowRef
from dotenv_drift_audit.redactor import redact_path

MAX_WORKFLOW_BYTES = 5 * 1024 * 1024

_GHA_EXPR_BLOCK_RE = re.compile(r"\$\{\{(.*?)\}\}")
_GHA_CONTEXT_REF_RE = re.compile(r"\b(secrets|env|vars)\.([A-Za-z_][A-Za-z0-9_]*)\b")
_ENV_BLOCK_START_RE = re.compile(r"^(?:-\s+)?env\s*:\s*(?:#.*)?$")
_MAPPING_KEY_RE = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*)\s*:")
_RUN_BLOCK_START_RE = re.compile(r"^(?:-\s+)?run\s*:\s*[|>][+-]?\d*\s*(?:#.*)?$")
_RUN_INLINE_RE = re.compile(r"^(?:-\s+)?run\s*:\s*(.+)$")
_SHELL_BRACED_RE = re.compile(r"\$\{(?!\{)([A-Z_][A-Z0-9_]{1,})(?:[:?+-][^}]*)?\}")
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


def _extract_gha_refs(line: str, display_path: str, line_no: int) -> list[WorkflowRef]:
    refs: list[WorkflowRef] = []
    for block_match in _GHA_EXPR_BLOCK_RE.finditer(line):
        expr = block_match.group(1)
        for ref_match in _GHA_CONTEXT_REF_RE.finditer(expr):
            source, key = ref_match.group(1), ref_match.group(2)
            if not is_builtin_ci_key(key):
                refs.append(WorkflowRef(key=key, path=display_path, line=line_no, source=source))
    return refs


def _extract_shell_refs(line: str, display_path: str, line_no: int) -> list[WorkflowRef]:
    # Mask GitHub Actions `${{ ... }}` expressions before scanning shell `$VAR` / `${VAR}`
    cleaned = _GHA_EXPR_BLOCK_RE.sub(" ", line)
    refs: list[WorkflowRef] = []
    seen_on_line: set[str] = set()
    for pat in (_SHELL_BRACED_RE, _SHELL_PLAIN_RE):
        for match in pat.finditer(cleaned):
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
    if not path.exists():
        raise InputError(f"Workflow path not found: {shown}")
    if not path.is_file():
        raise InputError(f"Expected a workflow file: {shown}")

    try:
        size = path.stat().st_size
    except OSError as exc:
        raise InputError(f"Unable to stat workflow {shown}: {exc}") from exc

    if size > MAX_WORKFLOW_BYTES:
        raise InputError(
            f"Workflow file exceeds maximum supported size ({MAX_WORKFLOW_BYTES} bytes): {shown}"
        )

    try:
        raw_bytes = path.read_bytes()
    except OSError as exc:
        raise InputError(f"Unable to read workflow {shown}: {exc}") from exc

    if raw_bytes.startswith((b"\xff\xfe", b"\xfe\xff")):
        raise InputError(
            "Workflow file is not valid UTF-8 (it is UTF-16, typical of Windows "
            f"PowerShell 5.1 '>' or Out-File; re-save it as UTF-8): {shown}"
        )
    if b"\x00" in raw_bytes:
        raise InputError(f"Binary or null-byte content detected in workflow file: {shown}")

    has_bom = raw_bytes.startswith(b"\xef\xbb\xbf")
    payload = raw_bytes[3:] if has_bom else raw_bytes
    try:
        text = payload.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise InputError(f"Workflow file is not valid UTF-8: {shown}") from exc

    return parse_workflow_text(text, display_path=shown, has_bom=has_bom)


def collect_workflow_files(target: Path) -> list[Path]:
    """Resolve a workflow file or directory into a sorted list of YAML paths."""
    if not target.exists():
        raise InputError(f"Workflow path not found: {redact_path(str(target))}")
    if target.is_file():
        return [target]
    if target.is_dir():
        return sorted(
            p for p in target.iterdir() if p.is_file() and p.suffix.lower() in {".yml", ".yaml"}
        )
    raise InputError(f"Unsupported workflow path: {redact_path(str(target))}")
