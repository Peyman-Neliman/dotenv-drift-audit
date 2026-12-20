"""Core zero-leak drift auditing engine implementing rules DDA001-DDA007."""

from __future__ import annotations

from collections.abc import Sequence
from pathlib import Path

from dotenv_drift_audit import __version__
from dotenv_drift_audit.classifier import types_compatible
from dotenv_drift_audit.env_parser import parse_env_file
from dotenv_drift_audit.models import (
    TYPED_HINT_VALUES,
    AuditReport,
    Finding,
    InputError,
    ParsedEnvFile,
    ParsedWorkflowFile,
    Severity,
    ValueType,
)
from dotenv_drift_audit.redactor import REDACTED, redact_path
from dotenv_drift_audit.rules import RULES_BY_ID
from dotenv_drift_audit.workflow_parser import collect_workflow_files, parse_workflow_file

_SOURCE_PRIORITY: dict[str, int] = {
    "secrets": 0,
    "vars": 1,
    "env": 2,
    "shell": 3,
    "mapping": 4,
}

_SEVERITY_RANK: dict[Severity, int] = {
    Severity.ERROR: 0,
    Severity.WARNING: 1,
    Severity.INFO: 2,
}


def _resolve_input_path(raw: Path, resolved_base: Path | None) -> Path:
    if raw.is_absolute():
        return raw
    if resolved_base is not None:
        candidate = resolved_base / raw
        if candidate.exists():
            return candidate
    return raw


def _display_path(path: Path, resolved_base: Path | None) -> str:
    resolved = path.resolve()
    anchor = resolved_base if resolved_base is not None else Path.cwd().resolve()
    try:
        rel = resolved.relative_to(anchor)
        return rel.as_posix()
    except ValueError:
        return redact_path(str(resolved)).replace("\\", "/")


def _check_duplicates(
    parsed: ParsedEnvFile,
    ignored: frozenset[str],
    findings: list[Finding],
) -> None:
    rule = RULES_BY_ID["DDA004"]
    for key, dup_lines in sorted(parsed.duplicate_lines.items()):
        if key in ignored:
            continue
        first_line = parsed.first_line_by_key[key]
        for dup_line in dup_lines:
            findings.append(
                Finding(
                    rule_id=rule.rule_id,
                    severity=rule.default_severity,
                    path=parsed.path,
                    line=dup_line,
                    key=key,
                    message=f"Duplicate key definition (first defined at line {first_line}).",
                    remediation=rule.remediation,
                    evidence={
                        "first_line": first_line,
                        "duplicate_line": dup_line,
                    },
                )
            )


def _check_example_secrets(
    example: ParsedEnvFile,
    ignored: frozenset[str],
    findings: list[Finding],
) -> None:
    rule = RULES_BY_ID["DDA007"]
    for entry in example.entries:
        if entry.key in ignored or not entry.looks_like_secret:
            continue
        reason = entry.secret_reason or "secret_literal"
        findings.append(
            Finding(
                rule_id=rule.rule_id,
                severity=rule.default_severity,
                path=example.path,
                line=entry.line,
                key=entry.key,
                message=(
                    f"Potential secret literal committed in example (reason={reason}, {REDACTED})."
                ),
                remediation=rule.remediation,
                evidence={
                    "reason": reason,
                    "value_type": entry.value_type.value,
                    "redacted_value": REDACTED,
                },
            )
        )


def _check_env_against_example(
    example: ParsedEnvFile,
    target_env: ParsedEnvFile,
    ignored: frozenset[str],
    findings: list[Finding],
) -> None:
    # DDA001: Missing required keys
    r_missing = RULES_BY_ID["DDA001"]
    for key, ex_entry in example.effective_by_key.items():
        if key in ignored or key in target_env.effective_by_key:
            continue
        findings.append(
            Finding(
                rule_id=r_missing.rule_id,
                severity=r_missing.default_severity,
                path=target_env.path,
                line=1,
                key=key,
                message=f"Required key missing from env (declared at example:{ex_entry.line}).",
                remediation=r_missing.remediation,
                evidence={
                    "example_path": example.path,
                    "example_line": ex_entry.line,
                    "expected_type": ex_entry.value_type.value,
                },
            )
        )

    # DDA002: Undocumented extra keys
    r_extra = RULES_BY_ID["DDA002"]
    for key, env_entry in target_env.effective_by_key.items():
        if key in ignored or key in example.effective_by_key:
            continue
        findings.append(
            Finding(
                rule_id=r_extra.rule_id,
                severity=r_extra.default_severity,
                path=target_env.path,
                line=env_entry.line,
                key=key,
                message="Undocumented extra key not declared in example.",
                remediation=r_extra.remediation,
                evidence={
                    "actual_type": env_entry.value_type.value,
                    "example_path": example.path,
                },
            )
        )

    # DDA005: Empty or unresolved placeholder in active env
    r_placeholder = RULES_BY_ID["DDA005"]
    for key, env_entry in target_env.effective_by_key.items():
        if key in ignored:
            continue
        if env_entry.is_empty:
            findings.append(
                Finding(
                    rule_id=r_placeholder.rule_id,
                    severity=r_placeholder.default_severity,
                    path=target_env.path,
                    line=env_entry.line,
                    key=key,
                    message="Empty value in active env (type=empty).",
                    remediation=r_placeholder.remediation,
                    evidence={"actual_type": ValueType.EMPTY.value},
                )
            )
        elif env_entry.is_placeholder:
            findings.append(
                Finding(
                    rule_id=r_placeholder.rule_id,
                    severity=r_placeholder.default_severity,
                    path=target_env.path,
                    line=env_entry.line,
                    key=key,
                    message=(
                        f"Unresolved placeholder (type={env_entry.value_type.value}, {REDACTED})."
                    ),
                    remediation=r_placeholder.remediation,
                    evidence={
                        "actual_type": env_entry.value_type.value,
                        "redacted_value": REDACTED,
                    },
                )
            )

    # DDA003: Type mismatch against typed example hint
    r_type = RULES_BY_ID["DDA003"]
    for key, ex_entry in example.effective_by_key.items():
        if key in ignored or key not in target_env.effective_by_key:
            continue
        if ex_entry.value_type not in TYPED_HINT_VALUES:
            continue
        env_entry = target_env.effective_by_key[key]
        if env_entry.is_empty or env_entry.is_placeholder:
            continue
        if not types_compatible(ex_entry.value_type, env_entry.value_type):
            findings.append(
                Finding(
                    rule_id=r_type.rule_id,
                    severity=r_type.default_severity,
                    path=target_env.path,
                    line=env_entry.line,
                    key=key,
                    message=(
                        f"Type mismatch: expected={ex_entry.value_type.value}, "
                        f"actual={env_entry.value_type.value} ({REDACTED})."
                    ),
                    remediation=r_type.remediation,
                    evidence={
                        "expected_type": ex_entry.value_type.value,
                        "actual_type": env_entry.value_type.value,
                        "example_line": ex_entry.line,
                        "redacted_value": REDACTED,
                    },
                )
            )


def _check_workflows(
    example: ParsedEnvFile,
    workflows: Sequence[ParsedWorkflowFile],
    ignored: frozenset[str],
    findings: list[Finding],
) -> int:
    rule = RULES_BY_ID["DDA006"]
    unique_refs: set[str] = set()
    for wf in workflows:
        per_key_line: dict[str, int] = {}
        per_key_sources: dict[str, set[str]] = {}
        for ref in wf.references:
            unique_refs.add(ref.key)
            if ref.key in ignored or ref.key in example.effective_by_key:
                continue
            if ref.key not in per_key_line:
                per_key_line[ref.key] = ref.line
            per_key_sources.setdefault(ref.key, set()).add(ref.source)

        for key, first_line in sorted(per_key_line.items(), key=lambda kv: (kv[1], kv[0])):
            ordered_sources = sorted(
                per_key_sources[key], key=lambda s: (_SOURCE_PRIORITY.get(s, 99), s)
            )
            primary = ordered_sources[0]
            findings.append(
                Finding(
                    rule_id=rule.rule_id,
                    severity=rule.default_severity,
                    path=wf.path,
                    line=first_line,
                    key=key,
                    message=f"CI workflow reference ({primary}) missing from example.",
                    remediation=rule.remediation,
                    evidence={
                        "source": primary,
                        "sources": ",".join(ordered_sources),
                        "example_path": example.path,
                    },
                )
            )
    return len(unique_refs)


def audit_environment(
    example_path: Path,
    env_path: Path | None = None,
    workflow_paths: Sequence[Path] = (),
    strict: bool = False,
    ignore_keys: Sequence[str] = (),
    base_dir: Path | None = None,
) -> AuditReport:
    """Run a zero-leak drift audit across `.env.example`, `.env`, and CI workflows."""
    resolved_base: Path | None = None
    if base_dir is not None:
        if not base_dir.exists() or not base_dir.is_dir():
            raise InputError(f"Base directory not found: {redact_path(str(base_dir))}")
        resolved_base = base_dir.resolve()

    ex_actual = _resolve_input_path(example_path, resolved_base)
    ex_shown = _display_path(ex_actual, resolved_base)
    parsed_example = parse_env_file(ex_actual, display_path=ex_shown)

    parsed_env: ParsedEnvFile | None = None
    if env_path is not None:
        env_actual = _resolve_input_path(env_path, resolved_base)
        env_shown = _display_path(env_actual, resolved_base)
        parsed_env = parse_env_file(env_actual, display_path=env_shown)

    resolved_wf_files: list[Path] = []
    seen_wf_resolved: set[Path] = set()
    for wf_arg in workflow_paths:
        wf_actual = _resolve_input_path(wf_arg, resolved_base)
        for wf_file in collect_workflow_files(wf_actual):
            wf_res = wf_file.resolve()
            if wf_res not in seen_wf_resolved:
                seen_wf_resolved.add(wf_res)
                resolved_wf_files.append(wf_file)

    parsed_workflows: list[ParsedWorkflowFile] = [
        parse_workflow_file(wf, display_path=_display_path(wf, resolved_base))
        for wf in resolved_wf_files
    ]

    ignored_sorted = tuple(sorted({k.strip() for k in ignore_keys if k.strip()}))
    ignored_set = frozenset(ignored_sorted)

    findings: list[Finding] = []
    _check_duplicates(parsed_example, ignored_set, findings)
    _check_example_secrets(parsed_example, ignored_set, findings)

    if parsed_env is not None:
        _check_duplicates(parsed_env, ignored_set, findings)
        _check_env_against_example(parsed_example, parsed_env, ignored_set, findings)

    wf_ref_count = _check_workflows(parsed_example, parsed_workflows, ignored_set, findings)

    findings.sort(key=lambda f: (_SEVERITY_RANK[f.severity], f.rule_id, f.path, f.line, f.key))

    return AuditReport(
        tool_version=__version__,
        example_path=parsed_example.path,
        env_path=parsed_env.path if parsed_env is not None else None,
        workflow_paths=tuple(wf.path for wf in parsed_workflows),
        strict=strict,
        ignored_keys=ignored_sorted,
        example_key_count=len(parsed_example.effective_by_key),
        env_key_count=len(parsed_env.effective_by_key) if parsed_env is not None else 0,
        workflow_ref_count=wf_ref_count,
        findings=tuple(findings),
    )
