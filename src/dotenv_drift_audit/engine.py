"""Core zero-leak drift auditing engine implementing rules DDA001-DDA008."""

from __future__ import annotations

from collections.abc import Sequence
from pathlib import Path

from dotenv_drift_audit import __version__
from dotenv_drift_audit._paths import is_network_path, path_kind, safe_resolve
from dotenv_drift_audit.classifier import types_compatible
from dotenv_drift_audit.compose_parser import collect_compose_files, parse_compose_file
from dotenv_drift_audit.env_parser import parse_env_file
from dotenv_drift_audit.models import (
    TYPED_HINT_VALUES,
    AuditReport,
    Finding,
    InputError,
    ParsedComposeFile,
    ParsedEnvFile,
    ParsedWorkflowFile,
    Severity,
    ValueType,
)
from dotenv_drift_audit.redactor import REDACTED, redact_path, sanitize_output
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
    raw_str = str(raw)
    if is_network_path(raw_str):
        raise InputError(
            f"Refusing to access network or remote path (offline read-only policy): "
            f"{redact_path(raw_str)}"
        )
    if raw.is_absolute():
        return safe_resolve(raw)
    if resolved_base is not None:
        candidate = safe_resolve(resolved_base / raw)
        if path_kind(candidate, redact_path(raw_str)):
            return candidate
    return safe_resolve(raw)


def _display_path(path: Path, resolved_base: Path | None) -> str:
    resolved = safe_resolve(path)
    anchor = resolved_base if resolved_base is not None else safe_resolve(Path.cwd())
    try:
        rel = resolved.relative_to(anchor)
        return sanitize_output(rel.as_posix())
    except ValueError:
        return sanitize_output(redact_path(str(resolved)).replace("\\", "/"))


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
    # DDA001: Missing required keys (keys annotated with `# @optional` are exempt)
    r_missing = RULES_BY_ID["DDA001"]
    for key, ex_entry in example.effective_by_key.items():
        if key in ignored or key in target_env.effective_by_key or ex_entry.is_optional:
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
                    "expected_type": (
                        ex_entry.declared_type.value
                        if ex_entry.declared_type is not None
                        else ex_entry.value_type.value
                    ),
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

    # DDA005: Empty or unresolved placeholder in active env (`# @optional` exempts empty)
    r_placeholder = RULES_BY_ID["DDA005"]
    for key, env_entry in target_env.effective_by_key.items():
        if key in ignored:
            continue
        ex_for_key = example.effective_by_key.get(key)
        if env_entry.is_empty:
            if ex_for_key is not None and ex_for_key.is_optional:
                continue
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

    # DDA003: Type, port, or @enum mismatch against example hint / inline annotations
    r_type = RULES_BY_ID["DDA003"]
    for key, ex_entry in example.effective_by_key.items():
        if key in ignored or key not in target_env.effective_by_key:
            continue
        env_entry = target_env.effective_by_key[key]
        if env_entry.is_empty or env_entry.is_placeholder:
            continue

        if ex_entry.allowed_values and env_entry.enum_mismatch:
            allowed_label = ",".join(ex_entry.allowed_values)
            findings.append(
                Finding(
                    rule_id=r_type.rule_id,
                    severity=r_type.default_severity,
                    path=target_env.path,
                    line=env_entry.line,
                    key=key,
                    message=(f"Enum mismatch: expected one of [{allowed_label}] ({REDACTED})."),
                    remediation=r_type.remediation,
                    evidence={
                        "expected_enum": allowed_label,
                        "actual_type": env_entry.value_type.value,
                        "example_line": ex_entry.line,
                        "redacted_value": REDACTED,
                    },
                )
            )
            continue

        expected_type = (
            ex_entry.declared_type if ex_entry.declared_type is not None else ex_entry.value_type
        )
        if expected_type is ValueType.PORT:
            if not env_entry.is_valid_port:
                findings.append(
                    Finding(
                        rule_id=r_type.rule_id,
                        severity=r_type.default_severity,
                        path=target_env.path,
                        line=env_entry.line,
                        key=key,
                        message=(
                            f"Type mismatch: expected=port (1..65535), "
                            f"actual={env_entry.value_type.value} ({REDACTED})."
                        ),
                        remediation=r_type.remediation,
                        evidence={
                            "expected_type": ValueType.PORT.value,
                            "actual_type": env_entry.value_type.value,
                            "example_line": ex_entry.line,
                            "redacted_value": REDACTED,
                        },
                    )
                )
            continue

        if expected_type not in TYPED_HINT_VALUES:
            continue
        if not types_compatible(expected_type, env_entry.value_type):
            findings.append(
                Finding(
                    rule_id=r_type.rule_id,
                    severity=r_type.default_severity,
                    path=target_env.path,
                    line=env_entry.line,
                    key=key,
                    message=(
                        f"Type mismatch: expected={expected_type.value}, "
                        f"actual={env_entry.value_type.value} ({REDACTED})."
                    ),
                    remediation=r_type.remediation,
                    evidence={
                        "expected_type": expected_type.value,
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


def _check_compose_files(
    example: ParsedEnvFile,
    compose_files: Sequence[ParsedComposeFile],
    ignored: frozenset[str],
    findings: list[Finding],
) -> int:
    rule = RULES_BY_ID["DDA008"]
    unique_refs: set[str] = set()
    for cf in compose_files:
        per_key_line: dict[str, int] = {}
        per_key_sources: dict[str, set[str]] = {}
        per_key_service: dict[str, str] = {}
        for ref in cf.var_refs:
            unique_refs.add(ref.key)
            if ref.key in ignored or ref.key in example.effective_by_key:
                continue
            if ref.key not in per_key_line:
                per_key_line[ref.key] = ref.line
                per_key_service[ref.key] = ref.service
            per_key_sources.setdefault(ref.key, set()).add(ref.source)

        for key, first_line in sorted(per_key_line.items(), key=lambda kv: (kv[1], kv[0])):
            sources_sorted = sorted(per_key_sources[key])
            primary = sources_sorted[0]
            svc = per_key_service[key]
            svc_note = f", service={svc}" if svc else ""
            findings.append(
                Finding(
                    rule_id=rule.rule_id,
                    severity=Severity.ERROR,
                    path=cf.path,
                    line=first_line,
                    key=key,
                    message=(
                        f"Docker Compose variable reference ({primary}{svc_note}) "
                        "missing from example."
                    ),
                    remediation=rule.remediation,
                    evidence={
                        "kind": "undocumented_var",
                        "source": primary,
                        "sources": ",".join(sources_sorted),
                        "service": svc,
                        "example_path": example.path,
                    },
                )
            )

        for sec in cf.secret_literals:
            if sec.key in ignored:
                continue
            findings.append(
                Finding(
                    rule_id=rule.rule_id,
                    severity=Severity.ERROR,
                    path=cf.path,
                    line=sec.line,
                    key=sec.key,
                    message=(
                        f"Hardcoded secret literal in Docker Compose environment "
                        f"(service={sec.service}, reason={sec.reason}, {REDACTED})."
                    ),
                    remediation=rule.remediation,
                    evidence={
                        "kind": "hardcoded_secret",
                        "service": sec.service,
                        "reason": sec.reason,
                        "redacted_value": REDACTED,
                    },
                )
            )

        for ef in cf.env_files:
            if not ef.required or "${" in ef.raw_path or "$" in ef.raw_path:
                continue
            safe_ef_label = sanitize_output(redact_path(ef.raw_path))
            if is_network_path(ef.raw_path):
                findings.append(
                    Finding(
                        rule_id=rule.rule_id,
                        severity=Severity.WARNING,
                        path=cf.path,
                        line=ef.line,
                        key=f"env_file:{ef.service}",
                        message=(
                            f"Docker Compose env_file targets a network path "
                            f"(service={ef.service}); refusing network probe."
                        ),
                        remediation=rule.remediation,
                        evidence={
                            "kind": "network_env_file",
                            "service": ef.service,
                        },
                    )
                )
                continue
            base_dir_for_ef = Path(cf.source_dir) if cf.source_dir else Path.cwd()
            ef_candidate = Path(ef.raw_path)
            if not ef_candidate.is_absolute():
                ef_candidate = base_dir_for_ef / ef_candidate
            try:
                ef_resolved = safe_resolve(ef_candidate)
            except InputError:
                findings.append(
                    Finding(
                        rule_id=rule.rule_id,
                        severity=Severity.WARNING,
                        path=cf.path,
                        line=ef.line,
                        key=f"env_file:{ef.service}",
                        message=(
                            f"Docker Compose env_file resolves to a disallowed network path "
                            f"(service={ef.service})."
                        ),
                        remediation=rule.remediation,
                        evidence={
                            "kind": "network_env_file",
                            "service": ef.service,
                        },
                    )
                )
                continue
            try:
                problem = "" if path_kind(ef_resolved, safe_ef_label) == "file" else "not found"
            except InputError:
                problem = "not accessible"
            if problem:
                findings.append(
                    Finding(
                        rule_id=rule.rule_id,
                        severity=Severity.WARNING,
                        path=cf.path,
                        line=ef.line,
                        key=f"env_file:{ef.service}",
                        message=(
                            f"Docker Compose env_file {problem}: {safe_ef_label} "
                            f"(service={ef.service})."
                        ),
                        remediation=rule.remediation,
                        evidence={
                            "kind": "missing_env_file",
                            "service": ef.service,
                            "env_file": safe_ef_label,
                        },
                    )
                )

    return len(unique_refs)


def audit_environment(
    example_path: Path,
    env_path: Path | None = None,
    workflow_paths: Sequence[Path] = (),
    compose_paths: Sequence[Path] = (),
    strict: bool = False,
    ignore_keys: Sequence[str] = (),
    disabled_rules: Sequence[str] = (),
    base_dir: Path | None = None,
) -> AuditReport:
    """Run a zero-leak drift audit across `.env.example`, `.env`, CI workflows, and Compose."""
    normalized_disabled: list[str] = []
    for raw_rule in disabled_rules:
        rid = raw_rule.strip().upper()
        if not rid:
            continue
        if rid not in RULES_BY_ID:
            valid = ", ".join(sorted(RULES_BY_ID))
            raise InputError(f"Unknown rule ID in --disable: '{raw_rule}'. Valid rules: {valid}")
        if rid not in normalized_disabled:
            normalized_disabled.append(rid)
    disabled_tuple = tuple(sorted(normalized_disabled))
    disabled_set = frozenset(disabled_tuple)

    resolved_base: Path | None = None
    if base_dir is not None:
        base_resolved = safe_resolve(base_dir)
        shown_base = redact_path(str(base_dir))
        if path_kind(base_resolved, shown_base) != "dir":
            raise InputError(f"Base directory not found: {shown_base}")
        resolved_base = base_resolved

    ex_actual = _resolve_input_path(example_path, resolved_base)
    ex_shown = _display_path(ex_actual, resolved_base)
    parsed_example = parse_env_file(ex_actual, display_path=ex_shown)

    enum_contracts = {
        k: e.allowed_values for k, e in parsed_example.effective_by_key.items() if e.allowed_values
    }

    parsed_env: ParsedEnvFile | None = None
    if env_path is not None:
        env_actual = _resolve_input_path(env_path, resolved_base)
        env_shown = _display_path(env_actual, resolved_base)
        parsed_env = parse_env_file(
            env_actual,
            display_path=env_shown,
            enum_contracts=enum_contracts or None,
        )

    resolved_wf_files: list[Path] = []
    seen_wf_resolved: set[Path] = set()
    for wf_arg in workflow_paths:
        wf_actual = _resolve_input_path(wf_arg, resolved_base)
        for wf_file in collect_workflow_files(wf_actual):
            wf_res = safe_resolve(wf_file)
            if wf_res not in seen_wf_resolved:
                seen_wf_resolved.add(wf_res)
                resolved_wf_files.append(wf_file)

    parsed_workflows: list[ParsedWorkflowFile] = [
        parse_workflow_file(wf, display_path=_display_path(wf, resolved_base))
        for wf in resolved_wf_files
    ]

    resolved_compose_files: list[Path] = []
    seen_compose_resolved: set[Path] = set()
    for cf_arg in compose_paths:
        cf_actual = _resolve_input_path(cf_arg, resolved_base)
        for cf_file in collect_compose_files(cf_actual):
            cf_res = safe_resolve(cf_file)
            if cf_res not in seen_compose_resolved:
                seen_compose_resolved.add(cf_res)
                resolved_compose_files.append(cf_file)

    parsed_compose: list[ParsedComposeFile] = [
        parse_compose_file(cf, display_path=_display_path(cf, resolved_base))
        for cf in resolved_compose_files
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
    compose_ref_count = _check_compose_files(parsed_example, parsed_compose, ignored_set, findings)

    if disabled_set:
        findings = [f for f in findings if f.rule_id not in disabled_set]

    findings.sort(key=lambda f: (_SEVERITY_RANK[f.severity], f.rule_id, f.path, f.line, f.key))

    return AuditReport(
        tool_version=__version__,
        example_path=parsed_example.path,
        env_path=parsed_env.path if parsed_env is not None else None,
        workflow_paths=tuple(wf.path for wf in parsed_workflows),
        compose_paths=tuple(cf.path for cf in parsed_compose),
        strict=strict,
        ignored_keys=ignored_sorted,
        disabled_rules=disabled_tuple,
        example_key_count=len(parsed_example.effective_by_key),
        env_key_count=len(parsed_env.effective_by_key) if parsed_env is not None else 0,
        workflow_ref_count=wf_ref_count,
        compose_ref_count=compose_ref_count,
        findings=tuple(findings),
    )
