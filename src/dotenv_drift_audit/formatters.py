"""Zero-leak output formatters for dotenv-drift-audit: ASCII table, JSON, and SARIF 2.1.0."""

from __future__ import annotations

import json
from typing import Any

from dotenv_drift_audit.models import AuditReport, RuleSpec, Severity
from dotenv_drift_audit.redactor import sanitize_output
from dotenv_drift_audit.rules import RULES

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
TOOL_INFO_URI = "https://github.com/Peyman-Neliman/dotenv-drift-audit"


def _sarif_level(severity: Severity) -> str:
    if severity is Severity.ERROR:
        return "error"
    if severity is Severity.WARNING:
        return "warning"
    return "note"


def render_table(report: AuditReport) -> str:
    """Render a deterministic, zero-leak ASCII table for terminals and CI logs."""
    env_label = report.env_path if report.env_path is not None else "<none>"
    keys_label = (
        f"{report.env_key_count}/{report.example_key_count}"
        if report.env_path is not None
        else f"{report.example_key_count}"
    )
    compose_seg = f" | compose={len(report.compose_paths)}" if report.compose_paths else ""
    safe_ex = sanitize_output(report.example_path)
    safe_env = sanitize_output(env_label)
    lines: list[str] = [
        f"dotenv-drift-audit v{report.tool_version} | example={safe_ex} | "
        f"env={safe_env} | workflows={len(report.workflow_paths)}{compose_seg} | "
        f"keys={keys_label}"
    ]

    if not report.findings:
        lines.append(
            "PASS: 0 error(s), 0 warning(s) - environment contract in sync (0 secret values shown)."
        )
        return "\n".join(lines)

    rows = [
        (
            f.severity.value.upper(),
            f.rule_id,
            # Joined afterwards: `keycloak.yml:12` as one string looks like a secret assignment.
            f"{sanitize_output(f.path)}:{f.line}",
            sanitize_output(f.key),
            sanitize_output(f.message),
        )
        for f in report.findings
    ]

    headers = ("SEVERITY", "RULE", "LOCATION", "KEY", "MESSAGE")
    widths = [max(len(headers[i]), *(len(r[i]) for r in rows)) for i in range(4)]

    header_line = (
        f"{headers[0]:<{widths[0]}}  {headers[1]:<{widths[1]}}  "
        f"{headers[2]:<{widths[2]}}  {headers[3]:<{widths[3]}}  {headers[4]}"
    )
    max_row_len = max(
        len(header_line),
        *(widths[0] + widths[1] + widths[2] + widths[3] + 8 + len(r[4]) for r in rows),
    )
    sep_line = "-" * min(120, max(max_row_len, 78))

    lines.append(sep_line)
    lines.append(header_line)
    lines.append(sep_line)

    for sev, rule_id, loc, key, msg in rows:
        lines.append(
            f"{sev:<{widths[0]}}  {rule_id:<{widths[1]}}  "
            f"{loc:<{widths[2]}}  {key:<{widths[3]}}  {msg}"
        )

    lines.append(sep_line)
    mode = " (strict)" if report.strict and report.exit_code != 0 else ""
    lines.append(
        f"{report.status_label}{mode}: {report.error_count} error(s), "
        f"{report.warning_count} warning(s) - zero raw secret values printed."
    )
    return "\n".join(lines)


def render_json(report: AuditReport) -> str:
    """Render deterministic schema-versioned zero-leak JSON output."""
    targets: dict[str, Any] = {
        "example": sanitize_output(report.example_path),
        "env": sanitize_output(report.env_path) if report.env_path is not None else None,
        "workflows": [sanitize_output(p) for p in report.workflow_paths],
    }
    summary: dict[str, Any] = {
        "example_keys": report.example_key_count,
        "env_keys": report.env_key_count,
        "workflow_files": len(report.workflow_paths),
        "workflow_refs": report.workflow_ref_count,
        "total_findings": len(report.findings),
        "errors": report.error_count,
        "warnings": report.warning_count,
        "infos": report.info_count,
    }
    if report.compose_paths:
        targets["compose"] = [sanitize_output(p) for p in report.compose_paths]
        summary["compose_files"] = len(report.compose_paths)
        summary["compose_refs"] = report.compose_ref_count

    payload: dict[str, Any] = {
        "schema_version": "1.0",
        "tool": "dotenv-drift-audit",
        "tool_version": report.tool_version,
        "status": report.status_label,
        "exit_code": int(report.exit_code),
        "strict": report.strict,
        "targets": targets,
        "ignored_keys": list(report.ignored_keys),
        "summary": summary,
        "findings": [
            {
                "rule_id": f.rule_id,
                "severity": f.severity.value,
                "path": sanitize_output(f.path),
                "line": f.line,
                "key": sanitize_output(f.key),
                "message": sanitize_output(f.message),
                "remediation": sanitize_output(f.remediation),
                "evidence": {
                    k: sanitize_output(v) if isinstance(v, str) else v
                    for k, v in f.evidence.items()
                },
            }
            for f in report.findings
        ],
    }
    if report.disabled_rules:
        payload["disabled_rules"] = list(report.disabled_rules)
    return json.dumps(payload, indent=2, ensure_ascii=False)


def render_sarif(report: AuditReport) -> str:
    """Render zero-leak SARIF 2.1.0 output compatible with GitHub Code Scanning."""
    sarif_rules = [
        {
            "id": r.rule_id,
            "name": "".join(word.capitalize() for word in r.title.replace("-", " ").split()),
            "shortDescription": {"text": r.title},
            "fullDescription": {"text": r.summary},
            "help": {"text": r.remediation},
            "helpUri": r.help_uri,
            "defaultConfiguration": {"level": _sarif_level(r.default_severity)},
            "properties": {"tags": ["dotenv", "security", "configuration", r.category]},
        }
        for r in RULES
    ]

    results: list[dict[str, Any]] = []
    for f in report.findings:
        props: dict[str, Any] = {
            "key": sanitize_output(f.key),
            "remediation": sanitize_output(f.remediation),
        }
        if f.evidence:
            props["evidence"] = {
                k: sanitize_output(v) if isinstance(v, str) else v for k, v in f.evidence.items()
            }

        results.append(
            {
                "ruleId": f.rule_id,
                "level": _sarif_level(f.severity),
                "message": {"text": sanitize_output(f"[{f.key}] {f.message}")},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": sanitize_output(f.path.replace("\\", "/"))},
                            "region": {"startLine": max(1, f.line)},
                        }
                    }
                ],
                "properties": props,
            }
        )

    sarif_doc: dict[str, Any] = {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "dotenv-drift-audit",
                        "version": report.tool_version,
                        "informationUri": TOOL_INFO_URI,
                        "rules": sarif_rules,
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(sarif_doc, indent=2, ensure_ascii=False)


def render_rules_table(rules: tuple[RuleSpec, ...] = RULES) -> str:
    """Render all built-in DDA001-DDA008 diagnostic rules as a readable table."""
    id_w = max(len("RULE"), *(len(r.rule_id) for r in rules))
    sev_w = max(len("SEVERITY"), *(len(r.default_severity.value.upper()) for r in rules))
    cat_w = max(len("CATEGORY"), *(len(r.category) for r in rules))

    header = f"{'RULE':<{id_w}}  {'SEVERITY':<{sev_w}}  {'CATEGORY':<{cat_w}}  TITLE"
    max_len = max(
        len(header),
        *(id_w + sev_w + cat_w + 6 + len(r.title) for r in rules),
    )
    sep = "-" * max(max_len, 76)
    lines = [header, sep]
    for r in rules:
        lines.append(
            f"{r.rule_id:<{id_w}}  {r.default_severity.value.upper():<{sev_w}}  "
            f"{r.category:<{cat_w}}  {r.title}"
        )
    return "\n".join(lines)


def render_rules_json(rules: tuple[RuleSpec, ...] = RULES) -> str:
    """Render all built-in DDA001-DDA007 diagnostic rules as schema-versioned JSON."""
    payload = {
        "schema_version": "1.0",
        "tool": "dotenv-drift-audit",
        "rules": [
            {
                "rule_id": r.rule_id,
                "title": r.title,
                "default_severity": r.default_severity.value,
                "category": r.category,
                "summary": r.summary,
                "remediation": r.remediation,
                "help_uri": r.help_uri,
            }
            for r in rules
        ],
    }
    return json.dumps(payload, indent=2, ensure_ascii=False)
