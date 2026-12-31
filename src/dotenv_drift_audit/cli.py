"""Command-line interface for dotenv-drift-audit."""

from __future__ import annotations

import argparse
import contextlib
import errno
import os
import sys
from collections.abc import Sequence
from pathlib import Path

from dotenv_drift_audit import __version__
from dotenv_drift_audit.engine import audit_environment
from dotenv_drift_audit.formatters import (
    render_json,
    render_rules_json,
    render_rules_table,
    render_sarif,
    render_table,
)
from dotenv_drift_audit.models import ExitCode, InputError
from dotenv_drift_audit.redactor import redact_text
from dotenv_drift_audit.rules import RULES


def configure_utf8_streams() -> None:
    """Ensure stdout and stderr emit UTF-8 cleanly on Windows cp1252 consoles."""
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if callable(reconfigure):
            with contextlib.suppress(OSError):
                reconfigure(encoding="utf-8", errors="replace")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="dotenv-drift-audit",
        description=(
            "Zero-leak, read-only CLI comparing .env, .env.example, and CI workflows for "
            "missing, extra, or type-mismatched environment variables without ever printing "
            "secret values."
        ),
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"dotenv-drift-audit {__version__}",
    )

    subparsers = parser.add_subparsers(dest="subcommand")

    # audit subcommand
    audit_p = subparsers.add_parser(
        "audit",
        help="Audit .env.example, optional .env, and optional CI workflows (read-only, zero-leak).",
    )
    audit_p.add_argument(
        "--example",
        required=True,
        type=Path,
        metavar="FILE",
        help="Path to the template/contract file (e.g., .env.example).",
    )
    audit_p.add_argument(
        "--env",
        type=Path,
        default=None,
        metavar="FILE",
        help="Optional path to the target .env file to compare against --example.",
    )
    audit_p.add_argument(
        "--workflow",
        action="extend",
        nargs="+",
        type=Path,
        default=[],
        metavar="FILE_OR_DIR",
        help="Optional CI workflow YAML file(s) or directory (e.g., .github/workflows).",
    )
    audit_p.add_argument(
        "--compose",
        action="extend",
        nargs="+",
        type=Path,
        default=[],
        metavar="FILE_OR_DIR",
        help="Optional Docker Compose YAML file(s) or directory (e.g., docker-compose.yml).",
    )
    audit_p.add_argument(
        "--format",
        choices=("table", "json", "sarif"),
        default="table",
        help="Output format: table, json, or sarif (default: table).",
    )
    audit_p.add_argument(
        "--strict",
        action="store_true",
        help="Treat warning findings (DDA002, DDA004, DDA005, DDA008) as failures (exit code 1).",
    )
    audit_p.add_argument(
        "--ignore-key",
        action="extend",
        nargs="+",
        default=[],
        metavar="KEY",
        help="Environment variable key name(s) to exclude from audit checks.",
    )
    audit_p.add_argument(
        "--disable",
        action="extend",
        nargs="+",
        default=[],
        metavar="RULE_ID",
        help="Rule ID(s) to disable (e.g., DDA002 DDA005).",
    )
    audit_p.add_argument(
        "--base-dir",
        type=Path,
        default=None,
        metavar="DIR",
        help="Base directory used to resolve relative paths and normalize reported file paths.",
    )

    # rules subcommand
    rules_p = subparsers.add_parser(
        "rules",
        help="List all built-in diagnostic rules (DDA001-DDA008).",
    )
    rules_p.add_argument(
        "--format",
        choices=("table", "json"),
        default="table",
        help="Output format for rules catalog (default: table).",
    )

    # version subcommand
    subparsers.add_parser(
        "version",
        help="Print dotenv-drift-audit version.",
    )

    return parser


def _is_closed_pipe(exc: BaseException) -> bool:
    """Windows reports a reader that went away as EINVAL instead of EPIPE."""
    return isinstance(exc, BrokenPipeError) or (
        os.name == "nt" and isinstance(exc, OSError) and exc.errno == errno.EINVAL
    )


def _discard_stdout() -> None:
    """Point stdout at the null device so the interpreter's exit flush cannot fail again."""
    with contextlib.suppress(OSError, ValueError):
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())


def main(argv: Sequence[str] | None = None) -> int:
    """Run the dotenv-drift-audit CLI and return a deterministic exit code."""
    try:
        code = _run(argv)
        # stdout is block-buffered on a pipe: flush here, or a closed reader only surfaces at
        # interpreter shutdown as exit code 120 plus an "Exception ignored" message.
        sys.stdout.flush()
        return code
    except Exception as exc:
        if _is_closed_pipe(exc):
            _discard_stdout()
            return int(ExitCode.ERROR)
        # Last-resort guard: a traceback exits 1, which callers read as "drift found", and leaks
        # home paths from frame filenames. Report a redacted one-liner and exit 2.
        detail = " ".join(redact_text(str(exc)).split())[:300]
        print(f"ERROR: internal error ({type(exc).__name__}): {detail}", file=sys.stderr)
        return int(ExitCode.ERROR)


def _run(argv: Sequence[str] | None) -> int:
    configure_utf8_streams()
    parser = build_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        return int(exc.code) if isinstance(exc.code, int) else int(ExitCode.ERROR)

    if args.subcommand is None:
        parser.print_help()
        return int(ExitCode.ERROR)

    if args.subcommand == "version":
        print(f"dotenv-drift-audit {__version__}")
        return int(ExitCode.CLEAN)

    if args.subcommand == "rules":
        if args.format == "json":
            print(render_rules_json(RULES))
        else:
            print(render_rules_table(RULES))
        return int(ExitCode.CLEAN)

    try:
        report = audit_environment(
            example_path=args.example,
            env_path=args.env,
            workflow_paths=args.workflow,
            compose_paths=args.compose,
            strict=args.strict,
            ignore_keys=args.ignore_key,
            disabled_rules=args.disable,
            base_dir=args.base_dir,
        )
    except InputError as exc:
        print(f"ERROR: {redact_text(str(exc))}", file=sys.stderr)
        return int(ExitCode.ERROR)

    if args.format == "json":
        print(render_json(report))
    elif args.format == "sarif":
        print(render_sarif(report))
    else:
        print(render_table(report))
    return int(report.exit_code)
