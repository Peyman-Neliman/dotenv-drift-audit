"""Typed, zero-leak data models for dotenv-drift-audit.

Raw secret values from `.env` or `.env.example` files are intentionally never stored
in any model field, ensuring zero-leak serialization across table, JSON, and SARIF.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum, IntEnum


class Severity(str, Enum):
    """Diagnostic severity level."""

    ERROR = "error"
    WARNING = "warning"
    INFO = "info"


class ExitCode(IntEnum):
    """Deterministic CLI exit codes."""

    CLEAN = 0
    DRIFT = 1
    ERROR = 2


class ValueType(str, Enum):
    """Abstract value type tag computed in memory without storing raw values."""

    EMPTY = "empty"
    BOOL = "bool"
    INT = "int"
    PORT = "port"
    FLOAT = "float"
    URL = "url"
    EMAIL = "email"
    PATH = "path"
    PLACEHOLDER = "placeholder"
    STRING = "string"


TYPED_HINT_VALUES: frozenset[ValueType] = frozenset(
    {
        ValueType.BOOL,
        ValueType.INT,
        ValueType.PORT,
        ValueType.FLOAT,
        ValueType.URL,
        ValueType.EMAIL,
        ValueType.PATH,
    }
)


class InputError(Exception):
    """Operational or file-reading error mapped cleanly to exit code 2."""


@dataclass(frozen=True)
class EnvEntry:
    """Zero-leak representation of a single key assignment in an env file."""

    key: str
    line: int
    value_type: ValueType
    is_empty: bool
    is_placeholder: bool
    looks_like_secret: bool
    secret_reason: str | None = None
    has_export_prefix: bool = False
    was_quoted: bool = False
    # v0.2.0 inline contract annotations & zero-leak boolean checks
    is_optional: bool = False
    declared_type: ValueType | None = None
    allowed_values: tuple[str, ...] = ()
    is_valid_port: bool = False
    enum_mismatch: bool = False


@dataclass(frozen=True)
class ParsedEnvFile:
    """Parsed metadata and zero-leak entries from a `.env` or `.env.example` file."""

    path: str
    has_bom: bool
    line_count: int
    entries: tuple[EnvEntry, ...]
    effective_by_key: dict[str, EnvEntry]
    first_line_by_key: dict[str, int]
    duplicate_lines: dict[str, tuple[int, ...]]


@dataclass(frozen=True)
class WorkflowRef:
    """Static environment variable reference extracted from a CI workflow file."""

    key: str
    path: str
    line: int
    source: str


@dataclass(frozen=True)
class ParsedWorkflowFile:
    """Parsed static variable references from a single CI workflow YAML file."""

    path: str
    has_bom: bool
    line_count: int
    references: tuple[WorkflowRef, ...]


@dataclass(frozen=True)
class ComposeVarRef:
    """Static environment variable reference extracted from a Docker Compose file."""

    key: str
    path: str
    line: int
    source: str
    service: str = ""


@dataclass(frozen=True)
class ComposeEnvFileRef:
    """Static `env_file` reference extracted from a Docker Compose service."""

    raw_path: str
    path: str
    line: int
    service: str
    required: bool = True


@dataclass(frozen=True)
class ComposeSecretLiteral:
    """Zero-leak record of a hardcoded secret literal inside Docker Compose `environment:`."""

    key: str
    path: str
    line: int
    service: str
    reason: str


@dataclass(frozen=True)
class ParsedComposeFile:
    """Parsed static variable, env_file, and secret-literal metadata from a compose file."""

    path: str
    source_dir: str
    has_bom: bool
    line_count: int
    var_refs: tuple[ComposeVarRef, ...]
    env_files: tuple[ComposeEnvFileRef, ...]
    secret_literals: tuple[ComposeSecretLiteral, ...]


@dataclass(frozen=True)
class RuleSpec:
    """Metadata describing a built-in diagnostic rule (DDA001-DDA008)."""

    rule_id: str
    title: str
    default_severity: Severity
    category: str
    summary: str
    remediation: str
    help_uri: str


@dataclass(frozen=True)
class Finding:
    """A single zero-leak audit finding."""

    rule_id: str
    severity: Severity
    path: str
    line: int
    key: str
    message: str
    remediation: str
    evidence: dict[str, str | int | bool] = field(default_factory=dict)


@dataclass(frozen=True)
class AuditReport:
    """Complete deterministic audit result."""

    tool_version: str
    example_path: str
    env_path: str | None
    workflow_paths: tuple[str, ...]
    strict: bool
    ignored_keys: tuple[str, ...]
    example_key_count: int
    env_key_count: int
    workflow_ref_count: int
    findings: tuple[Finding, ...]
    compose_paths: tuple[str, ...] = ()
    compose_ref_count: int = 0
    disabled_rules: tuple[str, ...] = ()

    @property
    def error_count(self) -> int:
        return sum(1 for f in self.findings if f.severity is Severity.ERROR)

    @property
    def warning_count(self) -> int:
        return sum(1 for f in self.findings if f.severity is Severity.WARNING)

    @property
    def info_count(self) -> int:
        return sum(1 for f in self.findings if f.severity is Severity.INFO)

    @property
    def exit_code(self) -> ExitCode:
        if self.error_count > 0:
            return ExitCode.DRIFT
        if self.strict and self.warning_count > 0:
            return ExitCode.DRIFT
        return ExitCode.CLEAN

    @property
    def status_label(self) -> str:
        if self.exit_code is ExitCode.DRIFT:
            return "FAIL"
        if self.warning_count > 0:
            return "WARN"
        return "PASS"
