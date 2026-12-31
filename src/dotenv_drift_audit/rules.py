"""Built-in diagnostic rule catalog (DDA001-DDA008) for dotenv-drift-audit."""

from __future__ import annotations

from dotenv_drift_audit.models import RuleSpec, Severity

_BASE_DOC_URI = "https://github.com/Peyman-Neliman/dotenv-drift-audit#diagnostic-rules"

RULES: tuple[RuleSpec, ...] = (
    RuleSpec(
        rule_id="DDA001",
        title="Missing Required Environment Variable",
        default_severity=Severity.ERROR,
        category="contract",
        summary=(
            "A key declared in .env.example is missing from the target .env file, "
            "which can cause runtime startup failures or fallback misconfiguration."
        ),
        remediation=(
            "Add the missing key to your target .env file with an appropriate value, "
            "or remove obsolete keys from .env.example."
        ),
        help_uri=f"{_BASE_DOC_URI}-dda001",
    ),
    RuleSpec(
        rule_id="DDA002",
        title="Undocumented Extra Environment Variable",
        default_severity=Severity.WARNING,
        category="contract",
        summary=(
            "A key present in the target .env file is not declared in .env.example, "
            "causing silent schema drift across developer machines and deployments."
        ),
        remediation=(
            "Document the key in .env.example using a safe placeholder or typed example, "
            "or remove the stale key from .env."
        ),
        help_uri=f"{_BASE_DOC_URI}-dda002",
    ),
    RuleSpec(
        rule_id="DDA003",
        title="Environment Variable Value Type Mismatch",
        default_severity=Severity.ERROR,
        category="type-safety",
        summary=(
            "The target .env value's inferred type disagrees with the non-placeholder typed hint "
            "in .env.example (e.g., string where int, bool, url, email, or path is expected)."
        ),
        remediation=(
            "Update the target .env value to match the expected type declared in .env.example, "
            "or revise the example hint if the contract changed."
        ),
        help_uri=f"{_BASE_DOC_URI}-dda003",
    ),
    RuleSpec(
        rule_id="DDA004",
        title="Duplicate Key Definition",
        default_severity=Severity.WARNING,
        category="hygiene",
        summary=(
            "The same environment variable key is defined multiple times within a single "
            ".env or .env.example file, making effective runtime precedence ambiguous."
        ),
        remediation="Consolidate duplicate definitions so each key appears exactly once per file.",
        help_uri=f"{_BASE_DOC_URI}-dda004",
    ),
    RuleSpec(
        rule_id="DDA005",
        title="Empty or Unresolved Placeholder Value",
        default_severity=Severity.WARNING,
        category="readiness",
        summary=(
            "A key in the active .env file has an empty value or an unresolved template "
            "placeholder (such as CHANGEME, TODO, your_..., or <...>)."
        ),
        remediation=(
            "Populate the key with a real environment-specific value in your local .env file "
            "or pass --ignore-key for intentionally optional variables."
        ),
        help_uri=f"{_BASE_DOC_URI}-dda005",
    ),
    RuleSpec(
        rule_id="DDA006",
        title="Undocumented CI Workflow Variable Reference",
        default_severity=Severity.ERROR,
        category="ci-drift",
        summary=(
            "A CI workflow statically references an environment variable or secret "
            "(secrets.*, env.*, vars.*, env: mapping, or shell $KEY) not declared in .env.example."
        ),
        remediation=(
            "Declare the referenced variable in .env.example using a safe placeholder "
            "so local and CI contracts stay aligned, or exclude CI-only keys via --ignore-key."
        ),
        help_uri=f"{_BASE_DOC_URI}-dda006",
    ),
    RuleSpec(
        rule_id="DDA007",
        title="Potential Real Secret Committed in Example File",
        default_severity=Severity.ERROR,
        category="security",
        summary=(
            "A value inside .env.example matches a known provider token format, private key "
            "header, embedded credential, or high-entropy literal on a secret-named key."
        ),
        remediation=(
            "Rotate the exposed credential immediately, scrub it from git history if committed, "
            "and replace it in .env.example with a clear placeholder such as your_api_key_here."
        ),
        help_uri=f"{_BASE_DOC_URI}-dda007",
    ),
    RuleSpec(
        rule_id="DDA008",
        title="Docker Compose Environment Drift or Hardcoded Secret",
        default_severity=Severity.ERROR,
        category="compose-drift",
        summary=(
            "A docker-compose.yml references an environment variable missing from .env.example, "
            "declares a missing env_file, or hardcodes a plaintext secret inside environment:."
        ),
        remediation=(
            "Declare referenced compose variables in .env.example, fix missing env_file paths, "
            "and replace hardcoded secrets in docker-compose.yml with ${VAR} references."
        ),
        help_uri=f"{_BASE_DOC_URI}-dda008",
    ),
)

RULES_BY_ID: dict[str, RuleSpec] = {r.rule_id: r for r in RULES}
