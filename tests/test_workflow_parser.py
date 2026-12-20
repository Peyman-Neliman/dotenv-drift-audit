"""Tests for pure-stdlib static CI workflow reference extractor."""

from __future__ import annotations

from pathlib import Path

import pytest

from dotenv_drift_audit import workflow_parser
from dotenv_drift_audit.models import InputError
from dotenv_drift_audit.workflow_parser import (
    collect_workflow_files,
    is_builtin_ci_key,
    parse_workflow_file,
    parse_workflow_text,
)


def test_parse_workflow_extracts_gha_expressions_env_mappings_and_shell_refs() -> None:
    wf_yaml = """
name: CI Pipeline
on: push

env:
  TOP_LEVEL_VAR: enabled
  PYTHONUTF8: "1"

jobs:
  build:
    runs-on: ubuntu-latest
    env:
      JOB_API_URL: ${{ vars.JOB_API_URL }}
    steps:
      - name: Check conditional expression
        if: ${{ secrets.STRIPE_KEY != '' && env.FEATURE_FLAG == 'on' }}
        env:
          STEP_TOKEN: ${{ secrets.GITHUB_TOKEN }}
          CUSTOM_SECRET: ${{ secrets.CUSTOM_SECRET }} # inline yaml comment
        run: |
          # shell comment with $IGNORED_COMMENT_VAR
          echo "Running with $SHELL_PLAIN_VAR and ${SHELL_BRACED_VAR:-default}"
          echo "Builtins: $PATH $HOME $GITHUB_SHA $RUNNER_OS"
          echo "Expr inside run: ${{ vars.RUN_BLOCK_VAR }}"
      - name: Single line run
        run: ./deploy.sh --key "$INLINE_RUN_VAR" --url "${INLINE_URL}"
"""
    parsed = parse_workflow_text(wf_yaml, display_path=".github/workflows/ci.yml")
    refs = {(r.key, r.source) for r in parsed.references}

    assert ("TOP_LEVEL_VAR", "mapping") in refs
    assert ("JOB_API_URL", "mapping") in refs
    assert ("JOB_API_URL", "vars") in refs
    assert ("STRIPE_KEY", "secrets") in refs
    assert ("FEATURE_FLAG", "env") in refs
    assert ("STEP_TOKEN", "mapping") in refs
    assert ("CUSTOM_SECRET", "mapping") in refs
    assert ("CUSTOM_SECRET", "secrets") in refs
    assert ("SHELL_PLAIN_VAR", "shell") in refs
    assert ("SHELL_BRACED_VAR", "shell") in refs
    assert ("RUN_BLOCK_VAR", "vars") in refs
    assert ("INLINE_RUN_VAR", "shell") in refs
    assert ("INLINE_URL", "shell") in refs

    # Built-ins and comments must never pollute references
    all_keys = {r.key for r in parsed.references}
    assert "PYTHONUTF8" not in all_keys
    assert "GITHUB_TOKEN" not in all_keys
    assert "GITHUB_SHA" not in all_keys
    assert "RUNNER_OS" not in all_keys
    assert "PATH" not in all_keys
    assert "HOME" not in all_keys
    assert "IGNORED_COMMENT_VAR" not in all_keys


def test_builtin_ci_key_helper() -> None:
    assert is_builtin_ci_key("GITHUB_TOKEN") is True
    assert is_builtin_ci_key("GITHUB_WORKSPACE") is True
    assert is_builtin_ci_key("RUNNER_TEMP") is True
    assert is_builtin_ci_key("ACTIONS_RUNTIME_URL") is True
    assert is_builtin_ci_key("APP_PORT") is False


def test_parse_workflow_file_bom_and_directory_collection(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    wf_dir = tmp_path / ".github" / "workflows"
    wf_dir.mkdir(parents=True)
    wf1 = wf_dir / "a.yml"
    wf2 = wf_dir / "b.yaml"
    ignored = wf_dir / "README.txt"

    wf1.write_bytes(b"\xef\xbb\xbfname: A\r\nenv:\r\n  VAR_A: '${{ vars.VAR_A }} # literal'\r\n")
    wf2.write_text("name: B\njobs:\n  t:\n    steps:\n      - run: echo $VAR_B\n", encoding="utf-8")
    ignored.write_text("not yaml", encoding="utf-8")

    collected = collect_workflow_files(wf_dir)
    assert collected == [wf1, wf2]
    assert collect_workflow_files(wf1) == [wf1]

    parsed1 = parse_workflow_file(wf1, display_path="a.yml")
    assert parsed1.has_bom is True
    assert {r.key for r in parsed1.references} == {"VAR_A"}

    with pytest.raises(InputError, match="Workflow path not found"):
        collect_workflow_files(tmp_path / "nope.yml")

    with pytest.raises(InputError, match="Workflow path not found"):
        parse_workflow_file(tmp_path / "nope.yml")

    with pytest.raises(InputError, match="Expected a workflow file"):
        parse_workflow_file(wf_dir)

    bin_wf = tmp_path / "bin.yml"
    bin_wf.write_bytes(b"name: x\x00y")
    with pytest.raises(InputError, match="Binary or null-byte"):
        parse_workflow_file(bin_wf)

    bad_utf8 = tmp_path / "bad.yml"
    bad_utf8.write_bytes(b"\xff\xfe")
    with pytest.raises(InputError, match="not valid UTF-8"):
        parse_workflow_file(bad_utf8)

    monkeypatch.setattr(workflow_parser, "MAX_WORKFLOW_BYTES", 4)
    with pytest.raises(InputError, match="exceeds maximum supported size"):
        parse_workflow_file(wf2)
