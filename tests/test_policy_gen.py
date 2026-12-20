"""Tests for policy generation validation behavior."""

from pathlib import Path

import pytest

from vanguard.agent.llm import ScriptedMockClient
from vanguard.agent.policy_gen import generate_policy


def _client() -> ScriptedMockClient:
    return ScriptedMockClient([{
        "policy_filename": "deny_public.rego",
        "policy_content": "package main\ndeny contains \"public\" if { input.public }\n",
        "test_filename": "deny_public_test.rego",
        "test_content": "package main\ntest_deny if { deny contains \"public\" with input as {\"public\": true} }\n",
        "explanation": "test policy",
    }])


def test_policy_generation_marks_missing_validator_and_writes_files(tmp_path: Path, monkeypatch):
    monkeypatch.setattr("vanguard.agent.policy_gen.shutil.which", lambda _name: None)
    out = tmp_path / "policies"
    result = generate_policy("Deny public", _client(), output_dir=out)
    assert result["validation"]["status"] == "skipped"
    assert (out / "deny_public.rego").is_file()
    assert (out / "deny_public_test.rego").is_file()


def test_policy_generation_can_require_real_validation(tmp_path: Path, monkeypatch):
    monkeypatch.setattr("vanguard.agent.policy_gen.shutil.which", lambda _name: None)
    out = tmp_path / "policies"
    with pytest.raises(RuntimeError, match="validation required"):
        generate_policy("Deny public", _client(), output_dir=out, require_validation=True)
    assert not out.exists()


def test_policy_validation_failure_does_not_write_output(tmp_path: Path, monkeypatch):
    monkeypatch.setattr("vanguard.agent.policy_gen.shutil.which", lambda _name: "conftest")
    monkeypatch.setattr(
        "vanguard.agent.policy_gen.subprocess.run",
        lambda *_args, **_kwargs: type("Proc", (), {"returncode": 1, "stderr": "invalid Rego", "stdout": ""})(),
    )
    out = tmp_path / "policies"
    with pytest.raises(RuntimeError, match="validation failed"):
        generate_policy("Deny public", _client(), output_dir=out)
    assert not out.exists()
