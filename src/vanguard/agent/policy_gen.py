"""Natural-language / finding -> tested Conftest Rego or Kyverno YAML policy generator."""

from __future__ import annotations

import json
import re
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Any

import yaml

from vanguard.agent.llm import LLMClient
from vanguard.agent.prompts import POLICY_SYSTEM_PROMPT, build_policy_user_prompt

_FENCE_RE = re.compile(r"```(?:json)?\s*(.*?)\s*```", re.DOTALL)


def generate_policy(
    requirement: str,
    llm_client: LLMClient,
    engine: str = "conftest",
    output_dir: Path | None = None,
    require_validation: bool = False,
) -> dict[str, Any]:
    """Generate a policy file and unit test fixture from a plain-English requirement."""
    prompt = build_policy_user_prompt(requirement=requirement, engine=engine)
    raw = llm_client.generate(POLICY_SYSTEM_PROMPT, prompt).strip()
    fence = _FENCE_RE.search(raw)
    if fence:
        raw = fence.group(1).strip()
    payload: dict[str, Any] = json.loads(raw)

    if engine not in {"conftest", "kyverno"}:
        raise ValueError(f"Unsupported policy engine: {engine}")
    policy_name = Path(str(payload.get("policy_filename") or ("policy.rego" if engine == "conftest" else "policy.yaml"))).name
    test_name = Path(str(payload.get("test_filename") or ("policy_test.rego" if engine == "conftest" else "kyverno-test.yaml"))).name
    if not policy_name or not test_name or policy_name == test_name:
        raise ValueError("Generated policy and test must use distinct file names.")
    policy_content = str(payload.get("policy_content") or "")
    test_content = str(payload.get("test_content") or "")
    if not policy_content.strip() or not test_content.strip():
        raise ValueError("Generated policy and test contents must both be non-empty.")

    validator = shutil.which("conftest" if engine == "conftest" else "kyverno")
    validation = {"status": "skipped", "reason": f"{engine} binary not found on PATH."}
    if validator:
        with tempfile.TemporaryDirectory(prefix="vanguard-policy-") as temp_dir:
            temp_root = Path(temp_dir)
            policy_path = temp_root / policy_name
            test_path = temp_root / test_name
            policy_path.write_text(policy_content, encoding="utf-8")
            test_path.write_text(test_content, encoding="utf-8")
            if engine == "kyverno":
                list(yaml.safe_load_all(policy_content))
                list(yaml.safe_load_all(test_content))
                cmd = [validator, "test", str(test_path)]
            else:
                cmd = [validator, "verify", "--policy", str(temp_root)]
            proc = subprocess.run(
                cmd, cwd=temp_root, capture_output=True, text=True,
                encoding="utf-8", errors="replace", timeout=60, shell=False, check=False,
            )
            if proc.returncode != 0:
                detail = (proc.stderr or proc.stdout).strip()[:1000]
                raise RuntimeError(f"Generated {engine} policy validation failed: {detail}")
            validation = {"status": "passed", "command": cmd[1:]}
    elif engine == "kyverno":
        list(yaml.safe_load_all(policy_content))
        list(yaml.safe_load_all(test_content))
        validation = {"status": "syntax-only", "reason": "kyverno binary not found on PATH."}

    if require_validation and validation["status"] != "passed":
        raise RuntimeError(f"Policy validation required but unavailable: {validation.get('reason', validation['status'])}")

    if output_dir is not None:
        output_dir.mkdir(parents=True, exist_ok=True)
        (output_dir / policy_name).write_text(policy_content, encoding="utf-8")
        (output_dir / test_name).write_text(test_content, encoding="utf-8")
        payload["written_to"] = [str(output_dir / policy_name), str(output_dir / test_name)]

    payload["validation"] = validation
    return payload
