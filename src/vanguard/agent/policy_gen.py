"""Natural-language / finding -> tested Conftest Rego or Kyverno YAML policy generator."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from vanguard.agent.llm import LLMClient
from vanguard.agent.prompts import POLICY_SYSTEM_PROMPT, build_policy_user_prompt

_FENCE_RE = re.compile(r"```(?:json)?\s*(.*?)\s*```", re.DOTALL)


def generate_policy(
    requirement: str,
    llm_client: LLMClient,
    engine: str = "conftest",
    output_dir: Path | None = None,
) -> dict[str, Any]:
    """Generate a policy file and unit test fixture from a plain-English requirement."""
    prompt = build_policy_user_prompt(requirement=requirement, engine=engine)
    raw = llm_client.generate(POLICY_SYSTEM_PROMPT, prompt).strip()
    fence = _FENCE_RE.search(raw)
    if fence:
        raw = fence.group(1).strip()
    payload: dict[str, Any] = json.loads(raw)

    if output_dir is not None:
        output_dir.mkdir(parents=True, exist_ok=True)
        policy_name = Path(str(payload.get("policy_filename", f"policy.{ 'rego' if engine == 'conftest' else 'yaml'}"))).name
        test_name = Path(str(payload.get("test_filename", f"policy_test.{ 'rego' if engine == 'conftest' else 'yaml'}"))).name
        (output_dir / policy_name).write_text(str(payload.get("policy_content", "")), encoding="utf-8")
        (output_dir / test_name).write_text(str(payload.get("test_content", "")), encoding="utf-8")
        payload["written_to"] = [str(output_dir / policy_name), str(output_dir / test_name)]

    return payload
