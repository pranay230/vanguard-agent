"""Scanner adapter registry and parallel runner."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor

from vanguard.config import VanguardConfig
from vanguard.models import ScannerRunResult, TargetInventory
from vanguard.scanners.base import ScannerAdapter
from vanguard.scanners.checkov import CheckovAdapter
from vanguard.scanners.conftest import ConftestAdapter
from vanguard.scanners.gitleaks import GitleaksAdapter
from vanguard.scanners.kubescape import KubescapeAdapter
from vanguard.scanners.kyverno import KyvernoAdapter
from vanguard.scanners.prowler import ProwlerAdapter
from vanguard.scanners.tflint import TFLintAdapter
from vanguard.scanners.trivy import TrivyAdapter


def default_adapters() -> list[ScannerAdapter]:
    return [
        TrivyAdapter(),
        CheckovAdapter(),
        ConftestAdapter(),
        KyvernoAdapter(),
        GitleaksAdapter(),
        TFLintAdapter(),
        KubescapeAdapter(),
        ProwlerAdapter(),
    ]


def run_scanners(
    inventory: TargetInventory,
    config: VanguardConfig,
    adapters: list[ScannerAdapter] | None = None,
) -> list[ScannerRunResult]:
    selected = adapters if adapters is not None else default_adapters()

    def _exec(adapter: ScannerAdapter) -> ScannerRunResult:
        cfg = config.scanners.get(adapter.name)
        from vanguard.config import ScannerConfig

        return adapter.run(
            inventory=inventory,
            cfg=cfg or ScannerConfig(),
            timeout_seconds=config.timeout_seconds,
        )

    with ThreadPoolExecutor(max_workers=max(1, len(selected))) as pool:
        return list(pool.map(_exec, selected))
