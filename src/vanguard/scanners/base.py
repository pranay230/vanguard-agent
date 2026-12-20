"""Base scanner adapter interface and safe subprocess runner."""

from __future__ import annotations

import shutil
import subprocess
import time
from abc import ABC, abstractmethod
from pathlib import Path

from vanguard.config import ScannerConfig
from vanguard.models import Finding, ScannerRunResult, TargetInventory


def normalize_rel_path(raw_path: str, root: Path) -> str:
    """Convert absolute or mixed-separator scanner paths into clean POSIX repo-relative paths."""
    cleaned = raw_path.strip()
    if not cleaned:
        return ""
    candidate = Path(cleaned)
    try:
        if candidate.is_absolute():
            return candidate.resolve().relative_to(root.resolve()).as_posix()
    except ValueError:
        pass
    # Checkov and similar tools emit leading-slash repo-relative paths like "/infra/main.tf".
    return cleaned.replace("\\", "/").removeprefix("./").lstrip("/")


def run_subprocess(
    cmd: list[str],
    cwd: Path,
    timeout_seconds: int = 120,
) -> subprocess.CompletedProcess[str]:
    """Execute a scanner binary safely without shell=True."""
    return subprocess.run(
        cmd,
        cwd=str(cwd),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout_seconds,
        shell=False,
        check=False,
    )


class ScannerAdapter(ABC):
    """Abstract base class for pluggable deterministic security scanners."""

    name: str
    binary: str

    def is_available(self) -> bool:
        return shutil.which(self.binary) is not None

    @abstractmethod
    def should_run(self, inventory: TargetInventory) -> bool:
        """Return True if the inventory contains relevant files for this scanner."""

    @abstractmethod
    def build_command(
        self,
        inventory: TargetInventory,
        cfg: ScannerConfig,
        repo_root: Path,
    ) -> list[str]:
        """Construct the scanner CLI command."""

    @abstractmethod
    def parse_output(
        self,
        stdout: str,
        stderr: str,
        repo_root: Path,
    ) -> list[Finding]:
        """Parse scanner JSON/SARIF output into normalized Finding objects."""

    def run(
        self,
        inventory: TargetInventory,
        cfg: ScannerConfig,
        timeout_seconds: int = 120,
    ) -> ScannerRunResult:
        if not cfg.enabled:
            return ScannerRunResult(scanner=self.name, status="skipped", message="Disabled in config.")
        if not self.should_run(inventory):
            return ScannerRunResult(
                scanner=self.name, status="skipped", message="No matching target files detected."
            )
        if not self.is_available():
            return ScannerRunResult(
                scanner=self.name,
                status="skipped",
                message=f"Binary '{self.binary}' not found on PATH.",
            )

        repo_root = Path(inventory.root).resolve()
        cmd = self.build_command(inventory, cfg, repo_root)
        start = time.monotonic()
        try:
            proc = run_subprocess(cmd, cwd=repo_root, timeout_seconds=timeout_seconds)
            findings = self.parse_output(proc.stdout, proc.stderr, repo_root)
            duration = round(time.monotonic() - start, 3)
            # Many scanners exit non-zero when findings are detected; only treat empty output + error as failure.
            if proc.returncode not in (0, 1, 2) and not findings and proc.stderr.strip():
                return ScannerRunResult(
                    scanner=self.name,
                    status="error",
                    duration_seconds=duration,
                    message=f"Exit {proc.returncode}: {proc.stderr.strip()[:500]}",
                )
            return ScannerRunResult(
                scanner=self.name,
                status="ok",
                findings=findings,
                duration_seconds=duration,
                message=f"Found {len(findings)} raw finding(s).",
            )
        except subprocess.TimeoutExpired:
            return ScannerRunResult(
                scanner=self.name,
                status="error",
                duration_seconds=round(time.monotonic() - start, 3),
                message=f"Timed out after {timeout_seconds}s.",
            )
        except Exception as exc:  # pragma: no cover - defensive boundary
            return ScannerRunResult(
                scanner=self.name,
                status="error",
                duration_seconds=round(time.monotonic() - start, 3),
                message=str(exc)[:500],
            )
