"""Cross-tool finding normalization and deduplication engine."""

from __future__ import annotations

import hashlib
import re

from vanguard.models import Category, Finding, Severity

# Maps overlapping scanner-specific rule IDs to canonical Vanguard IDs.
CANONICAL_RULE_MAP: dict[str, tuple[str, Category]] = {
    # Unrestricted SSH ingress
    "AVD-AWS-0107": ("NET-PUBLIC-INGRESS", Category.NETWORK),
    "CKV_AWS_24": ("NET-PUBLIC-SSH", Category.NETWORK),
    "VGD-NET-001": ("NET-PUBLIC-SSH", Category.NETWORK),
    # Unrestricted RDP ingress
    "CKV_AWS_25": ("NET-PUBLIC-RDP", Category.NETWORK),
    "VGD-NET-002": ("NET-PUBLIC-RDP", Category.NETWORK),
    # S3 encryption
    "AVD-AWS-0088": ("ENC-S3-ENCRYPTION", Category.ENCRYPTION),
    "CKV_AWS_19": ("ENC-S3-ENCRYPTION", Category.ENCRYPTION),
    # S3 public access block
    "AVD-AWS-0086": ("PUB-S3-BLOCK-PUBLIC", Category.PUBLIC_EXPOSURE),
    "AVD-AWS-0087": ("PUB-S3-BLOCK-PUBLIC", Category.PUBLIC_EXPOSURE),
    "CKV_AWS_20": ("PUB-S3-BLOCK-PUBLIC", Category.PUBLIC_EXPOSURE),
    "CKV2_AWS_6": ("PUB-S3-BLOCK-PUBLIC", Category.PUBLIC_EXPOSURE),
    # S3 versioning / logging
    "AVD-AWS-0090": ("LOG-S3-VERSIONING", Category.LOGGING),
    "CKV_AWS_21": ("LOG-S3-VERSIONING", Category.LOGGING),
    "AVD-AWS-0089": ("LOG-S3-ACCESS-LOG", Category.LOGGING),
    "CKV_AWS_18": ("LOG-S3-ACCESS-LOG", Category.LOGGING),
    # K8s privileged containers
    "KSV017": ("K8S-PRIVILEGED", Category.KUBERNETES),
    "CKV_K8S_16": ("K8S-PRIVILEGED", Category.KUBERNETES),
    "VGD-K8S-001": ("K8S-PRIVILEGED", Category.KUBERNETES),
    "C-0057": ("K8S-PRIVILEGED", Category.KUBERNETES),
    "disallow-privileged-containers/check-privileged": ("K8S-PRIVILEGED", Category.KUBERNETES),
    # K8s runAsNonRoot
    "KSV012": ("K8S-RUN-AS-NONROOT", Category.KUBERNETES),
    "CKV_K8S_23": ("K8S-RUN-AS-NONROOT", Category.KUBERNETES),
    "VGD-K8S-002": ("K8S-RUN-AS-NONROOT", Category.KUBERNETES),
    "C-0013": ("K8S-RUN-AS-NONROOT", Category.KUBERNETES),
    "require-run-as-nonroot/check-runasnonroot": ("K8S-RUN-AS-NONROOT", Category.KUBERNETES),
    # Prowler common cloud checks
    "ec2_securitygroup_allow_ingress_from_internet_to_tcp_port_22": ("NET-PUBLIC-SSH", Category.NETWORK),
    "ec2_securitygroup_allow_ingress_from_internet_to_tcp_port_3389": ("NET-PUBLIC-RDP", Category.NETWORK),
    "s3_bucket_default_encryption": ("ENC-S3-ENCRYPTION", Category.ENCRYPTION),
    "s3_bucket_public_access": ("PUB-S3-BLOCK-PUBLIC", Category.PUBLIC_EXPOSURE),
    # K8s readOnlyRootFilesystem
    "KSV014": ("K8S-READONLY-ROOTFS", Category.KUBERNETES),
    "CKV_K8S_22": ("K8S-READONLY-ROOTFS", Category.KUBERNETES),
    # Trivy 0.7x short IDs (without AVD- prefix)
    "AWS-0107": ("NET-PUBLIC-INGRESS", Category.NETWORK),
    "AWS-0088": ("ENC-S3-ENCRYPTION", Category.ENCRYPTION),
    "AWS-0132": ("ENC-S3-KMS", Category.ENCRYPTION),
    "AWS-0086": ("PUB-S3-BLOCK-PUBLIC", Category.PUBLIC_EXPOSURE),
    "AWS-0087": ("PUB-S3-BLOCK-PUBLIC", Category.PUBLIC_EXPOSURE),
    "AWS-0091": ("PUB-S3-BLOCK-PUBLIC", Category.PUBLIC_EXPOSURE),
    "AWS-0093": ("PUB-S3-BLOCK-PUBLIC", Category.PUBLIC_EXPOSURE),
    "AWS-0090": ("LOG-S3-VERSIONING", Category.LOGGING),
    "AWS-0089": ("LOG-S3-ACCESS-LOG", Category.LOGGING),
    "KSV-0017": ("K8S-PRIVILEGED", Category.KUBERNETES),
    "KSV-0012": ("K8S-RUN-AS-NONROOT", Category.KUBERNETES),
    "KSV-0014": ("K8S-READONLY-ROOTFS", Category.KUBERNETES),
    "DS-0002": ("CTR-USER-NONROOT", Category.CONTAINER),
    # Dockerfile running as root
    "AVD-DS-0002": ("CTR-USER-NONROOT", Category.CONTAINER),
    "CKV_DOCKER_3": ("CTR-USER-NONROOT", Category.CONTAINER),
}

_STOPWORDS_RE = re.compile(r"[^a-z0-9]+")


def infer_canonical_id(finding: Finding) -> tuple[str | None, Category]:
    """Return canonical ID and refined category if known or inferable from message."""
    if finding.rule_id in CANONICAL_RULE_MAP:
        return CANONICAL_RULE_MAP[finding.rule_id]

    title_lower = finding.title.lower()
    if "privileged" in title_lower and finding.category in {Category.KUBERNETES, Category.CONTAINER, Category.MISCONFIG}:
        return "K8S-PRIVILEGED", Category.KUBERNETES
    if "runasnonroot" in title_lower or ("run as non-root" in title_lower and "container" in title_lower):
        return "K8S-RUN-AS-NONROOT", Category.KUBERNETES
    if "port 22" in title_lower and "0.0.0.0/0" in title_lower:
        return "NET-PUBLIC-SSH", Category.NETWORK
    if "port 3389" in title_lower and "0.0.0.0/0" in title_lower:
        return "NET-PUBLIC-RDP", Category.NETWORK
    if finding.is_secret:
        return f"SEC-{finding.rule_id.upper()}", Category.SECRET
    return None, finding.category


def compute_fingerprint(finding: Finding) -> str:
    """Build a deterministic fingerprint that merges overlapping findings on the same target."""
    file_norm = finding.file_path.replace("\\", "/").lower()
    key_id = finding.canonical_id or finding.rule_id
    # Coarse line bucket (5-line window) lets scanners pointing at block start vs attribute line merge.
    if finding.canonical_id:
        resource = (finding.resource or "").strip().lower()
        if resource:
            location = f"{file_norm}:{resource}"
        else:
            # Preserve distinct instances when adapters do not supply a resource name.
            location = f"{file_norm}:{(finding.start_line - 1) // 5}"
        raw = f"{key_id}|{location}"
    else:
        bucket = (finding.start_line - 1) // 5
        title_slug = _STOPWORDS_RE.sub("-", finding.title.lower()).strip("-")[:48]
        raw = f"{key_id}|{file_norm}|{bucket}|{title_slug}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]


def normalize_and_deduplicate(findings: list[Finding]) -> list[Finding]:
    """Enrich with canonical IDs, compute fingerprints, and merge duplicate findings."""
    merged: dict[str, Finding] = {}

    for original in findings:
        f = original.model_copy(deep=True)
        canonical_id, category = infer_canonical_id(f)
        f.canonical_id = f.canonical_id or canonical_id
        f.category = category
        f.fingerprint = compute_fingerprint(f)

        existing = merged.get(f.fingerprint)
        if existing is None:
            merged[f.fingerprint] = f
            continue

        # Merge tool attribution, rule IDs, highest severity, and richest metadata.
        for tool in f.tools:
            if tool not in existing.tools:
                existing.tools.append(tool)
        for rid in f.rule_ids:
            if rid not in existing.rule_ids:
                existing.rule_ids.append(rid)
        if f.severity.rank > existing.severity.rank:
            existing.severity = f.severity
        if f.start_line < existing.start_line or (existing.start_line == 1 and f.start_line > 1):
            existing.start_line = f.start_line
        existing.end_line = max(existing.end_line, f.end_line)
        if not existing.resource and f.resource:
            existing.resource = f.resource
        if len(f.remediation_hint) > len(existing.remediation_hint):
            existing.remediation_hint = f.remediation_hint
        if not existing.reference_url and f.reference_url:
            existing.reference_url = f.reference_url
        if len(f.description) > len(existing.description):
            existing.description = f.description
        existing.is_secret = existing.is_secret or f.is_secret
        existing.secret_redacted = existing.secret_redacted or f.secret_redacted

    return sorted(
        merged.values(),
        key=lambda x: (-x.severity.rank, x.file_path, x.start_line, x.rule_id),
    )


def severity_meets_threshold(severity: Severity, threshold: Severity) -> bool:
    return severity.rank >= threshold.rank
