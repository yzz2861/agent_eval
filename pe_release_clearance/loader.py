"""离线清单（JSON）加载：把清单文件还原为领域模型。"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Tuple, List

from .models import (
    AcceptanceLevel,
    ArtifactIdentity,
    FileVersionDeclaration,
    GuaranteeEvidence,
    License,
    LicenseKind,
    RegionPolicy,
    Release,
    TrustStore,
    parse_date,
)


def load_manifest(
    path: str,
) -> Tuple[Release, List[RegionPolicy], TrustStore]:
    data = json.loads(Path(path).read_text(encoding="utf-8"))

    trust = data.get("trust_store", {})
    trust_store = TrustStore(
        trusted_signers=frozenset(trust.get("trusted_signers", [])),
        trusted_roots=frozenset(trust.get("trusted_roots", [])),
        trusted_license_issuers=frozenset(trust.get("trusted_license_issuers", [])),
        trusted_guarantee_issuers=frozenset(trust.get("trusted_guarantee_issuers", [])),
        known_digests=dict(trust.get("known_digests", {})),
    )

    artifact_data = data["artifact"]
    artifact = ArtifactIdentity(
        package_id=artifact_data["package_id"],
        sha256=artifact_data["sha256"],
        signer_thumbprint=artifact_data["signer_thumbprint"],
        signer_chain=tuple(artifact_data.get("signer_chain", [])),
        signed_at=(
            parse_date(artifact_data["signed_at"])
            if artifact_data.get("signed_at")
            else None
        ),
    )

    release = Release(
        release_id=data["release_id"],
        artifact=artifact,
        file_declarations=tuple(
            FileVersionDeclaration(
                file_name=d["file_name"],
                file_version=d["file_version"],
                product_version=d.get("product_version", ""),
                claimed_flags=tuple(d.get("claimed_flags", [])),
            )
            for d in data.get("file_declarations", [])
        ),
        licenses=tuple(
            License(
                license_id=lic["license_id"],
                kind=LicenseKind(lic["kind"]),
                region_id=lic["region_id"],
                issuer_thumbprint=lic["issuer_thumbprint"],
                not_before=parse_date(lic["not_before"]),
                not_after=parse_date(lic["not_after"]),
            )
            for lic in data.get("licenses", [])
        ),
        guarantees=tuple(
            GuaranteeEvidence(
                evidence_id=ev["evidence_id"],
                package_id=ev["package_id"],
                issuer_thumbprint=ev["issuer_thumbprint"],
                support_until=parse_date(ev["support_until"]),
            )
            for ev in data.get("guarantees", [])
        ),
        release_date=(
            parse_date(data["release_date"]) if data.get("release_date") else None
        ),
    )

    regions = [
        RegionPolicy(
            region_id=r["region_id"],
            name=r["name"],
            acceptance_level=AcceptanceLevel(r["acceptance_level"]),
            min_guarantee_days=int(r.get("min_guarantee_days", 0)),
        )
        for r in data["regions"]
    ]
    return release, regions, trust_store

