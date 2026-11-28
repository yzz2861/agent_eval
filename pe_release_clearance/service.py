"""核销判定服务。

判定原则：
1. 可信制品身份是前提：签名者可信、证书链锚定可信根、摘要与离线信任库一致。
2. 文件版本声明只证明“发的是哪个版本”，是文件属性；
   即使版本串自称长期保障，也不得当作保障证明。
3. 可使用许可必须覆盖该地区、在有效期内、由可信机构签发。
4. 长期保障地区必须另有独立的保障证据（维保/保障凭证），
   且保障覆盖期满足地区要求的最短天数。
"""

from __future__ import annotations

from datetime import date, timedelta
from typing import List, Optional, Sequence, Tuple

from .models import (
    AcceptanceLevel,
    License,
    LicenseKind,
    RegionPolicy,
    Release,
    TrustStore,
)
from .report import (
    ClearanceReport,
    Decision,
    ExpiryHandling,
    MissingProof,
    RegionReport,
)

# 文件属性声明中常见的“自称保障”字样，仅用于提示，不作凭证
_CLAIMED_GUARANTEE_FLAGS = {"long_term_servicing", "lts", "guaranteed", "serviceable"}


class ClearanceService:
    def __init__(self, trust_store: TrustStore):
        self._trust = trust_store

    def verify(
        self,
        release: Release,
        regions: Sequence[RegionPolicy],
        as_of: date,
    ) -> ClearanceReport:
        report = ClearanceReport(
            release_id=release.release_id,
            package_id=release.artifact.package_id,
            as_of=as_of,
        )
        identity_missing = self._check_artifact_identity(release)
        declaration_missing, declaration_notes = self._check_file_declarations(release)
        for region in regions:
            report.regions.append(
                self._verify_region(
                    release, region, as_of, identity_missing,
                    declaration_missing, declaration_notes,
                )
            )
        return report

    # ---- 共享证据：制品身份与文件版本声明 ----

    def _check_artifact_identity(self, release: Release) -> List[MissingProof]:
        artifact = release.artifact
        missing: List[MissingProof] = []
        if artifact.signer_thumbprint not in self._trust.trusted_signers:
            missing.append(MissingProof(
                "trusted_artifact_identity",
                f"签名证书指纹 {artifact.signer_thumbprint} 不在离线可信签名者列表内",
            ))
        if artifact.signer_chain:
            root = artifact.signer_chain[-1]
            if root not in self._trust.trusted_roots:
                missing.append(MissingProof(
                    "trusted_artifact_identity",
                    f"证书链根 {root} 未锚定到可信根",
                ))
        expected = self._trust.known_digests.get(artifact.package_id)
        if expected is not None and expected.lower() != artifact.sha256.lower():
            missing.append(MissingProof(
                "trusted_artifact_identity",
                f"制品摘要 {artifact.sha256} 与信任库登记值 {expected} 不一致",
            ))
        return missing

    def _check_file_declarations(
        self, release: Release
    ) -> Tuple[List[MissingProof], List[str]]:
        notes: List[str] = []
        if not release.file_declarations:
            return [MissingProof(
                "file_version_declaration",
                "缺少文件版本声明，无法确认本次发版的版本身份",
            )], notes
        claimed = {
            flag
            for decl in release.file_declarations
            for flag in decl.claimed_flags
        }
        if claimed & _CLAIMED_GUARANTEE_FLAGS:
            notes.append(
                "文件版本声明自称具备保障特性（"
                + ", ".join(sorted(claimed & _CLAIMED_GUARANTEE_FLAGS))
                + "），但文件属性不构成保障证明，长期保障仍须独立凭证"
            )
        return [], notes

    # ---- 地区级判定 ----

    def _verify_region(
        self,
        release: Release,
        region: RegionPolicy,
        as_of: date,
        identity_missing: List[MissingProof],
        declaration_missing: List[MissingProof],
        declaration_notes: List[str],
    ) -> RegionReport:
        report = RegionReport(
            region_id=region.region_id,
            region_name=region.name,
            acceptance_level=region.acceptance_level.value,
            decision=Decision.SETTLE_OK,
        )
        report.missing_proofs.extend(identity_missing)
        report.missing_proofs.extend(declaration_missing)
        report.notes.extend(declaration_notes)

        expiry_candidates: List[Tuple[date, str]] = []
        expired = False

        license_, license_problem = self._check_license(release, region, as_of)
        if license_problem is not None:
            report.missing_proofs.append(license_problem)
            if license_problem.proof == "usable_license_expired":
                expired = True
        if license_ is not None:
            expiry_candidates.append((license_.not_after, f"许可 {license_.license_id}"))

        if region.acceptance_level is AcceptanceLevel.LONG_TERM_GUARANTEE:
            guarantee, guarantee_problem, guarantee_expired = self._check_guarantee(
                release, region, as_of
            )
            if guarantee_problem is not None:
                report.missing_proofs.append(guarantee_problem)
            expired = expired or guarantee_expired
            if guarantee is not None:
                expiry_candidates.append(
                    (guarantee.support_until, f"保障凭证 {guarantee.evidence_id}")
                )

        report.expiry = self._build_expiry_handling(region, as_of, expiry_candidates)

        if expired:
            report.decision = Decision.EXPIRED
        elif report.missing_proofs:
            report.decision = Decision.SETTLE_BLOCKED
        return report

    def _check_license(
        self, release: Release, region: RegionPolicy, as_of: date
    ) -> Tuple[Optional[License], Optional[MissingProof]]:
        required_kind = (
            LicenseKind.GUARANTEE
            if region.acceptance_level is AcceptanceLevel.LONG_TERM_GUARANTEE
            else LicenseKind.TRIAL
        )
        candidates = [
            lic for lic in release.licenses
            if lic.region_id == region.region_id and lic.kind is required_kind
        ]
        if not candidates:
            return None, MissingProof(
                "usable_license",
                f"地区 {region.region_id} 缺少类型为 {required_kind.value} 的可使用许可",
            )
        for lic in candidates:
            if lic.issuer_thumbprint not in self._trust.trusted_license_issuers:
                continue
            if lic.valid_on(as_of):
                return lic, None
        expired = [lic for lic in candidates if lic.not_after < as_of]
        if expired:
            newest = max(expired, key=lambda lic: lic.not_after)
            return newest, MissingProof(
                "usable_license_expired",
                f"许可 {newest.license_id} 已于 {newest.not_after.isoformat()} 到期，"
                "须按到期处理执行，不得成交",
            )
        return None, MissingProof(
            "usable_license",
            "现有许可的签发机构不在可信列表内，许可不可采信",
        )

    def _check_guarantee(
        self, release: Release, region: RegionPolicy, as_of: date
    ):
        evidences = [
            ev for ev in release.guarantees
            if ev.package_id == release.artifact.package_id
            and ev.issuer_thumbprint in self._trust.trusted_guarantee_issuers
        ]
        if not evidences:
            return None, MissingProof(
                "long_term_guarantee_evidence",
                "缺少独立的长期保障凭证；文件版本声明等文件属性不能作为保障证明",
            ), False
        best = max(evidences, key=lambda ev: ev.support_until)
        if best.support_until < as_of:
            return best, MissingProof(
                "long_term_guarantee_expired",
                f"保障凭证 {best.evidence_id} 已于 {best.support_until.isoformat()} 到期",
            ), True
        if region.min_guarantee_days and release.release_date:
            required_until = release.release_date + timedelta(
                days=region.min_guarantee_days
            )
            if best.support_until < required_until:
                return best, MissingProof(
                    "long_term_guarantee_evidence",
                    f"保障仅覆盖至 {best.support_until.isoformat()}，"
                    f"低于地区要求的 {required_until.isoformat()}",
                ), False
        return best, None, False

    def _build_expiry_handling(
        self,
        region: RegionPolicy,
        as_of: date,
        expiry_candidates: List[Tuple[date, str]],
    ) -> ExpiryHandling:
        if region.acceptance_level is AcceptanceLevel.SHORT_TERM_TRIAL:
            on_expiry = "revoke_and_block_settlement"
            scope = "试用许可到期即吊销，该地区发版立即禁止独立成交"
        else:
            on_expiry = "suspend_settlement_until_renewed"
            scope = "保障或许可到期即暂停成交，续期凭证核销通过后恢复"
        if not expiry_candidates:
            return ExpiryHandling(None, None, on_expiry, scope + "；当前无在册凭证")
        nearest, label = min(expiry_candidates, key=lambda item: item[0])
        days = (nearest - as_of).days
        if days < 0:
            note = f"{label} 已到期 {-days} 天，{scope}"
        else:
            note = f"{label} 剩余 {days} 天到期，{scope}"
        return ExpiryHandling(nearest, days, on_expiry, note)

