"""核销服务的单元测试。"""

import unittest
from datetime import date

from pe_release_clearance.models import (
    AcceptanceLevel,
    ArtifactIdentity,
    FileVersionDeclaration,
    GuaranteeEvidence,
    License,
    LicenseKind,
    RegionPolicy,
    Release,
    TrustStore,
)
from pe_release_clearance.report import Decision
from pe_release_clearance.service import ClearanceService

AS_OF = date(2026, 11, 29)

TRUST = TrustStore(
    trusted_signers=frozenset({"THUMB-SIGNER-01"}),
    trusted_roots=frozenset({"THUMB-ROOT-CA"}),
    trusted_license_issuers=frozenset({"THUMB-LIC-AUTH"}),
    trusted_guarantee_issuers=frozenset({"THUMB-GUAR-AUTH"}),
    known_digests={"pkg-1": "a" * 64},
)

REGIONS = [
    RegionPolicy("region-north", "北区", AcceptanceLevel.LONG_TERM_GUARANTEE, 1825),
    RegionPolicy("region-island", "离岛区", AcceptanceLevel.SHORT_TERM_TRIAL),
]


def make_release(**overrides):
    artifact = overrides.pop(
        "artifact",
        ArtifactIdentity(
            package_id="pkg-1",
            sha256="a" * 64,
            signer_thumbprint="THUMB-SIGNER-01",
            signer_chain=("THUMB-SIGNER-01", "THUMB-ROOT-CA"),
        ),
    )
    defaults = dict(
        release_id="REL-1",
        artifact=artifact,
        release_date=date(2026, 11, 1),
        file_declarations=(
            FileVersionDeclaration("netio.sys", "10.0.22631.1"),
        ),
        licenses=(
            License("LIC-G", LicenseKind.GUARANTEE, "region-north",
                    "THUMB-LIC-AUTH", date(2026, 1, 1), date(2031, 12, 31)),
            License("LIC-T", LicenseKind.TRIAL, "region-island",
                    "THUMB-LIC-AUTH", date(2026, 11, 1), date(2026, 12, 31)),
        ),
        guarantees=(
            GuaranteeEvidence("EV-1", "pkg-1", "THUMB-GUAR-AUTH",
                              date(2031, 10, 31)),
        ),
    )
    defaults.update(overrides)
    return Release(**defaults)


def region_report(report, region_id):
    return next(r for r in report.regions if r.region_id == region_id)


class ClearanceServiceTest(unittest.TestCase):
    def setUp(self):
        self.service = ClearanceService(TRUST)

    def test_both_regions_settle_ok(self):
        report = self.service.verify(make_release(), REGIONS, AS_OF)
        for region in report.regions:
            self.assertIs(region.decision, Decision.SETTLE_OK, region.region_id)
            self.assertEqual(region.missing_proofs, [])

    def test_file_attributes_are_not_guarantee_proof(self):
        release = make_release(
            guarantees=(),
            file_declarations=(
                FileVersionDeclaration(
                    "netio.sys", "10.0.22631.1",
                    claimed_flags=("long_term_servicing",),
                ),
            ),
        )
        report = self.service.verify(release, REGIONS, AS_OF)
        north = region_report(report, "region-north")
        self.assertIs(north.decision, Decision.SETTLE_BLOCKED)
        proofs = {m.proof for m in north.missing_proofs}
        self.assertIn("long_term_guarantee_evidence", proofs)
        self.assertTrue(any("文件属性" in n for n in north.notes))
        island = region_report(report, "region-island")
        self.assertIs(island.decision, Decision.SETTLE_OK)

    def test_trial_license_expired_triggers_expiry_handling(self):
        report = self.service.verify(make_release(), REGIONS, date(2027, 1, 15))
        island = region_report(report, "region-island")
        self.assertIs(island.decision, Decision.EXPIRED)
        self.assertEqual(island.expiry.on_expiry, "revoke_and_block_settlement")
        self.assertLess(island.expiry.days_remaining, 0)
        proofs = {m.proof for m in island.missing_proofs}
        self.assertIn("usable_license_expired", proofs)

    def test_untrusted_signer_blocks_both_regions(self):
        release = make_release(
            artifact=ArtifactIdentity(
                package_id="pkg-1",
                sha256="a" * 64,
                signer_thumbprint="THUMB-UNKNOWN",
                signer_chain=("THUMB-UNKNOWN", "THUMB-ROOT-CA"),
            )
        )
        report = self.service.verify(release, REGIONS, AS_OF)
        for region in report.regions:
            self.assertIs(region.decision, Decision.SETTLE_BLOCKED)
            proofs = {m.proof for m in region.missing_proofs}
            self.assertIn("trusted_artifact_identity", proofs)

    def test_digest_mismatch_blocks_identity(self):
        release = make_release(
            artifact=ArtifactIdentity(
                package_id="pkg-1",
                sha256="b" * 64,
                signer_thumbprint="THUMB-SIGNER-01",
                signer_chain=("THUMB-SIGNER-01", "THUMB-ROOT-CA"),
            )
        )
        report = self.service.verify(release, REGIONS, AS_OF)
        self.assertIs(report.regions[0].decision, Decision.SETTLE_BLOCKED)

    def test_guarantee_shorter_than_required_horizon(self):
        release = make_release(
            guarantees=(
                GuaranteeEvidence("EV-1", "pkg-1", "THUMB-GUAR-AUTH",
                                  date(2028, 1, 1)),
            ),
        )
        report = self.service.verify(release, REGIONS, AS_OF)
        north = region_report(report, "region-north")
        self.assertIs(north.decision, Decision.SETTLE_BLOCKED)
        proofs = {m.proof for m in north.missing_proofs}
        self.assertIn("long_term_guarantee_evidence", proofs)

    def test_trial_region_rejects_guarantee_only_license(self):
        release = make_release(
            licenses=(
                License("LIC-G", LicenseKind.GUARANTEE, "region-island",
                        "THUMB-LIC-AUTH", date(2026, 1, 1), date(2031, 12, 31)),
            ),
        )
        report = self.service.verify(release, REGIONS, AS_OF)
        island = region_report(report, "region-island")
        self.assertIs(island.decision, Decision.SETTLE_BLOCKED)
        proofs = {m.proof for m in island.missing_proofs}
        self.assertIn("usable_license", proofs)

    def test_expiry_handling_reports_nearest_expiry(self):
        report = self.service.verify(make_release(), REGIONS, AS_OF)
        island = region_report(report, "region-island")
        self.assertEqual(island.expiry.nearest_expiry, date(2026, 12, 31))
        self.assertEqual(island.expiry.days_remaining, 32)
        north = region_report(report, "region-north")
        self.assertEqual(north.expiry.nearest_expiry, date(2031, 10, 31))
        self.assertEqual(
            north.expiry.on_expiry, "suspend_settlement_until_renewed"
        )

    def test_missing_file_declaration_blocks(self):
        release = make_release(file_declarations=())
        report = self.service.verify(release, REGIONS, AS_OF)
        for region in report.regions:
            self.assertIs(region.decision, Decision.SETTLE_BLOCKED)
            proofs = {m.proof for m in region.missing_proofs}
            self.assertIn("file_version_declaration", proofs)


if __name__ == "__main__":
    unittest.main()
