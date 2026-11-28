# Copyright 2026, the TUF contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

from __future__ import annotations

import unittest

from tuf.api.metadata import TargetFile, Targets
from tuf.repository.quota import QuotaLimits, QuotaMaterial, check_release_quota


def target(
    path: str,
    length: int,
    digest: str,
    custom: dict[str, object],
) -> TargetFile:
    return TargetFile(
        length,
        {"sha256": digest},
        path,
        {"custom": custom},
    )


class TestReleaseQuota(unittest.TestCase):
    def test_reuses_verified_byte_identical_targets(self) -> None:
        shared_custom = {"channel": "stable", "verified": True}
        targets = Targets(
            targets={
                "a/app-1": target("a/app-1", 100, "same", shared_custom),
                "b/app-1": target("b/app-1", 100, "same", shared_custom),
            }
        )

        result = check_release_quota(
            [targets], QuotaLimits({"stable": 100}, region="us")
        )

        self.assertTrue(result.allowed)
        self.assertEqual(result.reusable_bytes["stable"], 100)
        self.assertEqual(result.non_reusable_bytes["stable"], 0)
        self.assertEqual(result.upper_bound_bytes["stable"], 100)
        self.assertEqual(result.missing_materials["stable"], ())

    def test_channel_forbidden_reuse_counts_each_target(self) -> None:
        custom = {
            "channel": "stable",
            "verified": True,
            "reuse_forbidden": True,
        }
        targets = Targets(
            targets={
                "receipt-1": target("receipt-1", 40, "same", custom),
                "receipt-2": target("receipt-2", 40, "same", custom),
            }
        )

        result = check_release_quota([targets], QuotaLimits({"stable": 79}))

        self.assertFalse(result.allowed)
        violation = result.first_violation
        assert violation is not None
        self.assertEqual(violation.channel, "stable")
        self.assertEqual(violation.reusable_bytes, 0)
        self.assertEqual(violation.non_reusable_bytes, 80)
        self.assertEqual(violation.upper_bound_bytes, 80)

    def test_missing_material_uses_conservative_upper_bound(self) -> None:
        targets = Targets(
            targets={
                "verified": target(
                    "verified",
                    50,
                    "one",
                    {"channel": "stable", "verified": True},
                ),
                "unverified": target(
                    "unverified",
                    30,
                    "two",
                    {"channel": "stable", "verified": False},
                ),
            }
        )

        result = check_release_quota([targets], QuotaLimits({"stable": 79}))

        self.assertFalse(result.allowed)
        violation = result.first_violation
        assert violation is not None
        self.assertEqual(violation.upper_bound_bytes, 80)
        self.assertEqual(violation.reusable_bytes, 50)
        self.assertEqual(violation.non_reusable_bytes, 30)
        self.assertEqual(len(violation.missing_materials), 1)
        self.assertEqual(
            violation.missing_materials[0].target_path, "unverified"
        )
        self.assertEqual(
            violation.missing_materials[0].materials,
            (QuotaMaterial.VERIFICATION,),
        )

    def test_returns_first_over_limit_channel_in_limit_order(self) -> None:
        first_custom = {"channel": "first", "verified": True}
        second_custom = {"channel": "second", "verified": True}
        targets = Targets(
            targets={
                "first": target("first", 60, "one", first_custom),
                "second": target("second", 60, "two", second_custom),
            }
        )

        result = check_release_quota(
            [targets],
            QuotaLimits({"first": 50, "second": 50}),
        )

        self.assertFalse(result.allowed)
        assert result.first_violation is not None
        self.assertEqual(result.first_violation.channel, "first")

    def test_same_artifact_is_separate_per_channel(self) -> None:
        custom = {
            "channels": ["stable", "edge"],
            "verified": True,
        }
        targets = Targets(
            targets={"shared": target("shared", 25, "same", custom)}
        )

        result = check_release_quota(
            [targets], QuotaLimits({"stable": 25, "edge": 25})
        )

        self.assertTrue(result.allowed)
        self.assertEqual(result.upper_bound_bytes["stable"], 25)
        self.assertEqual(result.upper_bound_bytes["edge"], 25)

    def test_capacity_equal_to_upper_bound_is_allowed(self) -> None:
        targets = Targets(
            targets={
                "artifact": target(
                    "artifact",
                    25,
                    "same",
                    {"channel": "stable", "verified": True},
                )
            }
        )

        result = check_release_quota([targets], QuotaLimits({"stable": 25}))

        self.assertTrue(result.allowed)
        self.assertIsNone(result.first_violation)

    def test_verification_alias_is_reported_as_required_material(self) -> None:
        unverified = target(
            "unverified",
            30,
            "digest",
            {"channel": "stable", "verification_status": "pending"},
        )
        targets = Targets(targets={"unverified": unverified})

        result = check_release_quota([targets], QuotaLimits({"stable": 29}))

        self.assertFalse(result.allowed)
        assert result.first_violation is not None
        self.assertEqual(
            result.first_violation.missing_materials[0].materials,
            (QuotaMaterial.VERIFICATION,),
        )

    def test_empty_hash_value_is_reported_as_required_material(self) -> None:
        incomplete = TargetFile(
            30,
            {"sha256": ""},
            "incomplete",
            {
                "custom": {
                    "channel": "stable",
                    "verification_status": "verified",
                }
            },
        )
        targets = Targets(targets={"incomplete": incomplete})

        result = check_release_quota([targets], QuotaLimits({"stable": 29}))

        self.assertFalse(result.allowed)
        assert result.first_violation is not None
        self.assertEqual(
            result.first_violation.missing_materials[0].materials,
            (QuotaMaterial.HASH,),
        )

    def test_targets_from_multiple_roles_are_checked(self) -> None:
        first = Targets(
            targets={
                "first": target(
                    "first",
                    30,
                    "same",
                    {"channel": "stable", "verified": True},
                )
            }
        )
        second = Targets(
            targets={
                "second": target(
                    "second",
                    30,
                    "same",
                    {"channel": "stable", "verified": True},
                )
            }
        )

        result = check_release_quota(
            [first, second], QuotaLimits({"stable": 30})
        )

        self.assertTrue(result.allowed)
        self.assertEqual(result.reusable_bytes["stable"], 30)

    def test_negative_capacity_is_rejected(self) -> None:
        with self.assertRaises(ValueError):
            check_release_quota([Targets()], QuotaLimits({"stable": -1}))

    def test_target_without_channel_is_reported(self) -> None:
        targets = Targets(
            targets={
                "unassigned": target(
                    "unassigned",
                    10,
                    "digest",
                    {"verified": True},
                )
            }
        )

        result = check_release_quota([targets], QuotaLimits({"stable": 10}))

        self.assertTrue(result.allowed)
        self.assertEqual(len(result.unassigned_materials), 1)
        self.assertEqual(
            result.unassigned_materials[0].target_path,
            "unassigned",
        )
        self.assertEqual(
            result.unassigned_materials[0].materials,
            (QuotaMaterial.CHANNEL,),
        )


if __name__ == "__main__":
    unittest.main()
