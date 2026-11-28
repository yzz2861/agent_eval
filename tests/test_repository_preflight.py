# Copyright 2024 python-tuf contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Tests for repository signing responsibility preflight."""

from __future__ import annotations

import unittest

from securesystemslib.signer import CryptoSigner

from tests.test_repository import TestingRepository
from tuf.api.exceptions import UnsignedMetadataError
from tuf.api.metadata import (
    DelegatedRole,
    Delegations,
    Role,
    Root,
    TargetFile,
    Targets,
)
from tuf.repository.preflight import build_responsibility_checklist


def make_root(targets_keyids: list[str], threshold: int = 1) -> Root:
    roles = {
        "root": Role(["release"], 1),
        "targets": Role(targets_keyids, threshold),
        "snapshot": Role(["release"], 1),
        "timestamp": Role(["release"], 1),
    }
    return Root(roles=roles)


def make_target(path: str) -> TargetFile:
    return TargetFile.from_data(path, b"data")


class TestResponsibilityChecklist(unittest.TestCase):
    def test_shared_signer_blocks_independent_approval(self) -> None:
        root = make_root(["release"])
        targets = Targets(
            delegations=Delegations(
                {},
                {
                    "targets-us": DelegatedRole(
                        "targets-us",
                        ["shared", "us-1", "us-2"],
                        2,
                        False,
                        ["us/*"],
                    ),
                    "targets-eu": DelegatedRole(
                        "targets-eu",
                        ["shared", "eu-1"],
                        2,
                        False,
                        ["eu/*"],
                    ),
                },
            )
        )
        targets_us = Targets(targets={"us/app.txt": make_target("us/app.txt")})
        targets_eu = Targets(targets={"eu/app.txt": make_target("eu/app.txt")})

        teams = {
            "us": {"release", "shared", "us-1", "us-2"},
            "eu": {"release", "shared", "eu-1"},
        }
        checklist = build_responsibility_checklist(
            root,
            {
                "targets": targets,
                "targets-us": targets_us,
                "targets-eu": targets_eu,
            },
            teams,
        )

        top = checklist.role("targets").for_group("us")
        self.assertTrue(top.can_cover)
        self.assertFalse(top.independent)
        self.assertEqual(top.shared_keyids, ("release",))

        us_role = checklist.role("targets-us").for_group("us")
        self.assertTrue(us_role.independent)

        eu_role = checklist.role("targets-eu").for_group("eu")
        self.assertTrue(eu_role.can_cover)
        self.assertFalse(eu_role.independent)
        self.assertEqual(eu_role.missing, 1)
        self.assertEqual(eu_role.shared_keyids, ("shared",))

        us_target = checklist.targets[0]
        self.assertEqual(us_target.target, "eu/app.txt")
        self.assertEqual(us_target.independently_covered_by, ())
        self.assertEqual(us_target.shared_signer_dependency, ("eu",))
        self.assertEqual(us_target.not_covered_by, ("us",))

        eu_target = checklist.targets[1]
        self.assertEqual(eu_target.target, "us/app.txt")
        self.assertEqual(
            eu_target.chains, (("targets", "targets-us"),)
        )
        self.assertEqual(eu_target.independently_covered_by, ())
        self.assertEqual(eu_target.shared_signer_dependency, ("us",))
        self.assertEqual(eu_target.not_covered_by, ("eu",))

        self.assertEqual(checklist.group_targets("us"), ())
        self.assertEqual(
            checklist.group_targets("us", independent_only=False),
            ("us/app.txt",),
        )

        self.assertEqual(
            checklist.missing_independent_targets("us"),
            ("eu/app.txt", "us/app.txt"),
        )
        self.assertIn("Missing independent approval", checklist.format_text())

    def test_exclusive_keys_cover_region_targets(self) -> None:
        root = make_root(["us-release", "eu-release"])
        targets = Targets(
            delegations=Delegations(
                {},
                {
                    "targets-us": DelegatedRole(
                        "targets-us",
                        ["us-a", "us-b"],
                        2,
                        False,
                        ["us/*"],
                    ),
                    "targets-eu": DelegatedRole(
                        "targets-eu",
                        ["eu-a", "eu-b"],
                        2,
                        False,
                        ["eu/*"],
                    ),
                },
            )
        )
        targets_us = Targets(targets={"us/app.txt": make_target("us/app.txt")})
        targets_eu = Targets(targets={"eu/app.txt": make_target("eu/app.txt")})

        teams = {
            "us": {"us-release", "us-a", "us-b"},
            "eu": {"eu-release", "eu-a", "eu-b"},
        }
        checklist = build_responsibility_checklist(
            root,
            {
                "targets": targets,
                "targets-us": targets_us,
                "targets-eu": targets_eu,
            },
            teams,
        )

        self.assertEqual(checklist.group_targets("us"), ("us/app.txt",))
        self.assertEqual(checklist.group_targets("eu"), ("eu/app.txt",))
        self.assertEqual(
            checklist.missing_independent_targets("us"), ("eu/app.txt",)
        )
        self.assertEqual(
            checklist.missing_independent_targets("eu"), ("us/app.txt",)
        )

    def test_shared_key_still_counts_once_during_verification(self) -> None:
        """The checklist must not change the existing TUF threshold rules."""
        signer = CryptoSigner.generate_ecdsa()
        other = CryptoSigner.generate_ecdsa()
        root = Root(
            keys={
                signer.public_key.keyid: signer.public_key,
                other.public_key.keyid: other.public_key,
            },
            roles={
                "root": Role([signer.public_key.keyid], 1),
                "targets": Role(
                    [signer.public_key.keyid, other.public_key.keyid], 2
                ),
                "snapshot": Role([signer.public_key.keyid], 1),
                "timestamp": Role([signer.public_key.keyid], 1),
            },
        )
        payload = b"payload"
        signature = signer.sign(payload)

        with self.assertRaises(UnsignedMetadataError):
            root.verify_delegate(
                "targets", payload, {signer.public_key.keyid: signature}
            )

    def test_requires_at_least_one_group(self) -> None:
        with self.assertRaises(ValueError):
            build_responsibility_checklist(
                make_root(["release"]), {"targets": Targets()}, {}
            )

    def test_repository_preflight_loads_current_metadata(self) -> None:
        repository = TestingRepository()
        targets_keyids = {
            signer.public_key.keyid
            for signer in repository.signer_cache["targets"]
        }

        checklist = repository.preflight({"team": targets_keyids})

        coverage = checklist.role("targets").for_group("team")
        self.assertTrue(coverage.independent)
        self.assertEqual(checklist.targets, ())


if __name__ == "__main__":
    unittest.main()
