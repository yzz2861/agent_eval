# Copyright 2026, New York University and the TUF contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Tests for offline delegated-role removal analysis."""

from __future__ import annotations

import os
import sys
import tempfile
import unittest
from datetime import UTC, datetime, timedelta

from tests import utils
from tests.repository_simulator import RepositorySimulator
from tuf.api.metadata import (
    SPECIFICATION_VERSION,
    DelegatedRole,
    Delegations,
    TargetFile,
    Targets,
)
from tuf.ngclient import Updater
from tuf.ngclient.delegation import analyze_delegation_removal

SPEC_VERSION = ".".join(SPECIFICATION_VERSION)


def _targets(
    targets: dict[str, TargetFile] | None = None,
    delegations: Delegations | None = None,
) -> Targets:
    expires = datetime.now(UTC) + timedelta(days=7)
    return Targets(1, SPEC_VERSION, expires, targets or {}, delegations)


def _role(
    name: str,
    paths: list[str],
    *,
    terminating: bool = False,
) -> DelegatedRole:
    return DelegatedRole(name, [], 1, terminating, paths)


class TestDelegationRemoval(unittest.TestCase):
    """Test offline before/after delegation lookup analysis."""

    def setUp(self) -> None:
        self.temp_dir = None

    def test_repository_fixture_removal(self) -> None:
        repo_dir = os.path.join(
            os.path.dirname(__file__), "repository_data", "repository"
        )
        report = analyze_delegation_removal(
            os.path.join(repo_dir, "metadata"),
            ["file1.txt", "file2.txt", "file3.txt", "missing.txt"],
            "role1",
        )

        self.assertEqual(report.removed_parents, ["targets"])
        self.assertEqual(
            [result.target_path for result in report.lost_targets],
            ["file3.txt"],
        )
        self.assertEqual(report.unknown_targets, ["missing.txt"])

        file3 = report.results[2]
        self.assertEqual(file3.publisher_before, "role1")
        self.assertIsNone(file3.publisher_after)
        self.assertEqual(file3.before.reached_roles, ["targets", "role1"])
        self.assertEqual(file3.before.reached[1].basis.value, "file3.txt")

    def test_terminating_delegation_blocks_fallback(self) -> None:
        metadata = {
            "targets": _targets(
                delegations=Delegations(
                    {},
                    {
                        "removed": _role("removed", ["file.txt"]),
                        "blocker": _role("blocker", ["*"], terminating=True),
                        "fallback": _role("fallback", ["*"]),
                    },
                )
            ),
            "removed": _targets(
                {"file.txt": TargetFile.from_data("file.txt", b"old")}
            ),
            "blocker": _targets(),
            "fallback": _targets(
                {"file.txt": TargetFile.from_data("file.txt", b"new")}
            ),
        }

        report = analyze_delegation_removal(metadata, ["file.txt"], "removed")
        result = report.results[0]

        self.assertTrue(result.loses_publisher)
        self.assertEqual(result.status, "blocked-by-terminating-delegation")
        self.assertEqual(result.after.reached_roles, ["targets", "blocker"])
        self.assertNotIn("fallback", result.after.reached_roles)
        self.assertEqual(len(report.blocking_delegations), 1)
        edge = report.blocking_delegations[0]
        self.assertEqual((edge.parent, edge.child), ("targets", "blocker"))
        self.assertEqual(edge.basis.value, "*")

    def test_remove_only_one_parent(self) -> None:
        shared = _targets(
            {"file.txt": TargetFile.from_data("file.txt", b"shared")}
        )
        metadata = {
            "targets": _targets(
                delegations=Delegations(
                    {},
                    {
                        "parent-a": _role("parent-a", ["*"]),
                        "parent-b": _role("parent-b", ["*"]),
                    },
                )
            ),
            "parent-a": _targets(
                delegations=Delegations({}, {"shared": _role("shared", ["*"])})
            ),
            "parent-b": _targets(
                delegations=Delegations({}, {"shared": _role("shared", ["*"])})
            ),
            "shared": shared,
        }

        report = analyze_delegation_removal(
            metadata, ["file.txt"], "shared", parent="parent-a"
        )
        result = report.results[0]

        self.assertEqual(report.removed_parents, ["parent-a"])
        self.assertFalse(result.loses_publisher)
        self.assertEqual(result.publisher_before, "shared")
        self.assertEqual(result.publisher_after, "shared")
        self.assertIn("parent-b", result.after.reached_roles)

    def test_target_absent_from_old_index_is_not_inferred(self) -> None:
        metadata = {
            "targets": _targets(
                delegations=Delegations(
                    {}, {"role": _role("role", ["generated/*.txt"])}
                )
            ),
            "role": _targets(),
        }

        report = analyze_delegation_removal(
            metadata, ["generated/not-there.txt"], "role"
        )

        self.assertEqual(report.unknown_targets, ["generated/not-there.txt"])
        self.assertEqual(report.lost_targets, [])
        self.assertEqual(report.results[0].status, "not-in-old-index")

    def test_updater_trace_matches_lookup(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        metadata_dir = os.path.join(self.temp_dir.name, "metadata")
        os.mkdir(metadata_dir)
        sim = RepositorySimulator()
        sim.add_target("targets", b"target", "targetpath")
        sim.targets.version += 1
        sim.update_snapshot()

        updater = Updater(
            metadata_dir,
            "https://example.com/metadata/",
            os.path.join(self.temp_dir.name, "targets"),
            "https://example.com/targets/",
            sim,
            bootstrap=sim.signed_roots[0],
        )
        target, trace = updater.get_targetinfo_trace("targetpath")
        self.assertIsNotNone(target)
        self.assertEqual(trace.found_in, "targets")
        self.assertEqual(trace.reached_roles, ["targets"])
        self.assertIsNotNone(updater.get_targetinfo("targetpath"))

    def tearDown(self) -> None:
        if self.temp_dir is not None:
            self.temp_dir.cleanup()


if __name__ == "__main__":
    utils.configure_test_logging(sys.argv)
    unittest.main()
