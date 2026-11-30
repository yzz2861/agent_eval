# Copyright 2026, The TUF contributors
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Tests for target preview approvals and offline delivery."""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

from tests import utils
from tests.repository_simulator import RepositorySimulator
from tuf.api.metadata import DelegatedRole, TargetFile, Targets
from tuf.ngclient import (
    ApprovalError,
    ApprovalMismatch,
    LocalFakeReceiver,
    PreviewApproval,
    Updater,
    deliver_offline,
    preview_targets,
)
from tuf.ngclient.approval import PreviewError


def _receiver_from_simulator(sim: RepositorySimulator) -> LocalFakeReceiver:
    """Materialize the simulator state as an offline receiver."""
    metadata = {
        f"{version}.root.json": data
        for version, data in enumerate(sim.signed_roots, start=1)
    }
    metadata["timestamp.json"] = sim.fetch_metadata("timestamp", None)

    roles = [
        ("snapshot", sim.snapshot.version),
        ("targets", sim.targets.version),
    ]
    roles.extend(
        (name, md.signed.version) for name, md in sim.md_delegates.items()
    )
    for role, version in roles:
        data = sim.fetch_metadata(role, version)
        metadata[f"{version}.{role}.json"] = data
        metadata[f"{role}.json"] = data

    targets = {
        path: repo_target.data for path, repo_target in sim.target_files.items()
    }
    return LocalFakeReceiver(metadata, targets)


class TestOfflineDelivery(unittest.TestCase):
    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        self.work = Path(self.temp_dir.name)
        self.install_root = self.work / "install"
        self.install_root.mkdir()

        self.sim = RepositorySimulator()
        self.sim.add_target("targets", b"app release 1\n", "app.txt")
        self.sim.targets.version += 1
        self.sim.update_snapshot()

    def tearDown(self) -> None:
        self.temp_dir.cleanup()

    def _updater(
        self, receiver: LocalFakeReceiver, name: str = "metadata"
    ) -> Updater:
        metadata_dir = self.work / name
        metadata_dir.mkdir(parents=True, exist_ok=True)
        return Updater(
            str(metadata_dir),
            "https://example.com/metadata/",
            None,
            "https://example.com/targets/",
            fetcher=receiver,
            bootstrap=receiver.bootstrap_root,
        )

    def _preview(self) -> PreviewApproval:
        receiver = _receiver_from_simulator(self.sim)
        return preview_targets(
            self._updater(receiver, "preview"),
            {"app.txt": "app.txt"},
            install_root=self.install_root,
        )

    def test_preview_records_exact_entry_without_installing(self) -> None:
        receiver = _receiver_from_simulator(self.sim)
        approval = preview_targets(
            self._updater(receiver),
            {"app.txt": "app.txt"},
            install_root=self.install_root,
        )

        self.assertEqual(len(approval.entries), 1)
        entry = approval.entries[0]
        expected = TargetFile.from_data("app.txt", b"app release 1\n")
        self.assertEqual(entry.role, "targets")
        self.assertEqual(entry.role_version, self.sim.targets.version)
        self.assertEqual(entry.target_path, "app.txt")
        self.assertEqual(entry.length, expected.length)
        self.assertEqual(dict(entry.hashes), expected.hashes)
        self.assertEqual(entry.install_path, str(self.install_root / "app.txt"))
        self.assertFalse((self.install_root / "app.txt").exists())
        self.assertTrue(receiver.requests)
        self.assertFalse(
            any("/targets/" in request for request in receiver.requests)
        )

    def test_exact_approval_delivers_offline(self) -> None:
        approval = self._preview()
        receiver = _receiver_from_simulator(self.sim)

        delivered = deliver_offline(
            approval,
            receiver,
            install_root=self.install_root,
            metadata_dir=self.work / "delivery",
        )

        self.assertEqual(delivered, [str(self.install_root / "app.txt")])
        self.assertEqual(
            (self.install_root / "app.txt").read_bytes(), b"app release 1\n"
        )
        self.assertTrue(
            any("/targets/" in request for request in receiver.requests)
        )

    def test_delivery_accepts_other_fetcher_without_bootstrap_arg(self) -> None:
        approval = self._preview()
        delivered = deliver_offline(
            approval,
            self.sim,
            install_root=self.install_root,
            metadata_dir=self.work / "simulator",
        )
        self.assertEqual(delivered, [str(self.install_root / "app.txt")])
        self.assertEqual(
            (self.install_root / "app.txt").read_bytes(), b"app release 1\n"
        )

    def test_new_valid_metadata_cannot_reuse_old_approval(self) -> None:
        approval = self._preview()

        self.sim.add_target("targets", b"not reviewed\n", "extra.txt")
        self.sim.targets.version += 1
        self.sim.update_snapshot()
        receiver = _receiver_from_simulator(self.sim)

        # The new metadata is perfectly valid TUF metadata.
        probe = self._updater(receiver, "probe")
        found = probe.get_targetinfo_with_role("extra.txt")
        self.assertIsNotNone(found)

        # It is still not authority to deliver under the old approval.
        with self.assertRaises(ApprovalMismatch):
            deliver_offline(
                approval,
                receiver,
                install_root=self.install_root,
                metadata_dir=self.work / "old-approval",
            )

        self.assertFalse((self.install_root / "app.txt").exists())
        self.assertFalse((self.install_root / "extra.txt").exists())

    def test_new_directory_target_does_not_inherit_approval(self) -> None:
        approval = self._preview()
        self.sim.add_target("targets", b"not reviewed\n", "extra.txt")
        self.sim.targets.version += 1
        self.sim.update_snapshot()

        with self.assertRaises(ApprovalMismatch):
            approval.require("extra.txt", self.install_root / "extra.txt")
        self.assertIsNone(
            approval.find("extra.txt", self.install_root / "extra.txt")
        )

    def test_changed_digest_is_rejected_and_old_file_is_kept(self) -> None:
        approval = self._preview()
        deliver_offline(
            approval,
            _receiver_from_simulator(self.sim),
            install_root=self.install_root,
            metadata_dir=self.work / "initial",
        )

        self.sim.add_target("targets", b"app release 2\n", "app.txt")
        self.sim.targets.version += 1
        self.sim.update_snapshot()
        receiver = _receiver_from_simulator(self.sim)

        with self.assertRaises(ApprovalMismatch):
            deliver_offline(
                approval,
                receiver,
                install_root=self.install_root,
                metadata_dir=self.work / "changed",
            )

        self.assertEqual(
            (self.install_root / "app.txt").read_bytes(), b"app release 1\n"
        )

    def test_missing_target_fails_preview(self) -> None:
        with self.assertRaises(PreviewError):
            preview_targets(
                self._updater(_receiver_from_simulator(self.sim)),
                {"missing.txt": "missing.txt"},
                install_root=self.install_root,
            )

    def test_install_path_containment_is_checked(self) -> None:
        with self.assertRaises(ApprovalError):
            preview_targets(
                self._updater(_receiver_from_simulator(self.sim)),
                {"app.txt": "../escape.txt"},
                install_root=self.install_root,
            )

        outside = self.work / "outside.txt"
        approval = preview_targets(
            self._updater(
                _receiver_from_simulator(self.sim), "outside-preview"
            ),
            {"app.txt": outside},
        )
        with self.assertRaises(ApprovalMismatch):
            deliver_offline(
                approval,
                _receiver_from_simulator(self.sim),
                install_root=self.install_root,
                metadata_dir=self.work / "outside-delivery",
            )
        self.assertFalse(outside.exists())

    def test_approval_json_roundtrip_and_tamper_detection(self) -> None:
        approval = self._preview()
        loaded = PreviewApproval.from_json(approval.to_json())
        self.assertEqual(loaded, approval)
        self.assertEqual(loaded.approval_id, approval.approval_id)

        data = json.loads(approval.to_json())
        data["entries"][0]["length"] += 1
        with self.assertRaises(ApprovalError):
            PreviewApproval.from_json(json.dumps(data))

    def test_delegated_role_version_is_part_of_approval(self) -> None:
        role = DelegatedRole("bins", [], 1, True, ["bin/*"])
        self.sim.add_delegation(
            "targets", role, Targets(expires=self.sim.safe_expiry)
        )
        self.sim.add_target("bins", b"tool v1\n", "bin/tool")
        self.sim.update_snapshot()

        receiver = _receiver_from_simulator(self.sim)
        approval = preview_targets(
            self._updater(receiver),
            {"bin/tool": "bin/tool"},
            install_root=self.install_root,
        )
        self.assertEqual(approval.entries[0].role, "bins")

        self.sim.add_target("bins", b"other\n", "bin/other")
        self.sim.md_delegates["bins"].signed.version += 1
        self.sim.update_snapshot()
        with self.assertRaises(ApprovalMismatch):
            deliver_offline(
                approval,
                _receiver_from_simulator(self.sim),
                install_root=self.install_root,
                metadata_dir=self.work / "delegated",
            )

    def test_unrelated_new_target_neither_blocks_nor_inherits(self) -> None:
        role = DelegatedRole("bins", [], 1, True, ["bin/*"])
        self.sim.add_delegation(
            "targets", role, Targets(expires=self.sim.safe_expiry)
        )
        self.sim.targets.version += 1
        self.sim.update_snapshot()
        approval = self._preview()

        self.sim.add_target("bins", b"new tool\n", "bin/other")
        self.sim.md_delegates["bins"].signed.version += 1
        self.sim.update_snapshot()

        deliver_offline(
            approval,
            _receiver_from_simulator(self.sim),
            install_root=self.install_root,
            metadata_dir=self.work / "unrelated",
        )
        self.assertEqual(
            (self.install_root / "app.txt").read_bytes(), b"app release 1\n"
        )
        self.assertFalse((self.install_root / "bin" / "other").exists())
        with self.assertRaises(ApprovalMismatch):
            approval.require("bin/other", self.install_root / "bin" / "other")

    def test_local_receiver_from_directory(self) -> None:
        receiver = _receiver_from_simulator(self.sim)
        bundle = self.work / "bundle"
        (bundle / "metadata").mkdir(parents=True)
        (bundle / "targets" / "nested").mkdir(parents=True)
        for name, data in receiver.metadata.items():
            if "/" not in name:
                (bundle / "metadata" / name).write_bytes(data)
        (bundle / "targets" / "nested" / "file.txt").write_bytes(b"content")

        loaded = LocalFakeReceiver.from_directory(bundle)
        self.assertEqual(loaded.bootstrap_root, receiver.bootstrap_root)
        self.assertEqual(loaded.targets["nested/file.txt"], b"content")


if __name__ == "__main__":
    utils.configure_test_logging(sys.argv)
    unittest.main()
