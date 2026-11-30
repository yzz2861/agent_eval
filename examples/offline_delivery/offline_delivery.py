#!/usr/bin/env python3
# Copyright 2026, The TUF contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Offline delivery approval demonstration.

The scenario is intentionally simple:

1. A security reviewer previews which target entries would be accepted.
2. The approval is saved as JSON.
3. The remote repository publishes valid new metadata with a new target.
4. The old approval cannot be used to deliver the new target, or any entry
   whose verified role version/digest/install path changed.
5. A fresh preview for the old target can still be approved and delivered.

Everything is served by ``LocalFakeReceiver`` from memory, so the demonstration
needs no network access and leaves no remote state behind.
"""

from __future__ import annotations

import tempfile
from datetime import UTC, datetime, timedelta
from pathlib import Path

from securesystemslib.signer import CryptoSigner, Signer

from tuf.api.metadata import (
    Metadata,
    MetaFile,
    Root,
    Snapshot,
    TargetFile,
    Targets,
    Timestamp,
)
from tuf.api.serialization.json import JSONSerializer
from tuf.ngclient import (
    ApprovalMismatch,
    LocalFakeReceiver,
    PreviewApproval,
    Updater,
    deliver_offline,
    preview_targets,
)


def _expires(days: int = 30) -> datetime:
    return datetime.now(UTC).replace(microsecond=0) + timedelta(days=days)


class DemoRepository:
    """Publish successive, valid consistent-snapshot metadata states."""

    def __init__(self) -> None:
        self.signers: dict[str, Signer] = {
            role: CryptoSigner.generate_ecdsa()
            for role in ("root", "timestamp", "snapshot", "targets")
        }
        self.root = Metadata(Root(expires=_expires(365)))
        for role, signer in self.signers.items():
            self.root.signed.add_key(signer.public_key, role)
        self.root.sign(self.signers["root"])
        self.root_bytes = self.root.to_bytes(JSONSerializer())

    def publish(
        self, target_data: dict[str, bytes], version: int
    ) -> LocalFakeReceiver:
        """Return an offline receiver for one repository state."""
        targets = Metadata(Targets(version=version, expires=_expires()))
        for path, data in target_data.items():
            targets.signed.targets[path] = TargetFile.from_data(path, data)
        targets.sign(self.signers["targets"])

        snapshot = Metadata(Snapshot(version=version, expires=_expires()))
        snapshot.signed.meta["targets.json"] = MetaFile(version=version)
        snapshot.sign(self.signers["snapshot"])

        timestamp = Metadata(Timestamp(version=version, expires=_expires()))
        timestamp.signed.snapshot_meta = MetaFile(version=version)
        timestamp.sign(self.signers["timestamp"])

        metadata = {
            "1.root.json": self.root_bytes,
            "timestamp.json": timestamp.to_bytes(JSONSerializer()),
            f"{version}.snapshot.json": snapshot.to_bytes(JSONSerializer()),
            f"{version}.targets.json": targets.to_bytes(JSONSerializer()),
            # Keep non-consistent names too so the bundle is easy to inspect.
            "snapshot.json": snapshot.to_bytes(JSONSerializer()),
            "targets.json": targets.to_bytes(JSONSerializer()),
        }
        return LocalFakeReceiver(metadata, target_data)


def _updater(receiver: LocalFakeReceiver, metadata_dir: Path) -> Updater:
    metadata_dir.mkdir(parents=True, exist_ok=True)
    return Updater(
        str(metadata_dir),
        "https://offline.invalid/metadata/",
        None,
        "https://offline.invalid/targets/",
        fetcher=receiver,
        bootstrap=receiver.bootstrap_root,
    )


def main() -> None:
    with tempfile.TemporaryDirectory(prefix="tuf-offline-delivery-") as temp:
        work = Path(temp)
        install_root = work / "opt" / "demo-app"
        install_root.mkdir(parents=True)

        repo = DemoRepository()
        v1 = repo.publish({"app.txt": b"app release 1\n"}, version=1)

        print("1. Preview (no target is downloaded or installed)")
        approval = preview_targets(
            _updater(v1, work / "preview-v1"),
            {"app.txt": "app.txt"},
            install_root=install_root,
        )
        entry = approval.entries[0]
        print(f"   target={entry.target_path!r}")
        print(f"   entry_version={entry.role_version} role={entry.role!r}")
        print(f"   digest={entry.digest}")
        print(f"   install_path={entry.install_path}")
        print(f"   approval_id={approval.approval_id}")

        approval_file = work / "approval.json"
        approval_file.write_text(approval.to_json(), encoding="utf-8")
        old_approval = PreviewApproval.from_json(approval_file.read_text())
        delivered = deliver_offline(
            old_approval,
            v1,
            install_root=install_root,
            metadata_dir=work / "deliver-v1",
        )
        print(f"   delivered exactly once: {delivered}")

        print("\n2. Remote publishes valid v2 metadata with a new target")
        v2 = repo.publish(
            {
                "app.txt": b"app release 1\n",
                "extra.txt": b"not reviewed\n",
            },
            version=2,
        )
        probe = _updater(v2, work / "probe-v2")
        live = probe.get_targetinfo_with_role("app.txt")
        if live is None:
            raise AssertionError("app.txt missing from v2")
        _, _, live_version = live
        print(f"   v2 metadata is valid after refresh: targets v{live_version}")

        print("\n3. Replay the old approval against v2")
        try:
            old_approval.require("extra.txt", install_root / "extra.txt")
        except ApprovalMismatch as e:
            print(f"   new target not inherited: {e}")

        try:
            deliver_offline(
                old_approval,
                v2,
                install_root=install_root,
                metadata_dir=work / "deliver-v2-old-approval",
            )
        except ApprovalMismatch as e:
            print(f"   delivery denied: {e}")
        else:
            raise AssertionError("old approval unexpectedly authorized v2")

        print(
            f"   extra.txt installed? {(install_root / 'extra.txt').exists()}"
        )

        print("\n4. A new preview can approve app.txt only")
        new_approval = preview_targets(
            _updater(v2, work / "preview-v2"),
            {"app.txt": "app.txt"},
            install_root=install_root,
        )
        deliver_offline(
            new_approval,
            v2,
            install_root=install_root,
            metadata_dir=work / "deliver-v2-new-approval",
        )
        print(f"   app.txt installed? {(install_root / 'app.txt').exists()}")
        extra_approved = (
            new_approval.find("extra.txt", install_root / "extra.txt")
            is not None
        )
        print(f"   extra.txt still not approved? {not extra_approved}")


if __name__ == "__main__":
    main()
