# Copyright 2026 python-tuf contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Tests for explicit Repository draft transactions."""

from __future__ import annotations

import sys
import tempfile
import unittest

from securesystemslib.signer import CryptoSigner

from tests import utils
from tuf.api.metadata import (
    DelegatedRole,
    Delegations,
    TargetFile,
    Targets,
)
from tuf.ngclient import Updater
from tuf.repository import (
    CommitInterrupted,
    DraftConflict,
    FileRepository,
    IncompleteCommitError,
    InMemoryRepository,
    MetadataDraft,
    MetadataStore,
    StoreFetcher,
    StoreRepository,
)


def _verify(store: MetadataStore) -> Updater:
    """Refresh a normal client against the currently published generation."""
    root = store.read("root", version=1)
    if root is None:
        raise AssertionError("root v1 is not published")

    with (
        tempfile.TemporaryDirectory() as metadata_dir,
        tempfile.TemporaryDirectory() as target_dir,
    ):
        updater = Updater(
            metadata_dir,
            "https://example.com/metadata/",
            target_dir,
            "https://example.com/targets/",
            StoreFetcher(store),
            bootstrap=root.data,
        )
        updater.refresh()
        return updater


def _add_delegations(repo: InMemoryRepository, names: list[str]) -> None:
    """Add delegated targets roles, publish a complete generation."""
    with repo.draft() as draft:
        with draft.edit_targets() as targets:
            if targets.delegations is None:
                targets.delegations = Delegations({}, {})
            assert targets.delegations.roles is not None
            for name in names:
                signer = CryptoSigner.generate_ecdsa()
                repo.add_signer(name, signer)
                role = DelegatedRole(name, [], 1, True, [])
                targets.delegations.roles[name] = role
                targets.add_key(signer.public_key, name)

        draft.sign("targets")
        for name in names:
            with draft.edit(name):
                pass
            draft.sign(name)
        draft.update_snapshot()
        draft.sign("snapshot")
        draft.update_timestamp()
        draft.sign("timestamp")
        draft.commit()


def _prepare_target_change(
    repo: StoreRepository, role: str, path: str
) -> MetadataDraft:
    """Sign one targets role plus its snapshot/timestamp dependencies."""
    draft = repo.draft()
    with draft.edit(role) as targets:
        targets.targets[path] = TargetFile.from_data(path, path.encode())
    draft.sign(role)
    draft.update_snapshot()
    draft.sign("snapshot")
    draft.update_timestamp()
    draft.sign("timestamp")
    return draft


def _share_signers(source: StoreRepository, target: StoreRepository) -> None:
    for role in ("root", "snapshot", "targets", "timestamp"):
        for signer in source.signer_for(role):
            target.add_signer(role, signer)


class TestRepositoryDraft(unittest.TestCase):
    """Draft transaction tests."""

    def test_initial_repository_is_client_verifiable(self) -> None:
        repo = InMemoryRepository()
        updater = _verify(repo.store)

        self.assertEqual(1, updater._trusted_set.targets.version)
        self.assertEqual(1, repo.store.read("root").version)

        draft = repo.draft()
        draft.read("targets")
        record = draft.read_set["targets"]
        stored = repo.store.read("targets")
        assert stored is not None
        self.assertEqual(stored.version, record.version)
        self.assertEqual(stored.digest, record.digest)

    def test_legacy_repository_edit_helpers_still_publish(self) -> None:
        repo = InMemoryRepository()
        with repo.edit_targets() as targets:
            targets.targets["legacy.txt"] = TargetFile.from_data(
                "legacy.txt", b"legacy"
            )

        self.assertTrue(repo.do_snapshot()[0])
        self.assertTrue(repo.do_timestamp()[0])
        self.assertEqual(2, _verify(repo.store)._trusted_set.targets.version)

    def test_independent_delegations_reuse_unaffected_signature(self) -> None:
        repo = InMemoryRepository()
        _add_delegations(repo, ["role-a", "role-b"])

        draft_a = _prepare_target_change(repo, "role-a", "a.txt")
        draft_b = _prepare_target_change(repo, "role-b", "b.txt")

        b_bytes = draft_b.signed_bytes("role-b")
        b_version = draft_b.signed_metadata("role-b").signed.version

        # The two drafts were prepared independently. The first commit wins.
        draft_a.commit()
        _verify(repo.store)

        with self.assertRaises(DraftConflict) as caught:
            draft_b.commit()
        conflict = caught.exception

        # role-b is untouched by role-a's commit: only shared metadata needs
        # re-signing. role-a is a conflict too, but it was not signed by B.
        self.assertEqual(("snapshot", "timestamp"), conflict.re_sign)
        self.assertIn("role-a", conflict.roles)
        self.assertNotIn("role-b", conflict.re_sign)
        self.assertNotIn("role-a", conflict.re_sign)

        # Conflict detection must not rewrite or re-version signed payloads.
        self.assertEqual(b_bytes, draft_b.signed_bytes("role-b"))
        self.assertEqual(
            b_version, draft_b.signed_metadata("role-b").signed.version
        )
        self.assertEqual(1, repo.store.read("role-b").version)

        retry = conflict.retry()
        self.assertEqual(("role-b",), tuple(retry.signed_roles))
        self.assertEqual(b_bytes, retry.signed_bytes("role-b"))

        retry.update_snapshot()
        retry.sign("snapshot")
        retry.update_timestamp()
        retry.sign("timestamp")
        retry.commit()

        self.assertEqual(2, repo.store.read("role-a").version)
        self.assertEqual(2, repo.store.read("role-b").version)
        snapshot = repo.store.read("snapshot").metadata.signed
        self.assertEqual(2, snapshot.meta["role-a.json"].version)
        self.assertEqual(2, snapshot.meta["role-b.json"].version)
        _verify(repo.store)

    def test_shared_snapshot_conflict_is_deterministic(self) -> None:
        repo = InMemoryRepository()
        draft_a = repo.draft()
        with draft_a.edit_snapshot():
            pass
        draft_a.sign("snapshot")
        draft_a.update_timestamp()
        draft_a.sign("timestamp")

        draft_b = repo.draft()
        with draft_b.edit_snapshot():
            pass
        draft_b.sign("snapshot")
        draft_b.update_timestamp()
        draft_b.sign("timestamp")

        signed_before = {
            role: draft_b.signed_bytes(role)
            for role in ("snapshot", "timestamp")
        }
        draft_a.commit()

        with self.assertRaises(DraftConflict) as caught:
            draft_b.commit()
        conflict = caught.exception

        self.assertEqual(("snapshot", "timestamp"), conflict.re_sign)
        self.assertEqual(
            signed_before["snapshot"], draft_b.signed_bytes("snapshot")
        )
        self.assertEqual(
            signed_before["timestamp"], draft_b.signed_bytes("timestamp")
        )
        _verify(repo.store)

    def test_read_set_freezes_byte_digest_not_only_version(self) -> None:
        repo = InMemoryRepository()
        reader = repo.draft()
        reader.read("targets")
        expected = reader.read_set["targets"]

        # Re-sign the exact same payload without changing its version. The
        # stored bytes change because signatures are part of the file.
        signer = repo.signer_for("targets")[0]
        writer = repo.draft()
        targets = writer.read("targets")
        targets.signatures.clear()
        targets.sign(signer, append=True)
        writer.stage("targets", targets)
        writer.update_snapshot()
        writer.sign("snapshot")
        writer.update_timestamp()
        writer.sign("timestamp")
        writer.commit()

        actual = repo.store.read("targets")
        assert actual is not None
        self.assertEqual(expected.version, actual.version)
        self.assertNotEqual(expected.digest, actual.digest)

        with self.assertRaises(DraftConflict) as caught:
            reader.commit()
        conflict = caught.exception
        self.assertEqual(("targets",), conflict.roles)
        self.assertEqual(expected.digest, conflict.conflicts[0].expected_digest)
        self.assertEqual(actual.digest, conflict.conflicts[0].actual_digest)
        _verify(repo.store)

    def test_incomplete_commit_is_not_published(self) -> None:
        repo = InMemoryRepository()
        generation = repo.store.current_generation

        draft = repo.draft()
        with draft.edit_targets() as targets:
            targets.targets["only-targets"] = TargetFile.from_data(
                "only-targets", b"data"
            )
        draft.sign("targets")

        with self.assertRaises(IncompleteCommitError) as caught:
            draft.commit()
        self.assertEqual(("snapshot",), caught.exception.roles)
        self.assertEqual(generation, repo.store.current_generation)
        _verify(repo.store)

    def test_memory_commit_interruption_keeps_old_generation(self) -> None:
        repo = InMemoryRepository()
        draft = _prepare_target_change(repo, "targets", "interrupted.txt")
        old_generation = repo.store.current_generation

        repo.store.fail_next_commit = True
        with self.assertRaises(CommitInterrupted):
            draft.commit()

        self.assertEqual(old_generation, repo.store.current_generation)
        self.assertFalse(draft.committed)
        self.assertEqual(1, _verify(repo.store)._trusted_set.targets.version)

        # The same signed payloads can be retried: nothing was auto-rewritten.
        draft.commit()
        self.assertEqual(2, _verify(repo.store)._trusted_set.targets.version)

    def test_file_commit_interruption_keeps_current_pointer(self) -> None:
        with tempfile.TemporaryDirectory() as path:
            repo = FileRepository(path, initialize=True)
            _verify(repo.store)
            draft = _prepare_target_change(repo, "targets", "file.txt")
            old_generation = repo.store.current_generation

            repo.store.interrupt_after = 1
            with self.assertRaises(CommitInterrupted):
                draft.commit()

            self.assertEqual(old_generation, repo.store.current_generation)
            self.assertGreaterEqual(len(repo.store.generation_dirs()), 2)
            # Orphan files from the interrupted generation are not served.
            self.assertIsNone(repo.store.read("targets", version=2))
            self.assertEqual(
                1, _verify(repo.store)._trusted_set.targets.version
            )

            reopened_before_retry = FileRepository(path)
            self.assertEqual(
                1,
                _verify(reopened_before_retry.store)._trusted_set.targets.version,
            )

            draft.commit()
            self.assertEqual(
                2, _verify(repo.store)._trusted_set.targets.version
            )

            # A restarted process sees exactly the published generation.
            reopened = FileRepository(path)
            self.assertEqual(
                2, _verify(reopened.store)._trusted_set.targets.version
            )
            self.assertEqual(1, reopened.store.read("targets", version=1).version)
            self.assertEqual(2, reopened.store.read("targets", version=2).version)

    def test_file_store_check_and_swap_across_instances(self) -> None:
        with tempfile.TemporaryDirectory() as path:
            first = FileRepository.create(path)
            second = FileRepository(path)
            _share_signers(first, second)

            draft_a = _prepare_target_change(first, "targets", "first.txt")
            draft_b = _prepare_target_change(second, "targets", "second.txt")
            draft_a.commit()

            with self.assertRaises(DraftConflict) as caught:
                draft_b.commit()
            self.assertEqual(
                {"targets", "snapshot", "timestamp"},
                caught.exception.re_sign,
            )
            self.assertEqual(2, _verify(second.store)._trusted_set.targets.version)

    def test_delegated_metadata_is_verified_by_snapshot(self) -> None:
        repo = InMemoryRepository()
        _add_delegations(repo, ["delegated"])

        # Tampering with the staged delegated payload after signing must be
        # impossible through the public API: stage/sign return copies, and the
        # frozen bytes are what snapshot commits and clients verify.
        draft = _prepare_target_change(repo, "delegated", "delegated.txt")
        staged = draft.signed_bytes("delegated")
        draft.commit()

        stored = repo.store.read("delegated")
        assert stored is not None
        self.assertEqual(staged, stored.data)
        self.assertIsInstance(stored.metadata.signed, Targets)
        _verify(repo.store)


if __name__ == "__main__":
    utils.configure_test_logging(sys.argv)
    unittest.main()
