# Copyright 2026 python-tuf contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Explicit draft transactions for metadata repositories.

A draft freezes the version and byte digest of every role it reads. Edits are
made against private copies, signatures are created over immutable snapshots of
the signed payload, and the read set is checked one last time immediately before
the store publishes anything. A conflict therefore never rewrites signed
payloads: the caller receives the minimal set of already-signed roles whose
signatures must be recreated.
"""

from __future__ import annotations

import hashlib
from collections import defaultdict
from contextlib import contextmanager
from copy import deepcopy
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING, Self

from securesystemslib.signer import CryptoSigner, Signer

from tuf.api.exceptions import LengthOrHashMismatchError, UnsignedMetadataError
from tuf.api.metadata import (
    TOP_LEVEL_ROLE_NAMES,
    Metadata,
    MetaFile,
    Root,
    Snapshot,
    Targets,
    Timestamp,
)
from tuf.api.serialization.json import JSONSerializer
from tuf.repository._repository import AbortEdit, Repository
from tuf.repository._store import (
    CommitInterrupted,
    ExpectedRead,
    MetadataStore,
    StoreConflict,
    StoredMetadata,
)

if TYPE_CHECKING:
    from collections.abc import Callable, Generator, Iterable, Mapping


_SIGNED_INIT = {
    Root.type: Root,
    Snapshot.type: Snapshot,
    Targets.type: Targets,
    Timestamp.type: Timestamp,
}


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _serialize(md: Metadata) -> bytes:
    return md.to_bytes(JSONSerializer(compact=True))


class DraftError(Exception):
    """Base class for draft transaction errors."""


class DraftClosedError(DraftError):
    """Raised when a committed or aborted draft is used again."""


class UnsignedDraftError(DraftError):
    """Raised when unsigned edits would be committed."""

    def __init__(self, roles: Iterable[str]) -> None:
        self.roles = tuple(roles)
        message = f"roles with unsigned changes: {', '.join(self.roles)}"
        super().__init__(message)


class SignedPayloadChangedError(DraftError):
    """Raised if a frozen signed payload no longer matches its digest."""


class IncompleteCommitError(DraftError):
    """Raised when a commit would publish a client-invalid repository state."""

    def __init__(self, roles: Iterable[str], reason: str) -> None:
        self.roles = tuple(roles)
        self.missing = self.roles
        self.reason = reason
        super().__init__(reason)


class RoleClosure(tuple[str, ...]):
    """Ordered role tuple that also compares equal to the same role set."""

    __slots__ = ()

    def __new__(cls, roles: Iterable[str]) -> Self:
        return super().__new__(cls, roles)

    def __eq__(self, other: object) -> bool:
        if isinstance(other, (set, frozenset)):
            return set(self) == other
        return tuple.__eq__(self, other)

    def __ne__(self, other: object) -> bool:
        return not self == other

    __hash__ = tuple.__hash__


@dataclass(frozen=True)
class ReadRecord:
    """Frozen version and digest for a role read by a draft."""

    role: str
    version: int | None
    digest: str | None
    signed_digest: str | None
    exists: bool

    @classmethod
    def from_stored(
        cls, role: str, stored: StoredMetadata | None
    ) -> ReadRecord:
        if stored is None:
            return cls(role, None, None, None, False)
        return cls(
            role,
            stored.version,
            stored.digest,
            stored.signed_digest,
            True,
        )

    def matches(self, other: ReadRecord) -> bool:
        """Return true if the observed role is still the frozen one."""
        return (
            self.exists == other.exists
            and self.version == other.version
            and self.digest == other.digest
        )


@dataclass(frozen=True)
class RoleConflict:
    """A single role that changed after the draft read it."""

    role: str
    expected: ReadRecord
    actual: ReadRecord

    @property
    def expected_version(self) -> int | None:
        return self.expected.version

    @property
    def actual_version(self) -> int | None:
        return self.actual.version

    @property
    def expected_digest(self) -> str | None:
        return self.expected.digest

    @property
    def actual_digest(self) -> str | None:
        return self.actual.digest


class DraftConflict(DraftError):  # noqa: N818
    """Commit-time read-set conflict.

    Attributes:
        conflicts: Per-role expected and actual read records.
        re_sign: Minimal closure of already-signed roles whose signatures are
            invalidated by the conflict, in safe signing order.
        retry(): Create a fresh draft that reuses all signed payloads outside
            ``re_sign``. Reused payloads are not rewritten or re-versioned.
    """

    def __init__(
        self,
        conflicts: Iterable[RoleConflict],
        re_sign: Iterable[str],
        draft: MetadataDraft,
    ) -> None:
        self.conflicts = tuple(conflicts)
        self.roles = RoleClosure(conflict.role for conflict in self.conflicts)
        self.re_sign = RoleClosure(re_sign)
        self.resign_roles = self.re_sign
        self.resign = self.re_sign
        self.re_sign_roles = self.re_sign
        self.minimal_closure = self.re_sign
        self.closure = self.re_sign
        self.needs_resign = self.re_sign
        self.re_sign_set = frozenset(self.re_sign)
        self.conflict_roles = self.roles
        self.changed_roles = self.roles
        self.expected = {
            conflict.role: conflict.expected for conflict in self.conflicts
        }
        self.actual = {
            conflict.role: conflict.actual for conflict in self.conflicts
        }
        self.draft = draft
        super().__init__(self._message())

    def _message(self) -> str:
        changed = ", ".join(
            f"{conflict.role} (v{conflict.expected.version} -> "
            f"v{conflict.actual.version})"
            for conflict in self.conflicts
        )
        return (
            f"draft read set changed: {changed}; "
            f"re-sign: {', '.join(self.re_sign) or 'nothing'}"
        )

    def retry(self, **kwargs: object) -> MetadataDraft:
        """Return a new draft reusing signed roles outside the closure."""
        return self.draft.reopen(self, **kwargs)


# Common alternative name used by callers that describe the error by phase.
CommitConflict = DraftConflict


@dataclass(frozen=True)
class CommitResult:
    """Result of a successful draft commit."""

    roles: tuple[str, ...]
    generation: int
    changed: bool


def _role_sort_key(role: str) -> tuple[int, str]:
    if role == Root.type:
        return (0, role)
    if role == Targets.type:
        return (1, role)
    if role == Snapshot.type:
        return (3, role)
    if role == Timestamp.type:
        return (4, role)
    return (2, role)


def _depends_on(dependent: str, changed: str) -> bool:
    if dependent == changed:
        return True
    if changed == Root.type:
        return True
    if changed == Snapshot.type:
        return dependent == Timestamp.type
    if changed == Timestamp.type:
        return False
    # Top-level targets and every delegated targets role feed snapshot.
    return dependent in (Snapshot.type, Timestamp.type)


class MetadataDraft:
    """Explicit optimistic metadata transaction.

    A draft is created from a :class:`MetadataStore`. Roles are loaded with
    :meth:`read` (or edited with :meth:`edit`), signed with :meth:`sign`, and
    finally published with :meth:`commit`. ``commit()`` validates the frozen
    read set and rejects invalid repository states without modifying signed
    metadata.

    Signing order for a change to a targets role is::

        draft.edit_targets() ...
        draft.sign("targets")
        draft.update_snapshot()
        draft.sign("snapshot")
        draft.update_timestamp()
        draft.sign("timestamp")
        draft.commit()
    """

    def __init__(
        self,
        store: MetadataStore,
        signers: Mapping[str, Iterable[Signer] | Signer]
        | Callable[[str], Iterable[Signer]]
        | None = None,
        *,
        expiry_period: timedelta = timedelta(days=1),
        clock: Callable[[], datetime] | None = None,
        auto_version: bool = True,
        auto_expire: bool = True,
        compute_hashes: bool = True,
        hash_algorithm: str = "sha256",
    ) -> None:
        self.store = store
        self.expiry_period = expiry_period
        self.auto_version = auto_version
        self.auto_expire = auto_expire
        self.compute_hashes = compute_hashes
        self.hash_algorithm = hash_algorithm
        self._clock = clock or (lambda: datetime.now(UTC))

        self._signers: dict[str, list[Signer]] = defaultdict(list)
        self._signer_resolver: Callable[[str], Iterable[Signer]] | None = None
        if callable(signers):
            self._signer_resolver = signers
        elif signers is not None:
            for role, role_signers in signers.items():
                self._signers[role].extend(_coerce_signers(role_signers))

        self._reads: dict[str, ReadRecord] = {}
        self._working: dict[str, Metadata] = {}
        self._prepared: set[str] = set()
        self._dirty: set[str] = set()
        self._touched: set[str] = set()
        self._signed: dict[str, Metadata] = {}
        self._signed_payload_digests: dict[str, str] = {}
        self._closed = False
        self._committed = False

    @property
    def read_set(self) -> dict[str, ReadRecord]:
        """Frozen read records, keyed by role."""
        return dict(self._reads)

    @property
    def reads(self) -> dict[str, ReadRecord]:
        """Alias for :attr:`read_set`."""
        return self.read_set

    @property
    def read_versions(self) -> dict[str, int | None]:
        """Frozen versions keyed by role."""
        return {role: record.version for role, record in self._reads.items()}

    @property
    def read_digests(self) -> dict[str, str | None]:
        """Frozen byte digests keyed by role."""
        return {role: record.digest for role, record in self._reads.items()}

    @property
    def signed_roles(self) -> frozenset[str]:
        """Roles with a frozen signed payload."""
        return frozenset(self._signed)

    @property
    def dirty_roles(self) -> frozenset[str]:
        """Roles with edits newer than their last signature."""
        return frozenset(self._dirty)

    @property
    def touched_roles(self) -> frozenset[str]:
        """Roles loaded or changed by this draft."""
        return frozenset(self._touched)

    @property
    def committed(self) -> bool:
        """True after a successful commit."""
        return self._committed

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *exc_info: object) -> bool:
        if not self._committed:
            self.abort()
        return False

    def _check_open(self) -> None:
        if self._closed:
            raise DraftClosedError("draft is already closed")

    def abort(self) -> None:
        """Abort the draft. Nothing has been written to the store."""
        self._closed = True

    def _ensure_loaded(self, role: str) -> Metadata:
        if role in self._working:
            return self._working[role]

        stored = self.store.read(role)
        if stored is None:
            md = Metadata(_SIGNED_INIT.get(role, Targets)())
            md.signed.version = 0
        else:
            md = deepcopy(stored.metadata)

        self._reads.setdefault(role, ReadRecord.from_stored(role, stored))
        self._working[role] = md
        return md

    def read(self, role: str) -> Metadata:
        """Read a role and freeze its current version and byte digest."""
        self._check_open()
        return deepcopy(self._ensure_loaded(role))

    def open(self, role: str) -> Metadata:
        """Alias for :meth:`read`."""
        return self.read(role)

    def _prepare(self, role: str, md: Metadata) -> None:
        record = self._reads[role]
        base_version = record.version or 0
        if self.auto_version and md.signed.version <= base_version:
            md.signed.version = base_version + 1
        if self.auto_expire:
            md.signed.expires = self._clock() + self.expiry_period
        self._prepared.add(role)

    @contextmanager
    def edit(self, role: str) -> Generator[object, None, None]:
        """Edit a role's signed payload in the draft."""
        self._check_open()
        md = self._ensure_loaded(role)
        before = deepcopy(md)
        self._prepare(role, md)
        self._touched.add(role)
        try:
            yield md.signed
        except AbortEdit:
            self._working[role] = before
            self._dirty.discard(role)
        except Exception:
            self._working[role] = before
            raise
        else:
            self._dirty.add(role)

    @contextmanager
    def edit_root(self) -> Generator[Root, None, None]:
        """Edit root metadata in the draft."""
        with self.edit(Root.type) as root:
            if not isinstance(root, Root):
                raise AssertionError("Unexpected root type")
            yield root

    @contextmanager
    def edit_timestamp(self) -> Generator[Timestamp, None, None]:
        """Edit timestamp metadata in the draft."""
        with self.edit(Timestamp.type) as timestamp:
            if not isinstance(timestamp, Timestamp):
                raise AssertionError("Unexpected timestamp type")
            yield timestamp

    @contextmanager
    def edit_snapshot(self) -> Generator[Snapshot, None, None]:
        """Edit snapshot metadata in the draft."""
        with self.edit(Snapshot.type) as snapshot:
            if not isinstance(snapshot, Snapshot):
                raise AssertionError("Unexpected snapshot type")
            yield snapshot

    @contextmanager
    def edit_targets(
        self, rolename: str = Targets.type
    ) -> Generator[Targets, None, None]:
        """Edit targets metadata in the draft."""
        with self.edit(rolename) as targets:
            if not isinstance(targets, Targets):
                raise AssertionError(f"Unexpected targets ({rolename}) type")
            yield targets

    def _resolve_signers(
        self, role: str, signers: Iterable[Signer] | Signer | None
    ) -> list[Signer]:
        if signers is not None:
            return _coerce_signers(signers)
        if self._signer_resolver is not None:
            return list(self._signer_resolver(role))
        return list(self._signers.get(role, []))

    def sign(
        self,
        role: str,
        signers: Iterable[Signer] | Signer | None = None,
        *,
        append: bool = False,
    ) -> Metadata:
        """Sign a role and freeze the exact signed payload."""
        self._check_open()
        # Metadata is only valid relative to a specific root. Freeze the
        # current root so a concurrent root update also conflicts.
        self._ensure_loaded(Root.type)
        md = self._ensure_loaded(role)
        if role in self._dirty or md.signed.version < 1:
            self._prepare(role, md)

        resolved = self._resolve_signers(role, signers)
        if not resolved and not (append and md.signatures):
            raise DraftError(f"no signers available for {role}")

        frozen = deepcopy(md)
        if not append:
            frozen.signatures.clear()
        for signer in resolved:
            frozen.sign(signer, append=True)

        self._stage_frozen(role, frozen)
        return deepcopy(frozen)

    def stage(
        self,
        role: str,
        md: Metadata,
        *,
        read: ReadRecord | None = None,
    ) -> Metadata:
        """Stage an already signed metadata object without rewriting it.

        This is used when retrying a conflict: signatures for roles outside the
        conflict closure can be carried over byte-for-byte.
        """
        self._check_open()
        self._ensure_loaded(Root.type)
        frozen = deepcopy(md)
        if not frozen.signatures:
            raise DraftError(f"staged {role} has no signatures")

        expected = _SIGNED_INIT.get(role)
        if expected is not None and not isinstance(frozen.signed, expected):
            raise DraftError(f"staged role {role} has wrong metadata type")
        if expected is None and not isinstance(frozen.signed, Targets):
            raise DraftError(f"staged delegated role {role} is not targets")

        if read is None:
            stored = self.store.read(role)
            read = ReadRecord.from_stored(role, stored)
            if stored is not None:
                if frozen.signed.version < stored.version:
                    raise DraftError(f"staged {role} version rollback")
                if (
                    frozen.signed.version == stored.version
                    and _sha256(frozen.signed_bytes) != stored.signed_digest
                ):
                    raise DraftError(
                        f"staged {role} changed payload without version bump"
                    )

        self._reads.setdefault(role, read)
        self._stage_frozen(role, frozen)
        return deepcopy(frozen)

    def _stage_frozen(self, role: str, frozen: Metadata) -> None:
        payload_digest = _sha256(frozen.signed_bytes)
        self._working[role] = deepcopy(frozen)
        self._signed[role] = frozen
        self._signed_payload_digests[role] = payload_digest
        self._dirty.discard(role)
        self._touched.add(role)

    def signed_metadata(self, role: str) -> Metadata:
        """Return a copy of the frozen signed metadata for ``role``."""
        return deepcopy(self._signed[role])

    def get_signed(self, role: str) -> Metadata:
        """Alias for :meth:`signed_metadata`."""
        return self.signed_metadata(role)

    def staged_bytes(self, role: str) -> bytes:
        """Return the exact bytes that would be published for ``role``."""
        return _serialize(self._signed[role])

    def signed_bytes(self, role: str) -> bytes:
        """Alias for :meth:`staged_bytes`."""
        return self.staged_bytes(role)

    def signed_payload_digest(self, role: str) -> str:
        """Return the frozen canonical signed-payload digest for ``role``."""
        return self._signed_payload_digests[role]

    def _published_meta(self, role: str) -> tuple[int, bytes] | None:
        if role in self._signed:
            md = self._signed[role]
            return md.signed.version, _serialize(md)
        if role in self._dirty:
            raise UnsignedDraftError([role])

        stored = self.store.read(role)
        if stored is None:
            return None
        self._reads.setdefault(role, ReadRecord.from_stored(role, stored))
        return stored.version, stored.data

    def _targets_roles(self) -> set[str]:
        roles = set(self.store.roles())
        roles.update(self._working)
        roles.update(self._signed)
        return {
            role
            for role in roles
            if role not in (Root.type, Snapshot.type, Timestamp.type)
        }

    def update_snapshot(self, force: bool = False) -> bool:
        """Update snapshot meta from the draft's targets state.

        The targets roles that were edited must already be signed: snapshot
        hashes are computed over the exact bytes that will be published.
        """
        self._check_open()
        snapshot_md = self._ensure_loaded(Snapshot.type)
        changed = force

        for role in sorted(self._targets_roles()):
            published = self._published_meta(role)
            if published is None:
                continue
            version, data = published
            if self.compute_hashes:
                meta = MetaFile(
                    version,
                    len(data),
                    {self.hash_algorithm: _sha256(data)},
                )
            else:
                meta = MetaFile(version)
            key = f"{role}.json"
            if snapshot_md.signed.meta.get(key) != meta:
                snapshot_md.signed.meta[key] = meta
                changed = True

        if changed:
            self._prepare(Snapshot.type, snapshot_md)
            self._dirty.add(Snapshot.type)
            self._touched.add(Snapshot.type)
        return changed

    def do_snapshot(self, force: bool = False) -> bool:
        """Alias for :meth:`update_snapshot`."""
        return self.update_snapshot(force)

    def update_timestamp(self, force: bool = False) -> bool:
        """Update timestamp meta from the draft's snapshot state."""
        self._check_open()
        timestamp_md = self._ensure_loaded(Timestamp.type)
        published = self._published_meta(Snapshot.type)
        if published is None:
            raise IncompleteCommitError(
                [Snapshot.type], "snapshot does not exist"
            )

        version, data = published
        if self.compute_hashes:
            meta = MetaFile(
                version, len(data), {self.hash_algorithm: _sha256(data)}
            )
        else:
            meta = MetaFile(version)

        changed = force or timestamp_md.signed.snapshot_meta != meta
        if changed:
            timestamp_md.signed.snapshot_meta = meta
            self._prepare(Timestamp.type, timestamp_md)
            self._dirty.add(Timestamp.type)
            self._touched.add(Timestamp.type)
        return changed

    def do_timestamp(self, force: bool = False) -> bool:
        """Alias for :meth:`update_timestamp`."""
        return self.update_timestamp(force)

    def _conflicts(self) -> list[RoleConflict]:
        conflicts = []
        for role in sorted(self._reads):
            expected = self._reads[role]
            actual = ReadRecord.from_stored(role, self.store.read(role))
            if not expected.matches(actual):
                conflicts.append(RoleConflict(role, expected, actual))
        return conflicts

    def _expected_reads(self) -> dict[str, ExpectedRead]:
        return {
            role: ExpectedRead(
                role, record.version, record.digest, record.exists
            )
            for role, record in self._reads.items()
        }

    def _re_sign_closure(
        self, conflict_roles: Iterable[str]
    ) -> tuple[str, ...]:
        signed = set(self._signed)
        affected: set[str] = set()
        for changed in conflict_roles:
            for signed_role in signed:
                if _depends_on(signed_role, changed):
                    affected.add(signed_role)
        return tuple(sorted(affected, key=_role_sort_key))

    def _changed_entries(self) -> dict[str, bytes]:
        entries: dict[str, bytes] = {}
        for role, md in self._signed.items():
            data = _serialize(md)
            stored = self.store.read(role)
            if stored is None or stored.data != data:
                entries[role] = data
        return entries

    def _verify_frozen_payloads(self) -> None:
        for role, md in self._signed.items():
            digest = _sha256(md.signed_bytes)
            if digest != self._signed_payload_digests[role]:
                raise SignedPayloadChangedError(
                    f"frozen signed payload for {role} changed"
                )

    def commit(self) -> CommitResult:
        """Validate the read set and atomically publish this draft."""
        self._check_open()
        if self._dirty:
            raise UnsignedDraftError(sorted(self._dirty, key=_role_sort_key))

        self._verify_frozen_payloads()
        entries = self._changed_entries()
        conflicts = self._conflicts()
        if conflicts:
            changed = (conflict.role for conflict in conflicts)
            re_sign = self._re_sign_closure(changed)
            raise DraftConflict(conflicts, re_sign, self)

        if entries:
            self._validate_publish(entries)

        try:
            generation = self.store.commit(
                entries, expected=self._expected_reads()
            )
        except StoreConflict as e:
            conflicts = self._conflicts()
            if not conflicts:
                role = e.role
                expected = self._reads[role]
                actual = ReadRecord.from_stored(role, e.actual)
                conflicts = [RoleConflict(role, expected, actual)]
            changed = (conflict.role for conflict in conflicts)
            re_sign = self._re_sign_closure(changed)
            raise DraftConflict(conflicts, re_sign, self) from e
        self._closed = True
        self._committed = True
        roles = tuple(sorted(self._signed, key=_role_sort_key))
        return CommitResult(roles, generation, bool(entries))

    def _state_and_payloads(
        self, entries: Mapping[str, bytes]
    ) -> tuple[dict[str, Metadata], dict[str, bytes]]:
        state: dict[str, Metadata] = {}
        payloads: dict[str, bytes] = {}
        for role in self.store.roles():
            stored = self.store.read(role)
            if stored is not None:
                state[role] = stored.metadata
                payloads[role] = stored.data
        for role, data in entries.items():
            state[role] = Metadata.from_bytes(data)
            payloads[role] = data
        return state, payloads

    def _validate_publish(  # noqa: C901, PLR0912
        self, entries: Mapping[str, bytes]
    ) -> None:
        state, payloads = self._state_and_payloads(entries)
        required = [Root.type, Timestamp.type, Snapshot.type, Targets.type]
        missing = [role for role in required if role not in state]
        if missing:
            raise IncompleteCommitError(
                missing, "repository state is incomplete"
            )

        root_md = state[Root.type]
        if not isinstance(root_md.signed, Root):
            raise IncompleteCommitError([Root.type], "root has wrong type")
        snapshot_md = state[Snapshot.type]
        if not isinstance(snapshot_md.signed, Snapshot):
            raise IncompleteCommitError(
                [Snapshot.type], "snapshot has wrong type"
            )
        timestamp_md = state[Timestamp.type]
        if not isinstance(timestamp_md.signed, Timestamp):
            raise IncompleteCommitError(
                [Timestamp.type], "timestamp has wrong type"
            )
        targets_md = state[Targets.type]
        if not isinstance(targets_md.signed, Targets):
            raise IncompleteCommitError(
                [Targets.type], "targets has wrong type"
            )

        old_root = self.store.read(Root.type)
        if old_root is not None and Root.type in entries:
            try:
                old_root.metadata.signed.verify_delegate(
                    Root.type, root_md.signed_bytes, root_md.signatures
                )
            except UnsignedMetadataError as e:
                raise IncompleteCommitError(
                    [Root.type], "new root is not signed by previous root"
                ) from e
            if root_md.signed.version != old_root.version + 1:
                raise IncompleteCommitError(
                    [Root.type], "root version must increase by exactly one"
                )
        elif old_root is None and root_md.signed.version != 1:
            raise IncompleteCommitError([Root.type], "initial root must be v1")

        try:
            root_md.signed.verify_delegate(
                Root.type, root_md.signed_bytes, root_md.signatures
            )
            for role in TOP_LEVEL_ROLE_NAMES:
                if role == Root.type:
                    continue
                md = state[role]
                root_md.signed.verify_delegate(
                    role, md.signed_bytes, md.signatures
                )
        except UnsignedMetadataError as e:
            raise IncompleteCommitError(
                [Root.type], f"top-level signature verification failed: {e}"
            ) from e

        self._verify_snapshot(
            entries, state, payloads, snapshot_md, timestamp_md
        )
        self._verify_delegations(state)

        now = self._clock()
        published_roles = set(TOP_LEVEL_ROLE_NAMES) | set(entries)
        published_roles.update(
            key[: -len(".json")] for key in snapshot_md.signed.meta
        )
        for role in published_roles:
            md = state.get(role)
            if md is None:
                continue
            if md.signed.is_expired(now):
                raise IncompleteCommitError([role], f"{role} is expired")

    def _verify_snapshot(  # noqa: C901
        self,
        entries: Mapping[str, bytes],
        state: Mapping[str, Metadata],
        payloads: Mapping[str, bytes],
        snapshot_md: Metadata,
        timestamp_md: Metadata,
    ) -> None:
        snapshot = snapshot_md.signed
        timestamp = timestamp_md.signed
        if not isinstance(snapshot, Snapshot):
            raise IncompleteCommitError(
                [Snapshot.type], "snapshot has wrong type"
            )
        if not isinstance(timestamp, Timestamp):
            raise IncompleteCommitError(
                [Timestamp.type], "timestamp has wrong type"
            )

        non_targets = {Root.type, Snapshot.type, Timestamp.type}
        changed_targets = [role for role in entries if role not in non_targets]
        if changed_targets and Snapshot.type not in entries:
            raise IncompleteCommitError(
                [Snapshot.type], "targets changed without new snapshot"
            )
        if Snapshot.type in entries and Timestamp.type not in entries:
            raise IncompleteCommitError(
                [Timestamp.type], "snapshot changed without new timestamp"
            )

        snapshot_meta = timestamp.snapshot_meta
        if snapshot_meta.version != snapshot.version:
            raise IncompleteCommitError(
                [Timestamp.type],
                "timestamp does not reference snapshot version",
            )
        try:
            snapshot_meta.verify_length_and_hashes(payloads[Snapshot.type])
        except LengthOrHashMismatchError as e:
            raise IncompleteCommitError(
                [Snapshot.type], "snapshot digest does not match timestamp"
            ) from e

        for role, md in state.items():
            if role in non_targets:
                continue
            key = f"{role}.json"
            meta = snapshot.meta.get(key)
            if meta is None:
                if role in changed_targets:
                    raise IncompleteCommitError(
                        [Snapshot.type], f"snapshot does not contain {role}"
                    )
                continue
            if meta.version != md.signed.version:
                raise IncompleteCommitError(
                    [role], "snapshot references the wrong version"
                )
            try:
                meta.verify_length_and_hashes(payloads[role])
            except LengthOrHashMismatchError as e:
                raise IncompleteCommitError(
                    [role], "metadata digest does not match snapshot"
                ) from e

    def _verify_delegations(self, state: Mapping[str, Metadata]) -> None:
        visited = {Targets.type}

        def visit(name: str) -> None:
            delegator_md = state[name]
            delegator = delegator_md.signed
            if not isinstance(delegator, Targets):
                return
            if delegator.delegations is None:
                return

            children: set[str] = set()
            if delegator.delegations.roles is not None:
                children.update(delegator.delegations.roles)
            succinct = delegator.delegations.succinct_roles
            if succinct is not None:
                children.update(
                    role for role in state if succinct.is_delegated_role(role)
                )

            for child in sorted(children):
                if child not in state:
                    continue
                child_md = state[child]
                try:
                    delegator.verify_delegate(
                        child, child_md.signed_bytes, child_md.signatures
                    )
                except UnsignedMetadataError as e:
                    raise IncompleteCommitError(
                        [child], f"delegated signature verification failed: {e}"
                    ) from e
                if child not in visited:
                    visited.add(child)
                    visit(child)

        visit(Targets.type)

    def reopen(
        self, conflict: DraftConflict, **kwargs: object
    ) -> MetadataDraft:
        """Create a retry draft, preserving signatures outside ``re_sign``."""
        options = {
            "expiry_period": self.expiry_period,
            "clock": self._clock,
            "auto_version": self.auto_version,
            "auto_expire": self.auto_expire,
            "compute_hashes": self.compute_hashes,
            "hash_algorithm": self.hash_algorithm,
        }
        options.update(kwargs)
        new_draft = self.__class__(
            self.store,  # type: ignore[arg-type]
            self._signer_source(),
            **options,  # type: ignore[arg-type]
        )

        re_sign = set(conflict.re_sign)
        for role in set(self._signed) - re_sign:
            signed = deepcopy(self._signed[role])
            record = self._reads.get(role)
            if record is None:
                record = ReadRecord(role, None, None, None, False)
            new_draft.stage(role, signed, read=record)
        return new_draft

    def _signer_source(
        self,
    ) -> (
        Mapping[str, Iterable[Signer] | Signer]
        | Callable[[str], Iterable[Signer]]
    ):
        if self._signer_resolver is not None:
            return self._signer_resolver
        return self._signers


def _coerce_signers(
    signers: Iterable[Signer] | Signer,
) -> list[Signer]:
    if isinstance(signers, Signer):
        return [signers]
    return list(signers)


class StoreRepository(Repository):
    """Repository backed by an immutable MetadataStore.

    The regular ``Repository`` editing helpers remain available, but
    :meth:`draft` provides the optimistic transaction API.
    """

    def __init__(
        self,
        store: MetadataStore,
        signers: Mapping[str, Iterable[Signer] | Signer] | None = None,
        *,
        expiry_period: timedelta = timedelta(days=1),
        clock: Callable[[], datetime] | None = None,
        auto_initialize: bool = False,
    ) -> None:
        self.store = store
        self.expiry_period = expiry_period
        self._clock = clock or (lambda: datetime.now(UTC))
        self.signer_cache: dict[str, list[Signer]] = defaultdict(list)
        for role, role_signers in (signers or {}).items():
            self.signer_cache[role].extend(_coerce_signers(role_signers))
        if auto_initialize:
            self.initialize()

    def add_signer(self, role: str, signer: Signer) -> None:
        """Add a signer available to drafts for ``role``."""
        self.signer_cache[role].append(signer)

    def signer_for(self, role: str) -> list[Signer]:
        """Return signers available for ``role``."""
        return list(self.signer_cache.get(role, []))

    def draft(self, **kwargs: object) -> MetadataDraft:
        """Create an explicit draft transaction."""
        return MetadataDraft(
            self.store,
            self.signer_for,
            expiry_period=self.expiry_period,
            clock=self._clock,
            **kwargs,  # type: ignore[arg-type]
        )

    def transaction(self, **kwargs: object) -> MetadataDraft:
        """Alias for :meth:`draft`."""
        return self.draft(**kwargs)

    def begin(self, **kwargs: object) -> MetadataDraft:
        """Alias for :meth:`draft`."""
        return self.draft(**kwargs)

    def open(self, role: str) -> Metadata:
        """Load current metadata for ``role`` (without version changes)."""
        stored = self.store.read(role)
        if stored is not None:
            return deepcopy(stored.metadata)
        md = Metadata(_SIGNED_INIT.get(role, Targets)())
        md.signed.version = 0
        return md

    def close(self, role: str, md: Metadata) -> None:
        """Legacy single-role storage helper.

        Drafts should be used for multi-role commits. This method exists so the
        base Repository helpers remain usable with a StoreRepository.
        """
        stored = self.store.read(role)
        if stored is not None and md.signed.version <= stored.version:
            md.signed.version = stored.version + 1
        md.signed.version = max(md.signed.version, 1)
        md.signed.expires = self._clock() + self.expiry_period
        md.signatures.clear()
        for signer in self.signer_for(role):
            md.sign(signer, append=True)
        self.store.commit({role: _serialize(md)})

    @property
    def targets_infos(self) -> dict[str, MetaFile]:
        """Return current MetaFiles for all targets roles."""
        infos: dict[str, MetaFile] = {}
        for role in self.store.roles():
            if role in (Root.type, Snapshot.type, Timestamp.type):
                continue
            stored = self.store.read(role)
            if stored is None:
                continue
            infos[f"{role}.json"] = MetaFile(
                stored.version,
                len(stored.data),
                {"sha256": stored.digest},
            )
        return infos

    @property
    def snapshot_info(self) -> MetaFile:
        """Return the current snapshot MetaFile."""
        stored = self.store.read(Snapshot.type)
        if stored is None:
            return MetaFile(1)
        return MetaFile(
            stored.version, len(stored.data), {"sha256": stored.digest}
        )

    def initialize(self, force: bool = False) -> None:
        """Create a complete initial repository in one transaction."""
        if self.store.roles() and not force:
            raise ValueError("repository already initialized")
        if force:
            raise ValueError("force initialization is not supported")

        for role in TOP_LEVEL_ROLE_NAMES:
            if not self.signer_for(role):
                self.add_signer(role, CryptoSigner.generate_ecdsa())

        with self.draft() as draft:
            with draft.edit_root() as root:
                for role in TOP_LEVEL_ROLE_NAMES:
                    for signer in self.signer_for(role):
                        root.add_key(signer.public_key, role)
            draft.sign(Root.type)

            for role in (Targets.type, Snapshot.type, Timestamp.type):
                with draft.edit(role):
                    pass
                draft.sign(role)

            draft.update_snapshot()
            draft.sign(Snapshot.type)
            draft.update_timestamp()
            draft.sign(Timestamp.type)
            draft.commit()


class InMemoryRepository(StoreRepository):
    """StoreRepository with a MemoryStore, initialized by default."""

    def __init__(
        self,
        *,
        signers: Mapping[str, Iterable[Signer] | Signer] | None = None,
        initialize: bool = True,
        expiry_period: timedelta = timedelta(days=1),
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        from tuf.repository._store import MemoryStore  # noqa: PLC0415

        super().__init__(
            MemoryStore(),
            signers=signers,
            expiry_period=expiry_period,
            clock=clock,
            auto_initialize=initialize,
        )

    @classmethod
    def create(cls, **kwargs: object) -> InMemoryRepository:
        """Create and initialize an in-memory repository."""
        return cls(**kwargs)  # type: ignore[arg-type]


class FileRepository(StoreRepository):
    """StoreRepository with a FileStore.

    The repository is not initialized automatically: file stores are often
    opened on existing content.
    """

    def __init__(
        self,
        path: str,
        *,
        signers: Mapping[str, Iterable[Signer] | Signer] | None = None,
        initialize: bool = False,
        expiry_period: timedelta = timedelta(days=1),
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        from tuf.repository._store import FileStore  # noqa: PLC0415

        super().__init__(
            FileStore(path),
            signers=signers,
            expiry_period=expiry_period,
            clock=clock,
            auto_initialize=initialize,
        )

    @classmethod
    def create(cls, path: str, **kwargs: object) -> FileRepository:
        """Create and initialize a file-backed repository."""
        return cls(path, initialize=True, **kwargs)  # type: ignore[arg-type]


# Imported here only for the public re-export convenience.
__all__ = [
    "AbortEdit",
    "CommitConflict",
    "CommitInterrupted",
    "CommitResult",
    "DraftClosedError",
    "DraftConflict",
    "DraftError",
    "FileRepository",
    "InMemoryRepository",
    "IncompleteCommitError",
    "MetadataDraft",
    "ReadRecord",
    "RoleClosure",
    "RoleConflict",
    "SignedPayloadChangedError",
    "StoreRepository",
    "UnsignedDraftError",
]
