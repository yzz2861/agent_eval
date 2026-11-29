# Copyright 2026 python-tuf contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Immutable metadata stores used by transactional repository drafts.

The stores in this module publish complete generations of metadata. A commit
either makes a full new generation visible or leaves the previous generation
untouched. Older generations are kept so that clients can still fetch
versioned metadata referenced by the previous timestamp or snapshot.
"""

from __future__ import annotations

import hashlib
import os
import re
import threading
from abc import ABC, abstractmethod
from contextlib import contextmanager
from dataclasses import dataclass, field
from typing import TYPE_CHECKING
from urllib import parse

try:
    import fcntl
except ImportError:  # pragma: no cover - non-POSIX platforms
    fcntl = None  # type: ignore[assignment]

from tuf.api.exceptions import DownloadHTTPError
from tuf.api.metadata import Metadata
from tuf.ngclient.fetcher import FetcherInterface

if TYPE_CHECKING:
    from collections.abc import Generator, Iterator, Mapping


class StorageError(Exception):
    """Base class for metadata storage errors."""


class CommitInterrupted(StorageError):  # noqa: N818
    """Raised when a commit is intentionally interrupted.

    Implementations must not make the interrupted generation visible. The
    previously published generation remains readable and verifiable.
    """


class StoreConflict(StorageError):  # noqa: N818
    """Raised if an expected read no longer matches the current value."""

    def __init__(
        self, role: str, expected: ExpectedRead, actual: StoredMetadata | None
    ) -> None:
        self.role = role
        self.expected = expected
        self.actual = actual
        super().__init__(f"read set conflict for {role}")


@dataclass(frozen=True)
class ExpectedRead:
    """Read guard compared atomically with the current store contents."""

    role: str
    version: int | None
    digest: str | None
    exists: bool


@dataclass(frozen=True)
class StoredMetadata:
    """One immutable serialized metadata object.

    ``data`` is the exact byte sequence served to clients. ``digest`` is the
    SHA-256 digest of those bytes; ``signed_digest`` is the digest of the
    canonical signed payload. Both are frozen with a read record so a draft can
    detect changes to content, not just changes to version numbers.
    """

    role: str
    data: bytes
    metadata: Metadata
    digest: str = field(init=False)
    signed_digest: str = field(init=False)

    def __post_init__(self) -> None:
        object.__setattr__(self, "digest", _sha256(self.data))
        object.__setattr__(
            self, "signed_digest", _sha256(self.metadata.signed_bytes)
        )

    @property
    def version(self) -> int:
        """Return the signed metadata version."""
        return self.metadata.signed.version

    @classmethod
    def from_bytes(cls, role: str, data: bytes) -> StoredMetadata:
        """Deserialize ``data`` and wrap it as stored metadata."""
        return cls(role, data, Metadata.from_bytes(data))


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _role_filename(role: str) -> str:
    return f"{parse.quote(role, safe='')}.json"


def _filename_role(filename: str) -> str:
    return parse.unquote(filename[: -len(".json")], encoding="utf-8")


def _validate_entries(
    current: Mapping[str, bytes], entries: Mapping[str, bytes]
) -> None:
    """Validate version/payload rules that every store implementation needs."""
    for role, data in entries.items():
        new_md = Metadata.from_bytes(data)
        old_data = current.get(role)
        if old_data is None:
            if new_md.signed.version < 1:
                raise StorageError(f"{role} version must be >= 1")
            continue

        old_md = Metadata.from_bytes(old_data)
        if new_md.signed.version < old_md.signed.version:
            raise StorageError(f"{role} version rollback")
        if new_md.signed.version == old_md.signed.version:
            old_payload = _sha256(old_md.signed_bytes)
            new_payload = _sha256(new_md.signed_bytes)
            if old_payload != new_payload:
                raise StorageError(
                    f"{role} payload changed without a version increment"
                )


def _check_expected(
    current: Mapping[str, bytes], expected: Mapping[str, ExpectedRead]
) -> None:
    for role, guard in expected.items():
        data = current.get(role)
        exists = data is not None
        if exists != guard.exists:
            actual = (
                None if data is None else StoredMetadata.from_bytes(role, data)
            )
            raise StoreConflict(role, guard, actual)
        if data is None:
            continue
        actual = StoredMetadata.from_bytes(role, data)
        if actual.version != guard.version or actual.digest != guard.digest:
            raise StoreConflict(role, guard, actual)


class MetadataStore(ABC):
    """Abstract immutable, generation-based metadata storage."""

    @abstractmethod
    def read(
        self, role: str, version: int | None = None
    ) -> StoredMetadata | None:
        """Return metadata for ``role``, optionally for a specific version."""
        raise NotImplementedError

    @abstractmethod
    def roles(self) -> set[str]:
        """Return role names in the current generation."""
        raise NotImplementedError

    @abstractmethod
    def commit(
        self,
        entries: Mapping[str, bytes],
        expected: Mapping[str, ExpectedRead] | None = None,
    ) -> int:
        """Atomically validate ``expected`` and publish all ``entries``."""
        raise NotImplementedError

    @property
    @abstractmethod
    def current_generation(self) -> int:
        """Return an identifier for the currently published generation."""
        raise NotImplementedError


class MemoryStore(MetadataStore):
    """In-memory immutable metadata store.

    Args:
        initial: Optional initial role to bytes mapping.

    Attributes:
        fail_next_commit: If true, the next commit raises CommitInterrupted
            before the new generation is made visible. The flag is consumed.
        interrupt_after: If set, a commit raises CommitInterrupted after this
            many entries have conceptually been written. Since memory writes
            are not visible before the generation swap, the old generation is
            still the published one. The value is consumed on use.
    """

    def __init__(self, initial: Mapping[str, bytes] | None = None) -> None:
        self._generations: list[dict[str, bytes]] = [dict(initial or {})]
        self._lock = threading.RLock()
        self.fail_next_commit = False
        self.interrupt_after: int | None = None

    @property
    def current_generation(self) -> int:
        with self._lock:
            return len(self._generations) - 1

    def _current(self) -> dict[str, bytes]:
        return self._generations[-1]

    def read(
        self, role: str, version: int | None = None
    ) -> StoredMetadata | None:
        """Return current or versioned metadata for ``role``."""
        with self._lock:
            if version is None:
                data = self._current().get(role)
                if data is None:
                    return None
                return StoredMetadata.from_bytes(role, data)

            for generation in reversed(self._generations):
                data = generation.get(role)
                if data is None:
                    continue
                stored = StoredMetadata.from_bytes(role, data)
                if stored.version == version:
                    return stored
            return None

    def roles(self) -> set[str]:
        """Return the role names in the current generation."""
        with self._lock:
            return set(self._current())

    def commit(
        self,
        entries: Mapping[str, bytes],
        expected: Mapping[str, ExpectedRead] | None = None,
    ) -> int:
        """Publish ``entries`` after checking ``expected`` under the lock."""
        with self._lock:
            current = self._current()
            if expected:
                _check_expected(current, expected)
            if not entries:
                return self.current_generation
            if self.fail_next_commit:
                self.fail_next_commit = False
                raise CommitInterrupted("commit interrupted before publish")
            if self.interrupt_after is not None:
                limit = self.interrupt_after
                self.interrupt_after = None
                if limit < len(entries):
                    raise CommitInterrupted(
                        f"commit interrupted after {limit} writes"
                    )

            _validate_entries(current, entries)
            new_generation = dict(current)
            new_generation.update(entries)
            self._generations.append(new_generation)
            return self.current_generation

    def history(self) -> list[dict[str, bytes]]:
        """Return immutable copies of all published generations."""
        with self._lock:
            return [dict(generation) for generation in self._generations]


class FileStore(MetadataStore):
    """Filesystem metadata store using immutable generation directories.

    The ``CURRENT`` file is the single atomic publication point: it is replaced
    only after every file in a generation has been written and fsynced. An
    interrupted commit can leave an orphan generation directory, but clients
    keep reading the previous generation through ``CURRENT``.

    Args:
        root: Directory where generations are stored.

    Attributes:
        fail_next_commit: If true, the next commit raises CommitInterrupted
            before ``CURRENT`` is replaced. The flag is consumed.
        interrupt_after: If set, a commit raises CommitInterrupted after this
            many files have been written in the new generation. ``CURRENT`` is
            not replaced. The value is consumed on use.
    """

    _generation_re = re.compile(r"^[0-9]{8}$")

    def __init__(self, root: str) -> None:
        self.root = os.path.abspath(root)
        self._generations_dir = os.path.join(self.root, "generations")
        self._current_path = os.path.join(self.root, "CURRENT")
        os.makedirs(self._generations_dir, exist_ok=True)
        self._lock = threading.RLock()
        self.fail_next_commit = False
        self.interrupt_after: int | None = None

    def _generation_ids(self) -> list[str]:
        try:
            names = os.listdir(self._generations_dir)
        except FileNotFoundError:
            return []
        return sorted(
            name
            for name in names
            if self._generation_re.match(name)
            and os.path.isdir(os.path.join(self._generations_dir, name))
        )

    def _current_id(self) -> str | None:
        try:
            with open(self._current_path, encoding="utf-8") as current_file:
                generation = current_file.read().strip()
        except FileNotFoundError:
            return None
        if not self._generation_re.match(generation):
            return None
        return generation

    def _generation_path(self, generation: str) -> str:
        return os.path.join(self._generations_dir, generation)

    def _read_generation(self, generation: str) -> dict[str, bytes]:
        directory = self._generation_path(generation)
        try:
            names = os.listdir(directory)
        except FileNotFoundError:
            return {}

        result: dict[str, bytes] = {}
        for filename in names:
            if not filename.endswith(".json"):
                continue
            with open(os.path.join(directory, filename), "rb") as metadata_file:
                result[_filename_role(filename)] = metadata_file.read()
        return result

    def _current(self) -> dict[str, bytes]:
        generation = self._current_id()
        if generation is None:
            return {}
        return self._read_generation(generation)

    @property
    def current_generation(self) -> int:
        with self._lock:
            generation = self._current_id()
            return 0 if generation is None else int(generation)

    def read(
        self, role: str, version: int | None = None
    ) -> StoredMetadata | None:
        """Return current or versioned metadata for ``role``."""
        with self._lock:
            current_generation = self._current_id()
            generations: list[str]
            if current_generation is None:
                generations = []
            elif version is None:
                generations = [current_generation]
            else:
                # Only generations at or below CURRENT were ever published.
                # Higher ids are orphan directories from interrupted commits
                # and must not become visible through a versioned fetch.
                current_id = int(current_generation)
                generations = [
                    generation
                    for generation in reversed(self._generation_ids())
                    if int(generation) <= current_id
                ]

            for generation in generations:
                path = os.path.join(
                    self._generation_path(generation), _role_filename(role)
                )
                try:
                    with open(path, "rb") as metadata_file:
                        data = metadata_file.read()
                except FileNotFoundError:
                    continue
                stored = StoredMetadata.from_bytes(role, data)
                if version is None or stored.version == version:
                    return stored
            return None

    def roles(self) -> set[str]:
        """Return the role names in the current generation."""
        with self._lock:
            return set(self._current())

    def _next_generation(self) -> str:
        ids = self._generation_ids()
        next_id = 1 if not ids else int(ids[-1]) + 1
        return f"{next_id:08d}"

    @contextmanager
    def _commit_lock(self) -> Generator[None, None, None]:
        """Serialize generation validation and swap across store instances."""
        with self._lock:
            if fcntl is None:  # pragma: no cover - non-POSIX platforms
                yield
                return
            lock_path = os.path.join(self.root, ".commit.lock")
            with open(lock_path, "a+b") as lock_file:
                fcntl.flock(lock_file.fileno(), fcntl.LOCK_EX)
                try:
                    yield
                finally:
                    fcntl.flock(lock_file.fileno(), fcntl.LOCK_UN)

    def commit(
        self,
        entries: Mapping[str, bytes],
        expected: Mapping[str, ExpectedRead] | None = None,
    ) -> int:
        """Publish ``entries`` after checking ``expected`` under the lock."""
        with self._commit_lock():
            current = self._current()
            if expected:
                _check_expected(current, expected)
            if not entries:
                return self.current_generation
            if self.fail_next_commit:
                self.fail_next_commit = False
                raise CommitInterrupted("commit interrupted before publish")

            _validate_entries(current, entries)

            generation = self._next_generation()
            directory = self._generation_path(generation)
            os.makedirs(directory)
            for written, (role, data) in enumerate(
                entries.items(), start=1
            ):
                filename = _role_filename(role)
                path = os.path.join(directory, filename)
                with open(path, "wb") as metadata_file:
                    metadata_file.write(data)
                    metadata_file.flush()
                    os.fsync(metadata_file.fileno())
                if (
                    self.interrupt_after is not None
                    and written >= self.interrupt_after
                    and written < len(entries)
                ):
                    self.interrupt_after = None
                    raise CommitInterrupted(
                        f"commit interrupted after {written} writes"
                    )

            temp_current = f"{self._current_path}.tmp"
            with open(temp_current, "w", encoding="utf-8") as current_file:
                current_file.write(generation)
                current_file.flush()
                os.fsync(current_file.fileno())
            os.replace(temp_current, self._current_path)
            return int(generation)

    def generation_dirs(self) -> list[str]:
        """Return all generation directories, including orphans."""
        with self._lock:
            return [
                self._generation_path(generation)
                for generation in self._generation_ids()
            ]


class StoreFetcher(FetcherInterface):
    """Fetcher that serves metadata directly from a MetadataStore."""

    def __init__(
        self,
        store: MetadataStore,
        metadata_prefix: str = "/metadata/",
        target_prefix: str = "/targets/",
        targets: Mapping[str, bytes] | None = None,
    ) -> None:
        self.store = store
        self.metadata_prefix = metadata_prefix
        self.target_prefix = target_prefix
        self.targets = dict(targets or {})

    def _fetch(self, url: str) -> Iterator[bytes]:
        path = parse.urlparse(url).path
        if path.startswith(self.metadata_prefix) and path.endswith(".json"):
            name = path[len(self.metadata_prefix) : -len(".json")]
            name = parse.unquote(name, encoding="utf-8")
            match = re.match(r"^(\d+)\.(.+)$", name)
            if match:
                version = int(match.group(1))
                role = match.group(2)
            else:
                version = None
                role = name

            stored = self.store.read(role, version)
            if stored is None:
                raise DownloadHTTPError(f"Unknown metadata {role}", 404)
            yield stored.data
            return

        if path.startswith(self.target_prefix):
            target_path = parse.unquote(
                path[len(self.target_prefix) :], encoding="utf-8"
            )
            data = self.targets.get(target_path)
            if data is None:
                raise DownloadHTTPError(f"Unknown target {target_path}", 404)
            yield data
            return

        raise DownloadHTTPError(f"Unknown path {path}", 404)


def store_from_dict(data: Mapping[str, bytes]) -> MemoryStore:
    """Create a MemoryStore from a role to bytes mapping.

    This helper exists mostly for tests and examples that want an explicit
    initial state without importing a concrete store class.
    """
    return MemoryStore(data)


# Discoverable aliases used by different repository applications.
InMemoryStore = MemoryStore
MemoryMetadataStore = MemoryStore
FilesystemStore = FileStore
