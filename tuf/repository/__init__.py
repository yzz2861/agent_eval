# Copyright 2021-2022 python-tuf contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Repository API: A helper library for repository implementations

This module is intended to make any "metadata editing" applications easier to
implement: this includes repository applications, CI integration components as
well as developer and signing tools.

The repository module is not considered part of the stable python-tuf API yet.

Explicit optimistic draft transactions are documented in
``docs/repository-drafts.md``.
"""

from tuf.repository._draft import (  # noqa: F401
    CommitConflict,
    CommitResult,
    DraftClosedError,
    DraftConflict,
    DraftError,
    FileRepository,
    IncompleteCommitError,
    InMemoryRepository,
    MetadataDraft,
    ReadRecord,
    RoleClosure,
    RoleConflict,
    SignedPayloadChangedError,
    StoreRepository,
    UnsignedDraftError,
)
from tuf.repository._repository import AbortEdit, Repository  # noqa: F401
from tuf.repository._store import (  # noqa: F401
    CommitInterrupted,
    ExpectedRead,
    FileStore,
    FilesystemStore,
    InMemoryStore,
    MemoryMetadataStore,
    MemoryStore,
    MetadataStore,
    StorageError,
    StoreConflict,
    StoredMetadata,
    StoreFetcher,
)

# Explicit, discoverable aliases for the draft transaction type.
Draft = MetadataDraft
RepositoryDraft = MetadataDraft
TransactionalRepository = StoreRepository
