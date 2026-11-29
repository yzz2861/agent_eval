# Copyright 2026 python-tuf contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Compatibility import for the explicit draft transaction API."""

from tuf.repository.draft import (  # noqa: F401
    CommitConflict,
    CommitResult,
    Draft,
    DraftConflict,
    DraftError,
    MetadataDraft,
    ReadRecord,
    RepositoryDraft,
    RoleConflict,
    StoreRepository,
    TransactionalRepository,
)
