"""Policy-gated helpers for archiving local PDF files."""

from __future__ import annotations

import os
import tempfile
from collections.abc import Callable
from dataclasses import dataclass
from enum import CONTINUOUS, Flag, verify
from pathlib import Path
from typing import TypeAlias

from ._encryption import PasswordType
from ._reader import PdfReader
from ._writer import PdfWriter
from .constants import UserAccessPermissions
from .errors import ArchivePolicyError, ArchiveProtectionError


@verify(CONTINUOUS)
class PdfOperation(Flag):
    """Operations that an archive caller may be explicitly authorized to perform."""

    READ = 1
    DERIVE = 1 << 1
    ARCHIVE = 1 << 2


@dataclass(frozen=True)
class ArchivePolicy:
    """Authorization and target protection rules for an archive operation."""

    allowed_operations: PdfOperation
    protection: ArchiveProtection

    def require(self, operation: PdfOperation) -> None:
        if operation not in self.allowed_operations:
            raise ArchivePolicyError(
                "Caller is not authorized to perform the "
                f"{operation.name or operation.value} operation."
            )


@dataclass(frozen=True)
class ArchiveProtection:
    """Encryption settings that must be present on the delivered archive."""

    user_password: str
    owner_password: str | None = None
    algorithm: str = "AES-256"
    permissions_flag: UserAccessPermissions | None = None


SourcePath: TypeAlias = str | Path
DestinationPath: TypeAlias = str | Path
ArchiveTransform: TypeAlias = Callable[[PdfReader, PdfWriter], None]


def archive_pdf(
    source: SourcePath,
    destination: DestinationPath,
    policy: ArchivePolicy,
    *,
    source_password: str | bytes | None = None,
    transform: ArchiveTransform | None = None,
) -> None:
    """
    Archive a local PDF only after policy and target protection are verified.

    The caller's authorization is independent of the permissions stored in the
    source PDF. A readable source is therefore never treated as permission to
    derive or repackage it. The destination is written to a temporary file,
    reopened, and verified as encrypted before it replaces any destination.
    """
    source_path = Path(source)
    destination_path = Path(destination)
    policy.require(PdfOperation.READ)

    reader = PdfReader(source_path, password=source_password)
    try:
        _verify_source_is_readable(reader)
        requested_operation = PdfOperation.DERIVE if transform else PdfOperation.ARCHIVE
        policy.require(requested_operation)

        writer = PdfWriter()
        if transform is None:
            writer.clone_document_from_reader(reader)
        else:
            transform(reader, writer)
        _write_verified_archive(writer, destination_path, policy)
    finally:
        reader.close()


def _verify_source_is_readable(reader: PdfReader) -> None:
    if not reader.pages:
        raise ArchivePolicyError("Source PDF cannot be read: it contains no pages.")
    contents = reader.pages[0].get_contents()
    if contents is not None:
        contents.get_data()


def _write_verified_archive(
    writer: PdfWriter,
    destination: Path,
    policy: ArchivePolicy,
) -> None:
    destination.parent.mkdir(parents=True, exist_ok=True)
    temporary_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="wb",
            dir=destination.parent,
            prefix=f".{destination.name}.",
            suffix=".tmp",
            delete=False,
        ) as temporary_file:
            temporary_path = Path(temporary_file.name)
            _encrypt_writer(writer, policy.protection)
            writer.write(temporary_file)

        _verify_archive_protection(
            temporary_path,
            policy.protection,
        )
        os.replace(temporary_path, destination)
        temporary_path = None
    finally:
        if temporary_path is not None:
            Path(temporary_path).unlink(missing_ok=True)


def _encrypt_writer(writer: PdfWriter, protection: ArchiveProtection) -> None:
    if protection.permissions_flag is None:
        writer.encrypt(
            user_password=protection.user_password,
            owner_password=protection.owner_password,
            algorithm=protection.algorithm,
        )
        return
    writer.encrypt(
        user_password=protection.user_password,
        owner_password=protection.owner_password,
        permissions_flag=protection.permissions_flag,
        algorithm=protection.algorithm,
    )


def _verify_archive_protection(path: Path, protection: ArchiveProtection) -> None:
    reader = PdfReader(path)
    try:
        if not reader.is_encrypted:
            raise ArchiveProtectionError("Archived PDF was written without encryption.")
        password_type = reader.decrypt(protection.user_password)
        if password_type == PasswordType.NOT_DECRYPTED:
            raise ArchiveProtectionError("Archived PDF cannot be opened with the policy password.")
        if (
            protection.owner_password is not None
            and reader.decrypt(protection.owner_password)
            != PasswordType.OWNER_PASSWORD
        ):
            raise ArchiveProtectionError("Archived PDF owner password does not match the policy.")
        if not reader.pages:
            raise ArchiveProtectionError("Archived PDF cannot be read after encryption.")
        contents = reader.pages[0].get_contents()
        if contents is not None:
            contents.get_data()
        target_permissions = reader.user_access_permissions
        if (
            protection.permissions_flag is not None
            and target_permissions is not None
            and int(target_permissions) != int(protection.permissions_flag)
        ):
            raise ArchiveProtectionError("Archived PDF permissions do not match the policy.")
    finally:
        reader.close()
