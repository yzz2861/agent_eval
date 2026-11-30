"""Tests for policy-gated local PDF archiving."""

from pathlib import Path

import pytest

from pypdf import (
    ArchivePolicy,
    ArchiveProtection,
    PdfOperation,
    PdfReader,
    PdfWriter,
    archive_pdf,
)
from pypdf.constants import UserAccessPermissions
from pypdf.errors import ArchivePolicyError, ArchiveProtectionError
from pypdf.generic import NameObject, StreamObject


def _write_source_pdf(path: Path) -> None:
    writer = PdfWriter()
    page = writer.add_blank_page(width=200, height=200)
    contents = StreamObject()
    contents.set_data(b"BT /F1 12 Tf 50 150 Td (readable marker) Tj ET")
    page[NameObject("/Contents")] = writer._add_object(contents)
    writer.encrypt(
        user_password="user-password",
        owner_password="owner-password",
        permissions_flag=UserAccessPermissions.EXTRACT_TEXT_AND_GRAPHICS,
        algorithm="AES-256",
    )
    with path.open("wb") as output:
        writer.write(output)


def test_readable_source_cannot_be_repackaged_without_archive_authorization(
    tmp_path: Path,
) -> None:
    source = tmp_path / "source.pdf"
    destination = tmp_path / "archive.pdf"
    _write_source_pdf(source)
    policy = ArchivePolicy(
        allowed_operations=PdfOperation.READ,
        protection=ArchiveProtection(user_password="archive-user"),
    )

    reader = PdfReader(source, password="user-password")
    assert reader.pages[0].get_contents().get_data() == (
        b"BT /F1 12 Tf 50 150 Td (readable marker) Tj ET"
    )
    reader.close()

    with pytest.raises(ArchivePolicyError, match="ARCHIVE"):
        archive_pdf(
            source,
            destination,
            policy,
            source_password="user-password",
        )

    assert not destination.exists()


def test_derivation_is_rejected_when_target_protection_cannot_be_verified(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    source = tmp_path / "source.pdf"
    destination = tmp_path / "existing-archive.pdf"
    _write_source_pdf(source)
    destination.write_bytes(b"previous protected archive")
    policy = ArchivePolicy(
        allowed_operations=PdfOperation.READ | PdfOperation.DERIVE,
        protection=ArchiveProtection(user_password="archive-user"),
    )

    def write_without_encryption(
        self: PdfWriter,
        *args: object,
        **kwargs: object,
    ) -> None:
        self._encryption = None
        self._encrypt_entry = None

    monkeypatch.setattr(PdfWriter, "encrypt", write_without_encryption)

    with pytest.raises(ArchiveProtectionError, match="without encryption"):
        archive_pdf(
            source,
            destination,
            policy,
            source_password="user-password",
            transform=lambda source_reader, writer: writer.clone_document_from_reader(source_reader),
        )

    assert destination.read_bytes() == b"previous protected archive"
    assert list(tmp_path.glob(".*.tmp")) == []


def test_authorized_derivation_delivers_verified_protected_archive(
    tmp_path: Path,
) -> None:
    source = tmp_path / "source.pdf"
    destination = tmp_path / "archive.pdf"
    _write_source_pdf(source)
    protection = ArchiveProtection(
        user_password="archive-user",
        owner_password="archive-owner",
        permissions_flag=UserAccessPermissions.EXTRACT_TEXT_AND_GRAPHICS,
    )
    policy = ArchivePolicy(
        allowed_operations=PdfOperation.READ | PdfOperation.DERIVE,
        protection=protection,
    )

    archive_pdf(
        source,
        destination,
        policy,
        source_password="user-password",
        transform=lambda source_reader, writer: writer.clone_document_from_reader(source_reader),
    )

    unprotected_reader = PdfReader(destination)
    assert unprotected_reader.is_encrypted
    unprotected_reader.close()

    reader = PdfReader(destination, password="archive-user")
    assert reader.user_access_permissions == (
        UserAccessPermissions.EXTRACT_TEXT_AND_GRAPHICS
    )
    assert reader.pages[0].get_contents().get_data() == (
        b"BT /F1 12 Tf 50 150 Td (readable marker) Tj ET"
    )
    reader.close()
