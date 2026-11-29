from __future__ import annotations

import struct

import pytest

from dissect.ntfs.attr import Attribute
from dissect.ntfs.c_ntfs import ATTRIBUTE_FLAG_ENCRYPTED, ATTRIBUTE_TYPE_CODE, c_ntfs
from dissect.ntfs.efs import (
    ISSUE_DUPLICATE_IDENTIFIER,
    ISSUE_MISSING_IDENTIFIER,
    ISSUE_OFFSET_CONFLICT,
    ISSUE_TRUNCATED_CONTAINER_COUNT,
    ISSUE_TRUNCATED_CONTAINER_DATA,
    ISSUE_TRUNCATED_FILE_KEY,
    ISSUE_UNKNOWN_CONTAINER_TYPE,
    ISSUE_UNKNOWN_EFS_VERSION,
    EfsMetadata,
)
from dissect.ntfs.mft import MftRecord


def build_container(
    container_type: int,
    identifier: bytes | None,
    payload: bytes = b"protected",
    *,
    encryption_version: int = 2,
    declared_length: int | None = None,
    declared_data_length: int | None = None,
    identifier_length: int | None = None,
) -> bytes:
    if identifier is None:
        data = payload
    else:
        data = struct.pack("<I", len(identifier) if identifier_length is None else identifier_length)
        data += identifier + payload

    length = 16 + len(data) if declared_length is None else declared_length
    data_length = len(data) if declared_data_length is None else declared_data_length
    return struct.pack("<IIII", container_type, encryption_version, length, data_length) + data


def build_efs(
    containers: list[bytes],
    *,
    version: int = 2,
    file_key: bytes = b"encrypted file key",
    container_count: int | None = None,
) -> bytes:
    count = len(containers) if container_count is None else container_count
    return b"".join(
        [
            struct.pack("<II", version, len(file_key)),
            file_key,
            struct.pack("<I", count),
            *containers,
        ]
    )


def align(value: int, alignment: int = 8) -> int:
    return (value + alignment - 1) & ~(alignment - 1)


def resident_attribute(
    attr_type: int,
    value: bytes,
    *,
    name: str = "",
    flags: int = 0,
    instance: int = 0,
) -> bytes:
    name_bytes = name.encode("utf-16-le")
    name_offset = 24 if name_bytes else 0
    value_offset = align(24 + len(name_bytes))
    record_length = align(value_offset + len(value))

    record = bytearray(record_length)
    struct.pack_into(
        "<IIBBHHH",
        record,
        0,
        attr_type,
        record_length,
        0,
        len(name),
        name_offset,
        flags,
        instance,
    )
    struct.pack_into("<IHBB", record, 16, len(value), value_offset, 0, 0)
    if name_bytes:
        record[name_offset : name_offset + len(name_bytes)] = name_bytes
    record[value_offset : value_offset + len(value)] = value
    return bytes(record)


def standard_information(*, encrypted: bool = False) -> bytes:
    value = bytearray(72)
    if encrypted:
        struct.pack_into("<I", value, 32, c_ntfs.FILE_ATTRIBUTE.ENCRYPTED.value)
    return resident_attribute(ATTRIBUTE_TYPE_CODE.STANDARD_INFORMATION.value, bytes(value))


def mft_record(*attributes: bytes) -> MftRecord:
    record = bytearray(1024)
    struct.pack_into("<4sHH", record, 0, b"FILE", 0x30, 3)
    struct.pack_into("<QHHHHII", record, 8, 0, 1, 1, 0x38, 1, 0, 1024)

    position = 0x38
    for attribute in attributes:
        record[position : position + len(attribute)] = attribute
        position += len(attribute)

    struct.pack_into("<II", record, position, ATTRIBUTE_TYPE_CODE.END.value, 0)
    position += 24
    struct.pack_into("<I", record, 24, position)

    # Apply the update sequence array used by real MFT records. Preserve the
    # bytes that live at the sector ends, then put the signature in their place.
    samples = [bytes(record[510:512]), bytes(record[1022:1024])]
    record[0x30:0x32] = b"\xaa\xbb"
    for index, sample in enumerate(samples):
        record[0x32 + index * 2 : 0x34 + index * 2] = sample
    record[510:512] = b"\xaa\xbb"
    record[1022:1024] = b"\xaa\xbb"

    return MftRecord.from_bytes(bytes(record))


def test_efs_metadata_preserves_version_roles_and_ranges() -> None:
    user_id = b"user-certificate-hash"
    recovery_id = b"recovery-cert-hash"
    data = build_efs(
        [
            build_container(1, user_id, b"user ciphertext"),
            build_container(2, recovery_id, b"recovery ciphertext"),
        ]
    )

    metadata = EfsMetadata.from_bytes(data)

    assert metadata.complete
    assert metadata.version == 2
    assert metadata.container_count == 2
    assert [container.kind for container in metadata.containers] == ["decryptor", "recovery_agent"]
    assert metadata.recovery_agent_status is True

    user, recovery = metadata.containers
    assert user.encryption_version == 2
    assert bytes(user.identifier) == user_id
    assert bytes(recovery.identifier) == recovery_id

    assert user.container_range == (user.header_offset, 16 + 4 + len(user_id) + len(b"user ciphertext"))
    assert user.data_range == (user.header_offset + 16, 4 + len(user_id) + len(b"user ciphertext"))
    assert user.identifiers[0].range == (user.data_offset + 4, len(user_id))
    assert user.protected_range == (user.identifiers[0].range.end, len(b"user ciphertext"))
    assert recovery.identifiers[0].range.offset > user.identifiers[0].range.offset


def test_efs_attribute_parser_keeps_original_attribute_range() -> None:
    data = build_efs([build_container(1, b"one")])
    attribute = Attribute.from_bytes(
        resident_attribute(ATTRIBUTE_TYPE_CODE.LOGGED_UTILITY_STREAM.value, data, name="$EFS")
    )

    assert attribute.is_efs
    assert attribute.efs is not None
    assert attribute.efs.version == 2
    assert attribute.efs.attribute_range == (0, len(attribute.header.fh.getvalue()))
    value_offset = attribute.header.header.Form.Resident.ValueOffset
    assert attribute.efs.value_range == (value_offset, len(data))


def test_efs_duplicate_public_identifiers_are_preserved() -> None:
    identifier = b"same-public-identifier"
    data = build_efs(
        [
            build_container(1, identifier, b"first"),
            build_container(2, identifier, b"second"),
        ]
    )

    metadata = EfsMetadata.from_bytes(data)

    assert metadata.complete
    assert len(metadata.identifiers) == 2
    assert all(item.duplicate for item in metadata.identifiers)
    assert metadata.identifiers[0].range != metadata.identifiers[1].range
    assert metadata.duplicate_identifiers[identifier] == metadata.identifiers
    assert ISSUE_DUPLICATE_IDENTIFIER in metadata.issue_codes
    assert metadata.recovery_agent_status is True


def test_efs_offset_conflict_is_not_treated_as_absence() -> None:
    container = build_container(
        1,
        b"identifier",
        b"payload",
        declared_length=20,
    )
    metadata = EfsMetadata.from_bytes(build_efs([container]))

    assert not metadata.complete
    assert ISSUE_OFFSET_CONFLICT in metadata.issue_codes
    assert metadata.recovery_agent_status is None
    assert metadata.unconfirmed


def test_efs_unknown_container_type_is_not_a_negative_recovery_result() -> None:
    data = build_efs([build_container(7, b"unknown-id", b"opaque")])
    metadata = EfsMetadata.from_bytes(data)

    assert metadata.complete
    assert ISSUE_UNKNOWN_CONTAINER_TYPE in metadata.issue_codes
    assert metadata.unknown_containers == tuple(metadata.containers)
    assert metadata.recovery_agent_status is None
    assert metadata.unconfirmed


def test_complete_known_containers_can_prove_recovery_absence() -> None:
    metadata = EfsMetadata.from_bytes(build_efs([build_container(1, b"user-id")]))

    assert metadata.complete
    assert metadata.recovery_agents == ()
    assert metadata.recovery_agent_status is False
    assert metadata.unconfirmed == ()


def test_unknown_efs_version_keeps_recovery_status_unknown() -> None:
    metadata = EfsMetadata.from_bytes(build_efs([build_container(1, b"user-id")], version=3))

    assert metadata.complete
    assert ISSUE_UNKNOWN_EFS_VERSION in metadata.issue_codes
    assert metadata.recovery_agent_status is None
    assert metadata.unconfirmed


@pytest.mark.parametrize(
    ("data", "expected_issue"),
    [
        (struct.pack("<II", 2, 64) + b"short", ISSUE_TRUNCATED_FILE_KEY),
        (build_efs([build_container(1, b"id")])[:-2], ISSUE_TRUNCATED_CONTAINER_DATA),
    ],
)
def test_efs_partial_collection_remains_unknown(data: bytes, expected_issue: str) -> None:
    metadata = EfsMetadata.from_bytes(data)

    assert not metadata.complete
    assert expected_issue in metadata.issue_codes
    assert metadata.recovery_agent_status is None
    assert any("unknown role" in reason or "truncated" in reason for reason in metadata.unconfirmed)


def test_efs_missing_container_is_partial_and_unknown() -> None:
    data = build_efs([build_container(1, b"id")], container_count=2)
    metadata = EfsMetadata.from_bytes(data)

    assert not metadata.complete
    assert ISSUE_TRUNCATED_CONTAINER_COUNT in metadata.issue_codes
    assert metadata.recovery_agent_status is None


def test_efs_missing_identifier_is_not_proof_of_no_recovery() -> None:
    data = build_efs([build_container(2, b"", b"opaque-without-identifier")])
    metadata = EfsMetadata.from_bytes(data)

    assert metadata.recovery_agents
    assert ISSUE_MISSING_IDENTIFIER in metadata.issue_codes
    assert metadata.unconfirmed


def test_record_and_named_stream_protection_are_kept_separate() -> None:
    efs_data = build_efs(
        [
            build_container(1, b"user-id", b"user"),
            build_container(2, b"recovery-id", b"recovery"),
        ]
    )
    record = mft_record(
        standard_information(encrypted=True),
        resident_attribute(ATTRIBUTE_TYPE_CODE.DATA.value, b"default", flags=ATTRIBUTE_FLAG_ENCRYPTED),
        resident_attribute(ATTRIBUTE_TYPE_CODE.DATA.value, b"plain named", name="plain.txt"),
        resident_attribute(ATTRIBUTE_TYPE_CODE.LOGGED_UTILITY_STREAM.value, efs_data, name="$EFS"),
    )

    assert record.is_encrypted()
    assert record.efs is not None
    assert record.efs.complete
    assert record.efs_metadata.version == 2
    assert record.efs.origin == record.efs.source.value_offset
    first_identifier = record.efs.identifiers[0]
    assert first_identifier.absolute_range(record.efs.origin).offset == record.efs.origin + first_identifier.offset
    assert record.encrypted_streams == [""]

    default_stream = record.stream_protection[""]
    plain_stream = record.stream_protection["plain.txt"]
    assert default_stream.declared_encrypted
    assert default_stream.recovery_status is True
    assert default_stream.recovery_agents
    assert default_stream.recovery_entry_scope == "file_record"
    assert not default_stream.recovery_entry_attributable

    assert not plain_stream.declared_encrypted
    assert plain_stream.recovery_status is False
    assert plain_stream.recovery_agents == ()

    assert record.protection.recovery_status is True
    assert len(record.protection.record_declarations) == 1
    assert record.protection.record_declarations[0][0] & c_ntfs.FILE_ATTRIBUTE.ENCRYPTED
    assert record.protection.recovery_agents == record.protection.recovery_agents
    assert any("not a specific data stream" in reason for reason in record.protection.unconfirmed)


def test_record_without_efs_cannot_claim_no_recovery_entry() -> None:
    record = mft_record(
        standard_information(encrypted=True),
        resident_attribute(ATTRIBUTE_TYPE_CODE.DATA.value, b"ciphertext", flags=ATTRIBUTE_FLAG_ENCRYPTED),
    )

    assert record.efs is None
    assert not record.has_efs
    assert record.protection.recovery_status is None
    assert record.stream_protection[""].recovery_status is None
    assert any("$EFS metadata" in reason for reason in record.protection.unconfirmed)
