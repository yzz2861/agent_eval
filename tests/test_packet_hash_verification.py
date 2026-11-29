import hashlib
import io
import struct

from pcapng import FileScanner, calculate_hash, verify_packet_hashes
from pcapng.blocks import (
    EnhancedPacket,
    InterfaceDescription,
    ObsoletePacket,
    SectionHeader,
)
from pcapng.hashes import (
    ALGORITHM_CRC32,
    ALGORITHM_MD5,
    ALGORITHM_SHA1,
    ALGORITHM_TWOS_COMPLEMENT,
    ALGORITHM_XOR,
    EVIDENCE_MALFORMED,
    EVIDENCE_DUPLICATE_CONFLICT,
    EVIDENCE_MATCH,
    EVIDENCE_PACKET_TRUNCATED,
    EVIDENCE_UNKNOWN_ALGORITHM,
    STATUS_MALFORMED,
    STATUS_MISMATCH,
    STATUS_MATCH,
    STATUS_PACKET_TRUNCATED,
    STATUS_UNKNOWN_ALGORITHM,
    SUPPORTED_HASH_ALGORITHMS,
)
from pcapng.writer import FileWriter


def _write_short_capture_with_hashes(hashes):
    data = b"abcdefgh"
    shb = SectionHeader(endianness=">")
    idb = shb.new_member(InterfaceDescription, snaplen=len(data))
    epb = shb.new_member(
        EnhancedPacket,
        packet_len=16,
        packet_data=data,
        options={
            "epb_dropcount": 1,
            "epb_hash": [(algorithm, digest) for algorithm, digest in hashes],
        },
    )

    stream = io.BytesIO()
    writer = FileWriter(stream, shb)
    writer.write_block(epb)
    return data, stream


def test_short_capture_verifies_each_hash_declaration_independently():
    data = b"abcdefgh"
    matching_md5 = hashlib.md5(data).digest()
    conflicting_md5 = b"\xff" * 16
    unknown_digest = b"not-a-known-algorithm"
    _, stream = _write_short_capture_with_hashes(
        [
            (ALGORITHM_MD5, matching_md5),
            (ALGORITHM_MD5, conflicting_md5),
            (99, unknown_digest),
        ]
    )

    stream.seek(0)
    blocks = list(FileScanner(stream))
    packet = blocks[-1]
    results = verify_packet_hashes(blocks)

    assert len(results) == 3
    assert [result.option_index for result in results] == [0, 1, 2]
    assert all(result.input.captured_bytes == data for result in results)
    assert all(result.input.captured_len == len(data) for result in results)
    assert all(result.input.original_len == 16 for result in results)
    assert all(result.input.truncated for result in results)

    assert results[0].algorithm == "md5"
    assert results[0].declared_digest == matching_md5
    assert results[0].actual_digest == matching_md5
    assert results[0].status == STATUS_PACKET_TRUNCATED
    assert results[0].evidence == (
        EVIDENCE_PACKET_TRUNCATED,
        EVIDENCE_MATCH,
    )

    assert results[1].algorithm == "md5"
    assert results[1].declared_digest == conflicting_md5
    assert results[1].actual_digest == matching_md5
    assert results[1].status == STATUS_MISMATCH
    assert EVIDENCE_DUPLICATE_CONFLICT in results[1].evidence
    assert EVIDENCE_PACKET_TRUNCATED in results[1].evidence

    assert results[2].algorithm_id == 99
    assert results[2].algorithm is None
    assert results[2].declared_digest == unknown_digest
    assert results[2].actual_digest is None
    assert results[2].status == STATUS_UNKNOWN_ALGORITHM
    assert EVIDENCE_UNKNOWN_ALGORITHM in results[2].evidence
    assert EVIDENCE_PACKET_TRUNCATED in results[2].evidence


def test_hash_calculation_never_uses_original_length():
    assert SUPPORTED_HASH_ALGORITHMS == frozenset(range(5))
    data = b"abcdefgh"
    assert calculate_hash(ALGORITHM_TWOS_COMPLEMENT, data, 4) == (
        -(int.from_bytes(data[:4], "big") + int.from_bytes(data[4:], "big"))
        & 0xFFFFFFFF
    ).to_bytes(4, "big")
    assert calculate_hash(ALGORITHM_XOR, data, 2) == b"\x00\x08"
    assert calculate_hash(ALGORITHM_CRC32, data) == bytes.fromhex("aeef2a50")
    assert calculate_hash(ALGORITHM_MD5, data) == hashlib.md5(data).digest()
    assert calculate_hash(ALGORITHM_SHA1, data) == hashlib.sha1(data).digest()
    assert (
        calculate_hash(ALGORITHM_MD5, data) != hashlib.md5(data + b"\x00" * 8).digest()
    )


def test_complete_packet_match_is_not_marked_as_truncated():
    data = b"abcdefgh"
    shb = SectionHeader(endianness=">")
    shb.new_member(InterfaceDescription, snaplen=len(data))
    epb = shb.new_member(
        EnhancedPacket,
        packet_len=len(data),
        packet_data=data,
        options={"epb_hash": [(ALGORITHM_SHA1, hashlib.sha1(data).digest())]},
    )
    stream = io.BytesIO()
    FileWriter(stream, shb).write_block(epb)

    stream.seek(0)
    result = verify_packet_hashes(list(FileScanner(stream)))[0]

    assert result.status == STATUS_MATCH
    assert result.input.truncated is False
    assert result.evidence == (EVIDENCE_MATCH,)


def test_repeated_unknown_or_malformed_hashes_still_get_conflict_evidence():
    shb = SectionHeader(endianness=">")
    shb.new_member(InterfaceDescription)
    packet = shb.new_member(
        EnhancedPacket,
        packet_len=3,
        packet_data=b"abc",
        options={
            "epb_hash": [
                (99, b"first"),
                (99, b"second-different"),
            ]
        },
    )

    results = verify_packet_hashes([packet])

    assert results[0].status == STATUS_UNKNOWN_ALGORITHM
    assert results[1].status == STATUS_UNKNOWN_ALGORITHM
    assert EVIDENCE_DUPLICATE_CONFLICT in results[1].evidence
    assert EVIDENCE_MALFORMED not in results[1].evidence


def test_obsolete_packet_pack_hash_uses_same_verification_view():
    data = b"obsolete"
    shb = SectionHeader(endianness=">")
    shb.new_member(InterfaceDescription, snaplen=len(data))
    packet = shb.new_member(
        ObsoletePacket,
        packet_len=len(data),
        packet_data=data,
        options={"pack_hash": [(ALGORITHM_MD5, hashlib.md5(data).digest())]},
    )

    result = verify_packet_hashes([packet])[0]

    assert result.block_type == "ObsoletePacket"
    assert result.option_name == "pack_hash"
    assert result.status == STATUS_MATCH
    assert result.input.captured_bytes == data
    assert result.location.interface_id == 0


def test_hash_results_retain_section_interface_block_and_option_positions():
    matching_md5 = hashlib.md5(b"abcdefgh").digest()
    _, stream = _write_short_capture_with_hashes([(ALGORITHM_MD5, matching_md5)])

    stream.seek(0)
    blocks = list(FileScanner(stream))
    packet = blocks[-1]
    result = verify_packet_hashes(blocks)[0]
    raw = stream.getvalue()
    option_offset = raw.find(struct.pack(">H H", 3, 17))

    assert result.location.section_index == packet.position.section_index
    assert result.location.interface_id == packet.interface_id
    assert result.location.block_index == packet.position.block_index
    assert result.location.section_block_index == packet.position.section_block_index
    assert result.location.file_offset == packet.position.file_offset
    assert result.location.option_index == 0
    assert result.location.option_file_offset == option_offset


def test_positions_continue_across_sections_but_section_indexes_reset():
    data = b"abcd"
    stream = io.BytesIO()
    for section_index in range(2):
        shb = SectionHeader(endianness=">")
        shb.new_member(InterfaceDescription, snaplen=len(data))
        epb = shb.new_member(
            EnhancedPacket,
            packet_len=len(data),
            packet_data=data,
            options={"epb_hash": [(ALGORITHM_MD5, hashlib.md5(data).digest())]},
        )
        FileWriter(stream, shb).write_block(epb)

    stream.seek(0)
    blocks = list(FileScanner(stream))
    results = verify_packet_hashes(blocks)

    assert [block.position.section_index for block in blocks] == [
        0,
        0,
        0,
        1,
        1,
        1,
    ]
    assert [block.position.section_block_index for block in blocks] == [
        0,
        1,
        2,
        0,
        1,
        2,
    ]
    assert [block.position.block_index for block in blocks] == [
        0,
        1,
        2,
        3,
        4,
        5,
    ]
    assert [result.location.section_index for result in results] == [0, 1]
    assert [result.location.block_index for result in results] == [2, 5]
    assert [result.location.section_block_index for result in results] == [2, 2]
    assert [result.location.interface_id for result in results] == [0, 0]
