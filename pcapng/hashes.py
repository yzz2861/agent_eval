"""Verification for packet hash options in pcap-ng blocks.

Supported algorithm identifiers are two's complement (0), XOR (1), CRC32 (2),
MD5 (3), and SHA-1 (4). Each declaration is evaluated independently against
the bytes available in the packet data field. A larger original packet length
only establishes truncation; it is never used to pad or reconstruct hashing
input.
"""

import hashlib
import zlib

from pcapng._compat import namedtuple
from pcapng.blocks import BasePacketBlock, EnhancedPacket, ObsoletePacket

ALGORITHM_TWOS_COMPLEMENT = 0
ALGORITHM_XOR = 1
ALGORITHM_CRC32 = 2
ALGORITHM_MD5 = 3
ALGORITHM_SHA1 = 4

ALGORITHM_NAMES = {
    ALGORITHM_TWOS_COMPLEMENT: "twos_complement",
    ALGORITHM_XOR: "xor",
    ALGORITHM_CRC32: "crc32",
    ALGORITHM_MD5: "md5",
    ALGORITHM_SHA1: "sha1",
}

SUPPORTED_HASH_ALGORITHMS = frozenset(ALGORITHM_NAMES)

ALGORITHM_FIXED_DIGEST_SIZES = {
    ALGORITHM_CRC32: 4,
    ALGORITHM_MD5: 16,
    ALGORITHM_SHA1: 20,
}

STATUS_MATCH = "match"
STATUS_MISMATCH = "mismatch"
STATUS_UNKNOWN_ALGORITHM = "unknown_algorithm"
STATUS_PACKET_TRUNCATED = "packet_truncated"
STATUS_MALFORMED = "malformed"

EVIDENCE_MATCH = "captured_data_hash_matches"
EVIDENCE_MISMATCH = "captured_data_hash_conflicts"
EVIDENCE_UNKNOWN_ALGORITHM = "hash_algorithm_unsupported"
EVIDENCE_PACKET_TRUNCATED = "declared_packet_exceeds_captured_bytes"
EVIDENCE_DUPLICATE_CONFLICT = "duplicate_hash_declaration_conflicts"
EVIDENCE_MALFORMED = "hash_declaration_malformed"
EVIDENCE_SKIPPED = "hash_not_evaluated"


PacketHashInput = namedtuple(
    "PacketHashInput",
    ("captured_bytes", "captured_len", "original_len", "truncated"),
)

PacketHashLocation = namedtuple(
    "PacketHashLocation",
    (
        "section_index",
        "interface_id",
        "block_index",
        "section_block_index",
        "file_offset",
        "option_index",
        "option_file_offset",
    ),
)

PacketHashVerification = namedtuple(
    "PacketHashVerification",
    (
        "block_type",
        "option_name",
        "option_index",
        "algorithm_id",
        "algorithm",
        "declared_digest",
        "actual_digest",
        "status",
        "evidence",
        "input",
        "location",
    ),
)


def verify_packet_hashes(blocks):
    """Verify every hash declaration attached to packet blocks."""
    results = []
    for block in blocks:
        if isinstance(block, BasePacketBlock):
            results.extend(verify_block_hashes(block))
    return results


def verify_block_hashes(block):
    """Verify the hash options on one packet block."""
    if not isinstance(block, BasePacketBlock):
        raise TypeError("expected a packet block")

    option_name = _hash_option_name(block)
    if option_name is None or option_name not in block.options:
        return []

    captured_bytes = block.packet_data
    original_len = block.packet_len
    packet_input = PacketHashInput(
        captured_bytes=captured_bytes,
        captured_len=len(captured_bytes),
        original_len=original_len,
        truncated=original_len > len(captured_bytes),
    )

    seen = {}
    results = []
    for option_index, declaration in enumerate(block.options.get_all(option_name)):
        algorithm_id, declared_digest = declaration
        algorithm = ALGORITHM_NAMES.get(algorithm_id)
        actual_digest = None
        evidence = []

        if _duplicate_conflicts(seen, algorithm_id, declared_digest):
            evidence.append(EVIDENCE_DUPLICATE_CONFLICT)
        if packet_input.truncated:
            evidence.append(EVIDENCE_PACKET_TRUNCATED)

        if algorithm is None:
            status = STATUS_UNKNOWN_ALGORITHM
            evidence.extend((EVIDENCE_SKIPPED, EVIDENCE_UNKNOWN_ALGORITHM))
        else:
            size_error = _digest_size_error(algorithm_id, declared_digest)
            if size_error is not None:
                status = STATUS_MALFORMED
                evidence.extend((EVIDENCE_SKIPPED, size_error))
            else:
                actual_digest = calculate_hash(
                    algorithm_id, captured_bytes, len(declared_digest)
                )
                if actual_digest == declared_digest:
                    status = (
                        STATUS_PACKET_TRUNCATED
                        if packet_input.truncated
                        else STATUS_MATCH
                    )
                    evidence.append(EVIDENCE_MATCH)
                else:
                    status = STATUS_MISMATCH
                    evidence.append(EVIDENCE_MISMATCH)

        results.append(
            PacketHashVerification(
                block_type=type(block).__name__,
                option_name=option_name,
                option_index=option_index,
                algorithm_id=algorithm_id,
                algorithm=algorithm,
                declared_digest=declared_digest,
                actual_digest=actual_digest,
                status=status,
                evidence=tuple(evidence),
                input=packet_input,
                location=_build_location(block, option_name, option_index),
            )
        )
    return results


def calculate_hash(algorithm_id, data, digest_size=None):
    """Calculate a supported pcap-ng packet hash from captured bytes."""
    if algorithm_id == ALGORITHM_TWOS_COMPLEMENT:
        return _twos_complement_hash(data, digest_size)
    if algorithm_id == ALGORITHM_XOR:
        return _xor_hash(data, digest_size)
    if algorithm_id == ALGORITHM_CRC32:
        return _fixed_digest(zlib.crc32(data) & 0xFFFFFFFF, 4, digest_size)
    if algorithm_id == ALGORITHM_MD5:
        return _fixed_digest(
            int.from_bytes(hashlib.md5(data).digest(), "big"), 16, digest_size
        )
    if algorithm_id == ALGORITHM_SHA1:
        return _fixed_digest(
            int.from_bytes(hashlib.sha1(data).digest(), "big"), 20, digest_size
        )
    raise ValueError("unsupported hash algorithm: {0}".format(algorithm_id))


def _twos_complement_hash(data, digest_size):
    digest_size = _variable_digest_size(data, digest_size)
    total = 0
    for index, value in enumerate(data):
        total += value << (8 * (digest_size - 1 - (index % digest_size)))
    checksum = (-total) & ((1 << (8 * digest_size)) - 1)
    return checksum.to_bytes(digest_size, "big")


def _xor_hash(data, digest_size):
    digest_size = _variable_digest_size(data, digest_size)
    result = bytearray(digest_size)
    for index, value in enumerate(data):
        result[index % digest_size] ^= value
    return bytes(result)


def _variable_digest_size(data, digest_size):
    if digest_size is None:
        return len(data) or 1
    if digest_size <= 0:
        raise ValueError("digest size must be positive")
    return digest_size


def _fixed_digest(value, expected_size, digest_size):
    if digest_size is not None and digest_size != expected_size:
        raise ValueError("invalid digest size for fixed-length hash")
    return value.to_bytes(expected_size, "big")


def _hash_option_name(block):
    if isinstance(block, EnhancedPacket):
        return "epb_hash"
    if isinstance(block, ObsoletePacket):
        return "pack_hash"
    return None


def _duplicate_conflicts(seen, algorithm_id, declared_digest):
    key = algorithm_id
    previous = seen.get(key)
    seen[key] = declared_digest
    return previous is not None and previous != declared_digest


def _digest_size_error(algorithm_id, declared_digest):
    if not declared_digest:
        return EVIDENCE_MALFORMED
    expected_size = ALGORITHM_FIXED_DIGEST_SIZES.get(algorithm_id)
    if expected_size is not None and len(declared_digest) != expected_size:
        return EVIDENCE_MALFORMED
    return None


def _build_location(block, option_name, option_index):
    position = getattr(block, "position", None)
    return PacketHashLocation(
        section_index=None if position is None else position.section_index,
        interface_id=block.interface_id,
        block_index=None if position is None else position.block_index,
        section_block_index=None if position is None else position.section_block_index,
        file_offset=None if position is None else position.file_offset,
        option_index=option_index,
        option_file_offset=(
            _option_file_offset(block, position, option_name, option_index)
        ),
    )


def _option_file_offset(block, position, option_name, option_index):
    offsets = getattr(block.options, "_option_offsets", None)
    if position is None or offsets is None:
        return None
    option_code = block.options._field_names[option_name]
    hash_offsets = [
        offset
        for option_code_value, offset in offsets
        if option_code_value == option_code
    ]
    if len(hash_offsets) <= option_index:
        return None
    return position.file_offset + 8 + hash_offsets[option_index]
