"""Helpers for identifying secret material in pcap-ng captures."""

from pcapng.export import (  # noqa: F401
    BLOCK_CLASSIFICATIONS,
    SECRET_BLOCK_TYPES,
    BlockClassification,
    block_type_name,
    classify_block,
    is_restricted_block,
    is_secret_block,
    is_secret_block_type,
    is_unknown_block,
    scan_restricted,
)
