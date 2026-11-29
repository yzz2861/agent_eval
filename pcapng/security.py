"""Compatibility alias for pcap-ng block classification helpers."""

from pcapng.export import (  # noqa: F401
    SECRET_BLOCK_TYPES,
    SENSITIVE_OPTION_NAMES,
    BlockClassification,
    ExportMode,
    ExportPolicy,
    block_type_name,
    classify_block,
    is_restricted_block,
    is_secret_block,
    is_unknown_block,
    scan_restricted,
)
