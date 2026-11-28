from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest

from dissect.etl.evidence import BufferByteAccount, EvidenceLedger, RegionCategory, buffer_byte_account


def test_buffer_byte_account_partitions_every_byte() -> None:
    account = BufferByteAccount(
        buffer_index=3,
        buffer_size=100,
        filled_size=80,
        metadata_size=16,
        events=(("event-a", 16, 40),),
        unknown_ranges=((10, 20), (50, 60)),
        archive_volume="volume-a",
    )

    assert account.byte_counts == {
        RegionCategory.EVENT: 20,
        RegionCategory.METADATA: 10,
        RegionCategory.RESERVED: 50,
        RegionCategory.UNKNOWN: 20,
    }
    assert [(region.start, region.end, region.category) for region in account.regions] == [
        (0, 10, RegionCategory.METADATA),
        (10, 20, RegionCategory.UNKNOWN),
        (20, 40, RegionCategory.EVENT),
        (40, 50, RegionCategory.RESERVED),
        (50, 60, RegionCategory.UNKNOWN),
        (60, 100, RegionCategory.RESERVED),
    ]
    assert sum(account.byte_counts.values()) == account.buffer_size


def test_ledger_keeps_cross_buffer_event_identity_and_lower_bound() -> None:
    first = BufferByteAccount(
        buffer_index=0,
        buffer_size=100,
        filled_size=80,
        metadata_size=16,
        events=(("event-span", 16, 80),),
        archive_volume="volume-a",
    )
    second = BufferByteAccount(
        buffer_index=1,
        buffer_size=100,
        filled_size=40,
        metadata_size=16,
        events=(("event-span", 16, 40),),
        archive_volume="volume-a",
    )

    ledger = EvidenceLedger()
    ledger.register_buffer(first)
    ledger.register_buffer(second)

    (event,) = ledger.events
    assert event.event_id == "event-span"
    assert [fragment.buffer_index for fragment in event.fragments] == [0, 1]
    assert event.byte_count == 88
    assert ledger.evidence_lower_bound == 88
    assert ledger.lower_bound() == 88
    assert ledger.byte_counts()[RegionCategory.EVENT] == 88


def test_archive_volumes_can_reregister_identical_evidence() -> None:
    first = BufferByteAccount(
        buffer_index=0,
        buffer_size=100,
        filled_size=80,
        metadata_size=16,
        events=(("event-a", 16, 40),),
        archive_volume="volume-a",
    )
    second = BufferByteAccount(
        buffer_index=1,
        buffer_size=100,
        filled_size=80,
        metadata_size=16,
        events=(("event-a", 16, 40),),
        archive_volume="volume-b",
    )

    ledger = EvidenceLedger()
    ledger.register_buffer(first)
    ledger.register_buffer(second)

    assert ledger.evidence_lower_bound == 48
    (event,) = ledger.events
    assert [fragment.buffer_index for fragment in event.fragments] == [0, 1]


def test_duplicate_buffer_registration_keeps_same_lower_bound() -> None:
    first = BufferByteAccount(
        buffer_index=0,
        buffer_size=100,
        filled_size=80,
        metadata_size=16,
        events=(("event-a", 16, 40),),
        archive_volume="volume-a",
    )
    duplicate = BufferByteAccount(
        buffer_index=0,
        buffer_size=100,
        filled_size=80,
        metadata_size=16,
        events=(("event-a", 16, 40),),
        archive_volume="volume-b",
    )

    ledger = EvidenceLedger()
    ledger.register_buffer(first)
    ledger.register_buffer(duplicate)

    assert ledger.evidence_lower_bound == 24
    assert ledger.byte_counts()[RegionCategory.EVENT] == 24
    assert len(ledger.buffer_accounts) == 1


def test_adjacent_events_keep_separate_regions() -> None:
    account = BufferByteAccount(
        buffer_index=0,
        buffer_size=80,
        filled_size=80,
        metadata_size=16,
        events=(("event-a", 16, 40), ("event-b", 40, 60)),
    )

    event_regions = [region for region in account.regions if region.category is RegionCategory.EVENT]
    assert [(region.start, region.end, region.event_id) for region in event_regions] == [
        (16, 40, "event-a"),
        (40, 60, "event-b"),
    ]


def test_buffer_byte_account_uses_buffer_header_metadata_size() -> None:
    header_type = MagicMock()
    header_type.__len__.return_value = 16
    etl = SimpleNamespace(c_etl=SimpleNamespace(BufferHeader=header_type))
    buffer = SimpleNamespace(etl=etl, size=100, filled_bytes=80)

    account = buffer_byte_account(
        buffer,
        buffer_index=2,
        events=(("event-a", 16, 40),),
        unknown_ranges=((60, 70),),
        archive_volume="volume-a",
    )

    assert account.metadata_size == 16
    assert account.byte_counts[RegionCategory.METADATA] == 16
    assert account.byte_counts[RegionCategory.EVENT] == 24
    assert account.byte_counts[RegionCategory.UNKNOWN] == 10
    assert account.byte_counts[RegionCategory.RESERVED] == 50


def test_invalid_manual_event_fragment_is_rejected() -> None:
    ledger = EvidenceLedger()
    with pytest.raises(ValueError, match="invalid event fragment"):
        ledger.register_fragment(event_id="", buffer_index=0, start=10, end=20)


def test_same_physical_fragment_cannot_have_two_event_identities() -> None:
    ledger = EvidenceLedger()
    ledger.register_fragment(event_id="event-a", buffer_index=0, start=10, end=20)

    with pytest.raises(ValueError, match="conflicting event fragments"):
        ledger.register_fragment(event_id="event-b", buffer_index=0, start=10, end=20)


def test_event_fragments_may_not_overlap_in_same_buffer() -> None:
    with pytest.raises(ValueError, match="overlapping event byte ranges"):
        BufferByteAccount(
            buffer_index=0,
            buffer_size=100,
            filled_size=80,
            metadata_size=16,
            events=(("event-a", 16, 40), ("event-b", 32, 60)),
        )


def test_unknown_ranges_may_not_overlap() -> None:
    with pytest.raises(ValueError, match="overlapping unknown byte ranges"):
        BufferByteAccount(
            buffer_index=0,
            buffer_size=100,
            filled_size=80,
            metadata_size=16,
            unknown_ranges=((16, 40), (32, 60)),
        )
