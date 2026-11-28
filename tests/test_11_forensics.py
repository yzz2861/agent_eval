"""Tests for forensic time-chain construction."""
from datetime import datetime
from datetime import timedelta
from datetime import timezone

from pgpy import PGPSignature
from pgpy import build_forensic_time_chain


def _records():
    signature = PGPSignature.from_file('tests/testdata/blocks/rsasignature.asc')
    packet = signature._signature
    subpacket = packet.subpackets['h_CreationTime'][-1]

    return [
        {
            'id': 'conflict',
            'signature': signature,
            'sealed_journal': signature.created + timedelta(minutes=5),
        },
        {
            'id': 'narrow',
            'packet': packet,
            'journal': packet.subpackets['h_CreationTime'][-1].created
            + timedelta(seconds=10),
        },
        {
            'id': 'missing-journal',
            'signature': subpacket,
        },
    ]


def test_time_chain_uses_packet_and_subpacket_clocks():
    report = build_forensic_time_chain(_records())

    assert [entry.id for entry in report.entries] == [
        'conflict', 'missing-journal', 'narrow']
    assert report.contradictory_evidence == ['conflict']
    assert report.clock_conflicts[0].delta == timedelta(minutes=5)
    assert [item.entry_id for item in report.narrow_intervals] == ['narrow']
    assert report.missing_sources == [
        {
            'entry_id': 'missing-journal',
            'sources': ['receiver_sealed_journal'],
        },
    ]
    assert report.entries[0].clocks[0].source == 'signature_declaration'
    assert report.entries[0].clocks[0].hashed is True
    assert report.entries[0].clocks[1].source == 'receiver_sealed_journal'


def test_reverse_order_preserves_contradictory_evidence():
    forward = build_forensic_time_chain(_records())
    reverse = build_forensic_time_chain(list(reversed(_records())))

    assert reverse.to_dict() == forward.to_dict()
    assert reverse.contradictory_evidence == ['conflict']


def test_reverse_order_without_explicit_ids_is_stable():
    records = [
        (datetime(2020, 1, 1), datetime(2020, 1, 1, 0, 2)),
        (datetime(2020, 1, 2), datetime(2020, 1, 2, 0, 0, 10)),
    ]

    forward = build_forensic_time_chain(records)
    reverse = build_forensic_time_chain(list(reversed(records)))

    assert reverse.to_dict() == forward.to_dict()
    assert reverse.contradictory_evidence == forward.contradictory_evidence


def test_missing_declaration_is_reported():
    report = build_forensic_time_chain([
        {'id': 'journal-only', 'sealed_time': 0},
    ])

    assert report.missing_sources == [
        {
            'entry_id': 'journal-only',
            'sources': ['signature_declaration'],
        },
    ]
    assert report.entries[0].clocks[0].source == 'receiver_sealed_journal'


def test_approval_and_diary_aliases_are_accepted():
    report = build_forensic_time_chain([
        {
            'id': 'aliased',
            'approval': datetime(2020, 1, 1, tzinfo=timezone.utc),
            'sealed_diary': datetime(2020, 1, 1, 0, 0, 30, tzinfo=timezone.utc),
        },
    ])

    assert report.entries[0].narrow_interval is True
    assert report.entries[0].clock_conflict is None
