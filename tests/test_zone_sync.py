# Copyright (C) Dnspython Contributors, see LICENSE for text of ISC license

import pytest

import dns.message
import dns.flags
import dns.name
import dns.rdataclass
import dns.rdatatype
import dns.rdata
import dns.rrset
import dns.zone
import dns.zone_sync as zone_sync

ORIGIN = dns.name.from_text("example.")
S0 = 0xFFFFFFFE
S1 = 0xFFFFFFFF
S2 = 0
S3 = 1
S4 = 2


def absolute_owner(owner: str) -> dns.name.Name:
    if owner == "@":
        return ORIGIN
    if owner.endswith("."):
        return dns.name.from_text(owner)
    return dns.name.from_text(f"{owner}.{ORIGIN.to_text()}")


def transfer_name(owner: str) -> dns.name.Name:
    return absolute_owner(owner).relativize(ORIGIN)


def make_rrset(
    owner: str,
    rdtype: str,
    ttl: int,
    texts: list[str],
    *,
    for_transfer: bool = False,
) -> dns.rrset.RRset:
    name = transfer_name(owner) if for_transfer else absolute_owner(owner)
    rrset = dns.rrset.RRset(
        name,
        dns.rdataclass.IN,
        dns.rdatatype.RdataType.make(rdtype),
    )
    rrset.ttl = ttl
    for text in texts:
        rrset.add(dns.rdata.from_text("IN", rdtype, text))
    return rrset


def soa_text(serial: int) -> str:
    return f"ns1.example. admin.example. {serial} 7200 3600 1209600 3600"


def soa_rrset(serial: int, *, for_transfer: bool = False) -> dns.rrset.RRset:
    return make_rrset(
        "@",
        "SOA",
        3600,
        [soa_text(serial)],
        for_transfer=for_transfer,
    )


def base_records() -> dict[tuple[str, str], tuple[int, list[str]]]:
    return {
        ("@", "NS"): (3600, ["ns1.example.", "ns2.example."]),
        ("ns1", "A"): (3600, ["192.0.2.10"]),
        ("ns2", "A"): (3600, ["192.0.2.11"]),
        ("www", "A"): (3600, ["192.0.2.20"]),
        ("api", "A"): (3600, ["192.0.2.30"]),
        ("cache", "TXT"): (600, ['"v1"']),
    }


def final_records() -> dict[tuple[str, str], tuple[int, list[str]]]:
    records = base_records()
    records[("www", "A")] = (3600, ["192.0.2.21"])
    records[("api", "A")] = (7200, ["192.0.2.30"])
    records[("db", "A")] = (300, ["192.0.2.40"])
    records[("mail", "MX")] = (1200, ["10 mail.example."])
    records[("mail", "A")] = (1200, ["192.0.2.50"])
    del records[("cache", "TXT")]
    return records


def make_zone(
    serial: int,
    records: dict[tuple[str, str], tuple[int, list[str]]],
) -> dns.zone.Zone:
    zone = dns.zone.Zone(ORIGIN)
    with zone.writer() as transaction:
        transaction.replace(soa_rrset(serial, for_transfer=True))
        for (owner, rdtype), (ttl, texts) in records.items():
            transaction.replace(
                make_rrset(owner, rdtype, ttl, texts, for_transfer=True)
            )
    return zone


def build_segment(
    segment_id: str,
    start_serial: int,
    end_serial: int,
    *,
    deletions: list[dns.rrset.RRset] | None = None,
    additions: list[dns.rrset.RRset] | None = None,
    message_id: int,
) -> zone_sync.SyncSegment:
    message = dns.message.Message(id=message_id)
    message.flags = int(dns.flags.QR | dns.flags.AA)
    message.find_rrset(
        message.question,
        dns.name.empty,
        dns.rdataclass.IN,
        dns.rdatatype.IXFR,
        create=True,
        force_unique=True,
    )
    message.answer = [
        soa_rrset(end_serial, for_transfer=True),
        soa_rrset(start_serial, for_transfer=True),
        *(deletions or []),
        soa_rrset(end_serial, for_transfer=True),
        *(additions or []),
        soa_rrset(end_serial, for_transfer=True),
    ]
    return zone_sync.SyncSegment(
        start_serial,
        end_serial,
        message,
        segment_id=segment_id,
    )


@pytest.fixture(scope="module")
def scenario() -> dict[str, object]:
    segment_www = build_segment(
        "www-change",
        S0,
        S1,
        deletions=[make_rrset("www", "A", 3600, ["192.0.2.20"], for_transfer=True)],
        additions=[make_rrset("www", "A", 3600, ["192.0.2.21"], for_transfer=True)],
        message_id=101,
    )
    duplicate_www = build_segment(
        "www-change-duplicate",
        S0,
        S1,
        deletions=[make_rrset("www", "A", 3600, ["192.0.2.20"], for_transfer=True)],
        additions=[make_rrset("www", "A", 3600, ["192.0.2.21"], for_transfer=True)],
        message_id=102,
    )
    segment_ttl = build_segment(
        "api-ttl-only",
        S1,
        S2,
        deletions=[make_rrset("api", "A", 3600, ["192.0.2.30"], for_transfer=True)],
        additions=[make_rrset("api", "A", 7200, ["192.0.2.30"], for_transfer=True)],
        message_id=201,
    )
    segment_cache_db = build_segment(
        "cache-change-and-db-add",
        S2,
        S3,
        deletions=[make_rrset("cache", "TXT", 600, ['"v1"'], for_transfer=True)],
        additions=[
            make_rrset("cache", "TXT", 600, ['"v2"'], for_transfer=True),
            make_rrset("db", "A", 300, ["192.0.2.40"], for_transfer=True),
        ],
        message_id=301,
    )
    segment_mail = build_segment(
        "cache-delete-and-mail-add",
        S3,
        S4,
        deletions=[make_rrset("cache", "TXT", 600, ['"v2"'], for_transfer=True)],
        additions=[
            make_rrset("mail", "MX", 1200, ["10 mail.example."], for_transfer=True),
            make_rrset("mail", "A", 1200, ["192.0.2.50"], for_transfer=True),
        ],
        message_id=401,
    )
    segments = (
        segment_www,
        segment_ttl,
        segment_cache_db,
        segment_mail,
    )
    chain_with_duplicate = (
        segment_www,
        duplicate_www,
        segment_ttl,
        segment_cache_db,
        segment_mail,
    )
    expected_zone = make_zone(S4, final_records())
    axfr_message = zone_sync.zone_to_axfr_message(expected_zone, message_id=0xA1F)
    return {
        "segments": segments,
        "chain_with_duplicate": chain_with_duplicate,
        "expected_zone": expected_zone,
        "axfr_message": axfr_message,
    }


def test_serial_wrap_arithmetic() -> None:
    assert zone_sync.serial_distance(S0, S1) == 1
    assert zone_sync.serial_distance(S1, S2) == 1
    assert zone_sync.serial_distance(S2, S3) == 1
    assert zone_sync.is_forward_serial_step(S1, S2)
    assert zone_sync.normalize_serial(0x100000000 + 7) == 7


def test_incremental_chain_checkpoints_and_matches_full_message(
    scenario: dict[str, object],
) -> None:
    segments = scenario["segments"]
    chain_with_duplicate = scenario["chain_with_duplicate"]
    expected_zone = scenario["expected_zone"]
    axfr_message = scenario["axfr_message"]
    assert isinstance(segments, tuple)
    assert isinstance(chain_with_duplicate, tuple)
    assert isinstance(expected_zone, dns.zone.Zone)
    assert isinstance(axfr_message, dns.message.Message)

    planner = zone_sync.SyncPlanner(ORIGIN)
    plan = planner.plan(S0, chain_with_duplicate)
    assert isinstance(plan, zone_sync.IncrementalPlan)
    assert plan.current_serial == S0
    assert plan.target_serial == S4
    assert len(plan.segments) == 4
    assert plan.duplicate_segments_ignored == 1

    checkpoint_zone = make_zone(S0, base_records())
    applier = zone_sync.ZoneSyncApplier(checkpoint_zone)
    for segment, expected_serial in zip(plan.segments, (S1, S2, S3, S4), strict=True):
        applier.apply_segment(segment)
        assert zone_sync.zone_serial(checkpoint_zone) == expected_serial

    incremental_zone = make_zone(S0, base_records())
    outcome = zone_sync.synchronize_zone(
        incremental_zone,
        chain_with_duplicate,
        full_message=axfr_message,
        planner=planner,
    )
    assert outcome.status == "incremental"
    assert outcome.previous_serial == S0
    assert outcome.serial == S4
    assert outcome.segments_applied == 4
    assert outcome.duplicate_segments_ignored == 1

    full_zone = make_zone(S0, base_records())
    full_outcome = zone_sync.synchronize_zone(
        full_zone,
        segments[2:],
        full_message=axfr_message,
    )
    assert full_outcome.status == "full"
    assert full_outcome.previous_serial == S0
    assert full_outcome.serial == S4

    expected_snapshot = zone_sync.zone_rrset_snapshot(expected_zone)
    incremental_snapshot = zone_sync.zone_rrset_snapshot(incremental_zone)
    full_snapshot = zone_sync.zone_rrset_snapshot(full_zone)
    checkpoint_snapshot = zone_sync.zone_rrset_snapshot(checkpoint_zone)
    assert incremental_snapshot == expected_snapshot
    assert full_snapshot == expected_snapshot
    assert checkpoint_snapshot == expected_snapshot

    incremental_message = zone_sync.zone_to_axfr_message(
        incremental_zone,
        message_id=0x1234,
    )
    incremental_message_snapshot = zone_sync.message_rrset_snapshot(
        incremental_message,
        ORIGIN,
    )
    full_message_snapshot = zone_sync.message_rrset_snapshot(axfr_message, ORIGIN)
    assert incremental_message_snapshot == full_message_snapshot
    assert incremental_message_snapshot == expected_snapshot

    incremental_wire = incremental_message.to_wire(origin=ORIGIN)
    full_wire = axfr_message.to_wire(origin=ORIGIN)
    incremental_roundtrip = dns.message.from_wire(incremental_wire)
    full_roundtrip = dns.message.from_wire(full_wire)
    assert zone_sync.message_rrset_snapshot(incremental_roundtrip, ORIGIN) == (
        zone_sync.message_rrset_snapshot(full_roundtrip, ORIGIN)
    )

    with incremental_zone.reader() as transaction:
        api = transaction.get("api", dns.rdatatype.A)
        www = transaction.get("www", dns.rdatatype.A)
        cache = transaction.get("cache", dns.rdatatype.TXT)
        mail_mx = transaction.get("mail", dns.rdatatype.MX)
        db = transaction.get("db", dns.rdatatype.A)
    assert api is not None and api.ttl == 7200
    assert api[0] == dns.rdata.from_text("IN", "A", "192.0.2.30")
    assert www is not None and www.ttl == 3600
    assert www[0] == dns.rdata.from_text("IN", "A", "192.0.2.21")
    assert cache is None
    assert mail_mx is not None and mail_mx.ttl == 1200
    assert mail_mx[0] == dns.rdata.from_text("IN", "MX", "10 mail.example.")
    assert db is not None and db.ttl == 300


def test_segment_mismatch_retains_zone_and_reports_serial(
    scenario: dict[str, object],
) -> None:
    segments = scenario["segments"]
    axfr_message = scenario["axfr_message"]
    assert isinstance(segments, tuple)
    assert isinstance(axfr_message, dns.message.Message)

    rejected_zone = make_zone(S0, base_records())
    before = zone_sync.zone_rrset_snapshot(rejected_zone)

    outcome = zone_sync.synchronize_zone(
        rejected_zone,
        [segments[0], segments[2]],
        full_message=axfr_message,
    )

    assert outcome.status == "rejected"
    assert outcome.previous_serial == S0
    assert outcome.serial == S0
    assert isinstance(outcome.error, zone_sync.SegmentStartMismatch)
    assert outcome.error.reported_serial == S0
    assert outcome.error.expected_serial == S1
    assert outcome.error.actual_serial == S2
    assert zone_sync.zone_serial(rejected_zone) == S0
    assert zone_sync.zone_rrset_snapshot(rejected_zone) == before


def test_history_gap_without_full_message_is_reported(
    scenario: dict[str, object],
) -> None:
    segments = scenario["segments"]
    assert isinstance(segments, tuple)
    planner = zone_sync.SyncPlanner(ORIGIN)
    with pytest.raises(zone_sync.HistoryGap) as exc_info:
        planner.plan(S0, segments[2:])
    assert exc_info.value.reported_serial == S0
    assert exc_info.value.available_starts == (S2, S3)


def test_repeated_synchronization_is_noop(scenario: dict[str, object]) -> None:
    segments = scenario["segments"]
    expected_zone = scenario["expected_zone"]
    assert isinstance(segments, tuple)
    assert isinstance(expected_zone, dns.zone.Zone)

    zone = make_zone(S4, final_records())
    assert zone == expected_zone
    outcome = zone_sync.synchronize_zone(zone, segments)
    assert outcome.status == "noop"
    assert outcome.serial == S4
    assert zone_sync.zone_rrset_snapshot(zone) == zone_sync.zone_rrset_snapshot(
        expected_zone
    )


def test_snapshot_detects_ttl_only_change() -> None:
    old_zone = make_zone(
        S2,
        {
            ("@", "SOA"): (3600, [soa_text(S2)]),
            ("api", "A"): (3600, ["192.0.2.30"]),
        },
    )
    new_zone = make_zone(
        S2 + 1,
        {
            ("@", "SOA"): (3600, [soa_text(S2 + 1)]),
            ("api", "A"): (7200, ["192.0.2.30"]),
        },
    )
    old_snapshot = zone_sync.zone_rrset_snapshot(old_zone)
    new_snapshot = zone_sync.zone_rrset_snapshot(new_zone)
    differences = zone_sync.rrset_snapshot_diff(old_snapshot, new_snapshot)
    assert len(differences) == 3
    api_differences = [key for key in differences if key[2] == int(dns.rdatatype.A)]
    assert {key[4] for key in api_differences} == {3600, 7200}
    soa_differences = [key for key in differences if key[2] == int(dns.rdatatype.SOA)]
    assert len(soa_differences) == 1
