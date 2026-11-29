from __future__ import annotations

from typing import Any

from dissect.eventlog.security import (
    AccessRight,
    GapKind,
    ReviewMode,
    review_access,
)


def handle_event(
    event_id: int,
    record_id: int,
    *,
    access_mask: int | None = None,
    handle_id: str = "0x10",
    logon_id: str = "0x3e7",
    process_id: str = "0x64",
    boot_id: str = "boot-1",
    status: int | None = None,
) -> dict[str, Any]:
    event: dict[str, Any] = {
        "EventID": event_id,
        "EventRecordID": record_id,
        "Computer": "host-1",
        "BootId": boot_id,
        "SubjectLogonId": logon_id,
        "ProcessId": process_id,
        "HandleId": handle_id,
        "ObjectType": "File",
        "ObjectName": r"C:\temp\evidence.txt",
    }
    if access_mask is not None:
        event["AccessMask"] = access_mask
    if status is not None:
        event["Status"] = status
    return event


def test_failed_request_only_records_requested_rights() -> None:
    requested = int(AccessRight.READ_DATA | AccessRight.WRITE_DATA)
    result = review_access([handle_event(4656, 1, access_mask=requested, status=0xC0000022)])

    assert len(result) == 1
    review = result[0]
    assert review.failed is True
    assert review.requested_rights == {AccessRight.READ_DATA, AccessRight.WRITE_DATA}
    assert review.used_rights == frozenset()
    assert review.status == "failed"
    assert GapKind.FAILED_REQUEST in {gap.kind for gap in review.gaps}
    assert GapKind.MISSING_CLOSE not in {gap.kind for gap in review.gaps}


def test_failed_request_does_not_absorb_a_later_use_with_the_same_handle_id() -> None:
    requested = int(AccessRight.READ_DATA | AccessRight.WRITE_DATA)
    result = review_access(
        [
            handle_event(4656, 1, access_mask=requested, status=0xC0000022),
            handle_event(4663, 2, access_mask=int(AccessRight.READ_DATA)),
        ]
    )

    assert len(result) == 2
    failed, orphan = result
    assert failed.failed is True
    assert failed.used_rights == frozenset()
    assert orphan.failed is False
    assert orphan.used_rights == {AccessRight.READ_DATA}
    assert GapKind.MISSING_REQUEST in {gap.kind for gap in orphan.gaps}


def test_partial_use_is_itemized_per_right() -> None:
    requested = int(AccessRight.READ_DATA | AccessRight.WRITE_DATA | AccessRight.DELETE)
    result = review_access(
        [
            handle_event(4656, 1, access_mask=requested),
            handle_event(4663, 2, access_mask=int(AccessRight.READ_DATA)),
            handle_event(4658, 3),
        ]
    )

    assert len(result) == 1
    review = result[0]
    assert review.closed is True
    assert review.requested_mask == requested
    assert review.used_mask == int(AccessRight.READ_DATA)
    assert review.requested_rights == {AccessRight.READ_DATA, AccessRight.WRITE_DATA, AccessRight.DELETE}
    assert review.proven_used_rights == {AccessRight.READ_DATA}
    assert review.unused_requested_rights == {AccessRight.WRITE_DATA, AccessRight.DELETE}
    assert result.gaps == []

    evidence = review.right_evidence
    assert evidence[AccessRight.READ_DATA].requested is True
    assert evidence[AccessRight.READ_DATA].proven_used is True
    assert evidence[AccessRight.WRITE_DATA].requested is True
    assert evidence[AccessRight.WRITE_DATA].proven_used is False
    assert evidence[AccessRight.DELETE].requested is True
    assert evidence[AccessRight.DELETE].proven_used is False


def test_missing_close_is_retained() -> None:
    result = review_access(
        [
            handle_event(4656, 1, access_mask=int(AccessRight.READ_DATA)),
            handle_event(4663, 2, access_mask=int(AccessRight.READ_DATA)),
        ]
    )

    assert len(result) == 1
    review = result[0]
    assert review.closed is False
    assert review.status == "open"
    assert review.proven_used_rights == {AccessRight.READ_DATA}
    assert any(gap.kind is GapKind.MISSING_CLOSE for gap in result.gaps)


def test_handle_reuse_creates_a_new_instance() -> None:
    result = review_access(
        [
            handle_event(4656, 1, access_mask=int(AccessRight.READ_DATA)),
            handle_event(4663, 2, access_mask=int(AccessRight.READ_DATA)),
            handle_event(4658, 3),
            handle_event(4656, 4, access_mask=int(AccessRight.WRITE_DATA)),
        ]
    )

    assert len(result) == 2
    first, second = result
    assert first.closed is True
    assert first.reused is False
    assert second.closed is False
    assert second.reused is True
    assert second.instance_generation == 1
    assert second.requested_rights == {AccessRight.WRITE_DATA}
    assert second.proven_used_rights == frozenset()
    assert len(result.handle_reuses) == 1
    assert result.handle_reuses[0].instance_count == 2


def test_unknown_mask_bits_are_preserved() -> None:
    unknown = 0x200
    requested = int(AccessRight.READ_DATA) | unknown
    used = int(AccessRight.WRITE_DATA) | unknown
    result = review_access(
        [
            handle_event(4656, 1, access_mask=requested),
            handle_event(4663, 2, access_mask=used),
            handle_event(4658, 3),
        ]
    )

    review = result[0]
    assert review.requested_mask == requested
    assert review.used_mask == used
    assert review.unknown_requested_bits == unknown
    assert review.unknown_used_bits == unknown
    assert result.unknown_requested_bits == unknown
    assert result.unknown_used_bits == unknown
    assert review.requested_rights == {AccessRight.READ_DATA}
    assert review.proven_used_rights == {AccessRight.WRITE_DATA}


def test_event_record_gap_is_retained() -> None:
    result = review_access(
        [
            handle_event(4656, 10, access_mask=int(AccessRight.READ_DATA)),
            handle_event(4663, 12, access_mask=int(AccessRight.READ_DATA)),
            handle_event(4658, 13),
        ]
    )

    gaps = [gap for gap in result.gaps if gap.kind is GapKind.EVENT_RECORD_GAP]
    assert len(gaps) == 1
    assert gaps[0].missing == 1
    assert gaps[0].expected == 11
    assert gaps[0].observed == 12


def test_explicit_mode_uses_declared_actions_and_schema() -> None:
    schema = {
        "action": "kind",
        "access_mask": "access",
        "boot_generation": "boot",
        "logon_session": "session",
        "handle_id": "handle",
        "process_id": "pid",
        "host": "host",
    }
    result = review_access(
        [
            {"kind": "request", "host": "h", "boot": 3, "session": "0x1", "pid": 4, "handle": 5, "access": 1},
            {"kind": "use", "host": "h", "boot": 3, "session": "0x1", "pid": 4, "handle": 5, "access": 1},
            {"kind": "close", "host": "h", "boot": 3, "session": "0x1", "pid": 4, "handle": 5},
        ],
        ReviewMode.EXPLICIT,
        schema=schema,
    )

    assert len(result) == 1
    review = result[0]
    assert review.boot_generation == 3
    assert review.logon_session == "0x1"
    assert review.handle_id == 5
    assert review.requested_rights == {AccessRight.READ_DATA}
    assert review.proven_used_rights == {AccessRight.READ_DATA}
    assert review.closed is True


def test_boot_generation_separates_same_handle_after_reboot() -> None:
    result = review_access(
        [
            {"EventID": 4608, "EventRecordID": 1, "Computer": "host-1"},
            handle_event(4656, 2, access_mask=int(AccessRight.READ_DATA), boot_id=""),
            {"EventID": 4608, "EventRecordID": 3, "Computer": "host-1"},
            handle_event(4656, 4, access_mask=int(AccessRight.WRITE_DATA), boot_id=""),
        ]
    )

    assert len(result) == 2
    assert result[0].boot_generation == 1
    assert result[1].boot_generation == 2
    assert result[0].requested_rights == {AccessRight.READ_DATA}
    assert result[1].requested_rights == {AccessRight.WRITE_DATA}
