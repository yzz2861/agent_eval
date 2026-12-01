# Copyright (C) Dnspython Contributors, see LICENSE for text of ISC license

"""In-memory planning and application of serial-driven zone differences.

This module coordinates the layers used by a DNS publisher and a lagging
replica.  A ``SyncSegment`` is one consecutive IXFR-style difference with a
32-bit start and end serial and a local :class:`dns.message.Message` transfer
structure.  The planner checks the complete segment chain before any zone
transaction is opened.  Valid incremental plans are replayed with
:class:`dns.xfr.Inbound`; a missing history start is represented by a full
AXFR plan and is applied with a replacement zone transaction.

The canonical RRset snapshots in this module include TTL, unlike
:meth:`dns.rdataset.Rdataset.__eq__`, which compares rdata but not TTL.
They are used to prove that an incremental replay and a full transfer reach
the same final RRsets.
"""

from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any, Literal, cast

import dns.exception
import dns.flags
import dns.message
import dns.name
import dns.rdataclass
import dns.rdatatype
import dns.rdtypes.ANY.SOA
import dns.rrset
import dns.zone
import dns.xfr

SERIAL_MODULUS: int = 1 << 32
SERIAL_HALF_RANGE: int = 1 << 31

RrsetGroupKey = tuple[bytes, int, int, int, int]
RrsetSnapshot = dict[RrsetGroupKey, frozenset[bytes]]


class ZoneSyncError(dns.exception.DNSException):
    """Base class for in-memory zone synchronization failures."""


class HistoryGap(ZoneSyncError):
    """The reported serial is not the start of an available difference segment."""

    def __init__(
        self,
        reported_serial: int,
        available_starts: Sequence[int] = (),
    ) -> None:
        self.reported_serial = normalize_serial(reported_serial)
        self.available_starts = tuple(
            normalize_serial(serial) for serial in available_starts
        )
        starts = ", ".join(str(serial) for serial in self.available_starts)
        super().__init__(
            f"no difference segment starts at serial {self.reported_serial}; "
            f"available starts: {starts or 'none'}"
        )


class SegmentStartMismatch(ZoneSyncError):
    """A segment's start serial does not match the preceding segment's end."""

    def __init__(
        self,
        *,
        reported_serial: int,
        segment_index: int,
        expected_serial: int,
        actual_serial: int,
        segment_id: str | None = None,
    ) -> None:
        self.reported_serial = normalize_serial(reported_serial)
        self.segment_index = segment_index
        self.expected_serial = normalize_serial(expected_serial)
        self.actual_serial = normalize_serial(actual_serial)
        self.segment_id = segment_id
        segment = segment_id or f"segment #{segment_index}"
        super().__init__(
            f"{segment} starts at serial {self.actual_serial}, expected "
            f"{self.expected_serial} for the sync reported at serial "
            f"{self.reported_serial}"
        )


class InvalidSyncSegment(ZoneSyncError):
    """A transfer segment does not contain the expected SOA sequence."""


class SyncTransferIncomplete(ZoneSyncError):
    """A local transfer message did not reach its final SOA."""


def normalize_serial(serial: int) -> int:
    """Return a 32-bit DNS serial modulo ``2**32``."""
    if isinstance(serial, bool) or not isinstance(serial, int):
        raise TypeError("serial must be an integer")
    return serial % SERIAL_MODULUS


def serial_distance(start_serial: int, end_serial: int) -> int:
    """Return the forward RFC 1982 modular distance between two serials."""
    return (
        normalize_serial(end_serial) - normalize_serial(start_serial)
    ) % SERIAL_MODULUS


def is_forward_serial_step(start_serial: int, end_serial: int) -> bool:
    """Return whether *end_serial* is a small forward successor of *start_serial*."""
    distance = serial_distance(start_serial, end_serial)
    return 0 < distance < SERIAL_HALF_RANGE


def zone_serial(zone: dns.zone.Zone) -> int:
    """Return the serial in the zone's current origin SOA RRset."""
    with zone.reader() as transaction:
        soa = zone.get_soa(transaction)
        return normalize_serial(soa.serial)


def _rdata_wire(rdata: dns.rdata.Rdata) -> bytes:
    wire = rdata.to_wire()
    assert wire is not None
    return wire


def _rrset_identity(rrset: dns.rrset.RRset) -> tuple[Any, ...]:
    return (
        rrset.name.to_text(),
        int(rrset.rdclass),
        int(rrset.rdtype),
        int(rrset.covers),
        rrset.ttl,
        tuple(sorted(_rdata_wire(rdata) for rdata in rrset)),
    )


def _snapshot_rdatasets(
    rdatasets: (
        Sequence[tuple[dns.name.Name, dns.rdataset.Rdataset]]
        | dns.transaction.Transaction
    ),
    origin: dns.name.Name | None,
) -> RrsetSnapshot:
    snapshot: RrsetSnapshot = {}
    iterator: Any
    if isinstance(rdatasets, dns.transaction.Transaction):
        iterator = rdatasets.iterate_rdatasets()
    else:
        iterator = (
            (rrset.name, rrset) if isinstance(rrset, dns.rrset.RRset) else rrset
            for rrset in rdatasets
        )
    for name, rdataset in iterator:
        absolute_name = name
        if origin is not None and not name.is_absolute():
            absolute_name = name.derelativize(origin)
        name_wire = absolute_name.to_wire()
        if name_wire is None:
            raise InvalidSyncSegment("RRset owner name could not be rendered")
        key = (
            name_wire,
            int(rdataset.rdclass),
            int(rdataset.rdtype),
            int(rdataset.covers),
            rdataset.ttl,
        )
        values = snapshot.setdefault(key, set())
        values.update(_rdata_wire(rdata) for rdata in rdataset)
    return {key: frozenset(values) for key, values in snapshot.items()}


def zone_rrset_snapshot(zone: dns.zone.Zone) -> RrsetSnapshot:
    """Return a TTL-sensitive canonical snapshot of all zone RRsets."""
    with zone.reader() as transaction:
        return _snapshot_rdatasets(transaction, zone.origin)


def message_rrset_snapshot(
    message: dns.message.Message,
    origin: dns.name.Name | str | None = None,
) -> RrsetSnapshot:
    """Return a TTL-sensitive canonical snapshot of a message's answer section."""
    if isinstance(origin, str):
        origin_name = dns.name.from_text(origin)
    else:
        origin_name = origin
    return _snapshot_rdatasets(message.answer, origin_name)


def rrset_snapshot_diff(
    expected: RrsetSnapshot,
    actual: RrsetSnapshot,
) -> dict[RrsetGroupKey, tuple[frozenset[bytes] | None, frozenset[bytes] | None]]:
    """Return RRset groups present in only one snapshot or with different data."""
    differences: dict[
        RrsetGroupKey,
        tuple[frozenset[bytes] | None, frozenset[bytes] | None],
    ] = {}
    for key in set(expected) | set(actual):
        expected_values = expected.get(key)
        actual_values = actual.get(key)
        if expected_values != actual_values:
            differences[key] = (expected_values, actual_values)
    return differences


def rrset_from_rdataset(
    name: dns.name.Name,
    rdataset: dns.rdataset.Rdataset,
) -> dns.rrset.RRset:
    """Copy a transaction/zone rdataset into a named RRset message object."""
    rrset = dns.rrset.RRset(
        name,
        rdataset.rdclass,
        rdataset.rdtype,
        rdataset.covers,
    )
    rrset.ttl = rdataset.ttl
    for rdata in rdataset:
        rrset.add(rdata)
    return rrset


def zone_to_axfr_message(
    zone: dns.zone.Zone,
    *,
    message_id: int = 0x5A59,
) -> dns.message.Message:
    """Render the current zone as a local single-message AXFR transfer structure."""
    _, _, question_origin = zone.origin_information()
    origin = question_origin or dns.name.empty
    message = dns.message.Message(id=message_id)
    message.flags = int(dns.flags.QR | dns.flags.AA)
    message.find_rrset(
        message.question,
        origin,
        zone.rdclass,
        dns.rdatatype.AXFR,
        create=True,
        force_unique=True,
    )
    soa_rrset: dns.rrset.RRset | None = None
    other_rrsets: list[dns.rrset.RRset] = []
    with zone.reader() as transaction:
        for name, rdataset in transaction.iterate_rdatasets():
            rrset = rrset_from_rdataset(name, rdataset)
            if rdataset.rdtype == dns.rdatatype.SOA:
                soa_rrset = rrset
            else:
                other_rrsets.append(rrset)
    if soa_rrset is None:
        raise dns.zone.NoSOA("zone has no SOA RRset")
    message.answer.append(soa_rrset)
    message.answer.extend(other_rrsets)
    message.answer.append(soa_rrset.copy())
    return message


@dataclass(frozen=True, slots=True)
class SyncSegment:
    """One consecutive IXFR-style difference segment.

    :param start_serial: Serial of the zone state before the segment.
    :param end_serial: Serial of the zone state after the segment.
    :param message: Local IXFR message containing the segment's SOA markers,
        deletion RRsets, and addition RRsets.
    :param segment_id: Optional caller-provided identifier for diagnostics.
    """

    start_serial: int
    end_serial: int
    message: dns.message.Message
    segment_id: str | None = None

    def __post_init__(self) -> None:
        object.__setattr__(self, "start_serial", normalize_serial(self.start_serial))
        object.__setattr__(self, "end_serial", normalize_serial(self.end_serial))

    @property
    def identity(self) -> tuple[tuple[Any, ...], ...]:
        """Canonical content identity used to suppress repeated differences."""
        return tuple(_rrset_identity(rrset) for rrset in self.message.answer)


@dataclass(frozen=True, slots=True)
class NoopPlan:
    """The reported serial already equals the available chain's final serial."""

    current_serial: int
    mode: Literal["noop"] = "noop"


@dataclass(frozen=True, slots=True)
class IncrementalPlan:
    """A validated chain of incremental segments ready for replay."""

    current_serial: int
    target_serial: int
    segments: tuple[SyncSegment, ...]
    duplicate_segments_ignored: int = 0
    mode: Literal["incremental"] = "incremental"


@dataclass(frozen=True, slots=True)
class FullSyncPlan:
    """A complete AXFR transfer required because incremental history is absent."""

    current_serial: int
    message: dns.message.Message
    reason: str
    target_serial: int | None = None
    mode: Literal["full"] = "full"


SyncPlan = NoopPlan | IncrementalPlan | FullSyncPlan


@dataclass(frozen=True, slots=True)
class SyncOutcome:
    """Result of planning and optionally applying a synchronization request."""

    status: Literal["noop", "incremental", "full", "rejected", "gap"]
    previous_serial: int
    serial: int
    segments_applied: int = 0
    duplicate_segments_ignored: int = 0
    reason: str | None = None
    error: ZoneSyncError | None = None


def deduplicate_segments(
    segments: Sequence[SyncSegment],
) -> tuple[tuple[SyncSegment, ...], int]:
    """Remove exact repeated segment contents while preserving order."""
    seen: set[tuple[tuple[Any, ...], ...]] = set()
    unique: list[SyncSegment] = []
    duplicates = 0
    for segment in segments:
        identity = segment.identity
        if identity in seen:
            duplicates += 1
            continue
        seen.add(identity)
        unique.append(segment)
    return tuple(unique), duplicates


class SyncPlanner:
    """Validate reported serials and select an incremental or full plan."""

    def __init__(self, origin: dns.name.Name | str | None = None) -> None:
        if isinstance(origin, str):
            self.origin: dns.name.Name | None = dns.name.from_text(origin)
        else:
            self.origin = origin

    def current_serial(self, zone: dns.zone.Zone) -> int:
        """Read the zone's current SOA serial through a read transaction."""
        return zone_serial(zone)

    def plan(
        self,
        current_serial: int,
        segments: Sequence[SyncSegment],
        full_message: dns.message.Message | None = None,
    ) -> SyncPlan:
        """Plan synchronization from *current_serial* using ordered *segments*.

        Exact duplicate segments are ignored.  If no segment starts at
        *current_serial* and *full_message* is supplied, the plan is a full
        AXFR transfer.  A broken chain link raises
        :class:`SegmentStartMismatch`; no zone mutation has occurred yet.
        """
        current = normalize_serial(current_serial)
        unique_segments, duplicates = deduplicate_segments(segments)
        if not unique_segments:
            return NoopPlan(current)

        if current == unique_segments[-1].end_serial:
            self._validate_chain(unique_segments, unique_segments[0].start_serial)
            return NoopPlan(current)

        start_index = next(
            (
                index
                for index, segment in enumerate(unique_segments)
                if segment.start_serial == current
            ),
            None,
        )
        if start_index is None:
            if full_message is not None:
                target = self._message_final_serial(full_message)
                return FullSyncPlan(
                    current,
                    full_message,
                    "reported serial is outside the available segment chain",
                    target,
                )
            raise HistoryGap(
                current,
                [segment.start_serial for segment in unique_segments],
            )

        chain = self._validate_chain(
            unique_segments[start_index:],
            current,
            start_index,
            reported_serial=current,
        )
        return IncrementalPlan(
            current,
            chain[-1].end_serial,
            chain,
            duplicates,
        )

    def _validate_chain(
        self,
        segments: Sequence[SyncSegment],
        expected_start: int,
        offset: int = 0,
        reported_serial: int | None = None,
    ) -> tuple[SyncSegment, ...]:
        expected = normalize_serial(expected_start)
        reported = normalize_serial(
            expected_start if reported_serial is None else reported_serial
        )
        validated: list[SyncSegment] = []
        for local_index, segment in enumerate(segments):
            global_index = offset + local_index
            self._validate_segment_message(segment)
            if segment.start_serial != expected:
                raise SegmentStartMismatch(
                    reported_serial=reported,
                    segment_index=global_index,
                    expected_serial=expected,
                    actual_serial=segment.start_serial,
                    segment_id=segment.segment_id,
                )
            if not is_forward_serial_step(segment.start_serial, segment.end_serial):
                raise InvalidSyncSegment(
                    f"segment {global_index} does not advance forward from "
                    f"serial {segment.start_serial} to {segment.end_serial}"
                )
            validated.append(segment)
            expected = segment.end_serial
        return tuple(validated)

    def _validate_segment_message(self, segment: SyncSegment) -> None:
        serials = self._soa_serials(segment.message)
        if not serials:
            raise InvalidSyncSegment(
                f"segment {segment.segment_id or 'segment'} has no origin SOA"
            )
        if serials[0] != segment.end_serial or serials[-1] != segment.end_serial:
            raise InvalidSyncSegment(
                f"segment {segment.segment_id or 'segment'} endpoint SOA "
                f"serials {serials[0]}..{serials[-1]} do not match "
                f"end serial {segment.end_serial}"
            )
        if segment.start_serial not in serials[1:]:
            raise InvalidSyncSegment(
                f"segment {segment.segment_id or 'segment'} does not contain "
                f"its start serial {segment.start_serial} in an IXFR SOA marker"
            )

    @staticmethod
    def _soa_serials(message: dns.message.Message) -> list[int]:
        serials: list[int] = []
        for rrset in message.answer:
            if rrset.rdtype != dns.rdatatype.SOA or len(rrset) == 0:
                continue
            soa = cast(dns.rdtypes.ANY.SOA.SOA, rrset[0])
            serials.append(normalize_serial(soa.serial))
        return serials

    @staticmethod
    def _message_final_serial(message: dns.message.Message) -> int | None:
        serials = SyncPlanner._soa_serials(message)
        return serials[-1] if serials else None


class ZoneSyncApplier:
    """Apply validated plans to a memory-resident :class:`dns.zone.Zone`."""

    def __init__(self, zone: dns.zone.Zone) -> None:
        self.zone = zone

    def apply(self, plan: SyncPlan) -> SyncOutcome:
        """Apply *plan* and return the resulting synchronization outcome."""
        if isinstance(plan, NoopPlan):
            return SyncOutcome("noop", plan.current_serial, plan.current_serial)

        if isinstance(plan, IncrementalPlan):
            for segment in plan.segments:
                self.apply_segment(segment)
            serial = zone_serial(self.zone)
            return SyncOutcome(
                "incremental",
                plan.current_serial,
                serial,
                segments_applied=len(plan.segments),
                duplicate_segments_ignored=plan.duplicate_segments_ignored,
            )

        if isinstance(plan, FullSyncPlan):
            self._apply_axfr(plan.message)
            serial = zone_serial(self.zone)
            return SyncOutcome(
                "full",
                plan.current_serial,
                serial,
                reason=plan.reason,
            )

        raise TypeError(f"unsupported synchronization plan: {type(plan).__name__}")

    def apply_segment(self, segment: SyncSegment) -> None:
        """Apply one validated IXFR segment in its own zone transaction."""
        self._apply_ixfr_segment(segment)

    def _apply_axfr(self, message: dns.message.Message) -> None:
        inbound = dns.xfr.Inbound(self.zone, dns.rdatatype.AXFR)
        with inbound:
            completed = inbound.process_message(message)
        if not completed:
            raise SyncTransferIncomplete("AXFR message did not end with a final SOA")

    def _apply_ixfr_segment(self, segment: SyncSegment) -> None:
        inbound = dns.xfr.Inbound(
            self.zone,
            dns.rdatatype.IXFR,
            serial=segment.start_serial,
        )
        with inbound:
            completed = inbound.process_message(segment.message)
        if not completed:
            raise SyncTransferIncomplete(
                f"segment {segment.segment_id or segment.start_serial} did not "
                "end with a final SOA"
            )


def synchronize_zone(
    zone: dns.zone.Zone,
    segments: Sequence[SyncSegment],
    *,
    full_message: dns.message.Message | None = None,
    planner: SyncPlanner | None = None,
    applier: ZoneSyncApplier | None = None,
) -> SyncOutcome:
    """Plan and apply synchronization for *zone* in memory.

    The zone's current SOA serial is read first.  Planning validates the
    entire supplied segment chain before application.  A start mismatch is
    returned as ``status="rejected"`` with ``serial`` set to the serial that
    was reported at the start of the call, and the zone is not modified.
    """
    active_planner = planner or SyncPlanner(zone.origin)
    active_applier = applier or ZoneSyncApplier(zone)
    reported_serial = active_planner.current_serial(zone)

    try:
        plan = active_planner.plan(reported_serial, segments, full_message)
    except HistoryGap as error:
        return SyncOutcome(
            "gap",
            reported_serial,
            reported_serial,
            reason="no incremental history and no full transfer message",
            error=error,
        )
    except ZoneSyncError as error:
        return SyncOutcome(
            "rejected",
            reported_serial,
            reported_serial,
            reason="segment validation failed",
            error=error,
        )

    return active_applier.apply(plan)
