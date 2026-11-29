from __future__ import annotations

import enum
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from collections.abc import Iterable
    from typing import Self


class ReviewMode(str, enum.Enum):
    """How event semantics should be determined.

    ``AUTO`` uses an explicit ``mode``/``action`` field when present and falls back to the Windows
    Security event ID.  ``SECURITY`` (also accepted as ``WINDOWS`` or ``EVTX``) interprets Windows
    Security events.  ``EXPLICIT`` (also accepted as ``SYNTHETIC``) expects the caller to label
    every event with an explicit action.  For convenience a schema mapping can be passed as the
    mode itself; in that case ``AUTO`` semantics are used with that schema.
    """

    AUTO = "auto"
    SECURITY = "security"
    WINDOWS = "windows"
    EVTX = "evtx"
    EXPLICIT = "explicit"
    SYNTHETIC = "synthetic"

    def __str__(self) -> str:
        return self.value


class AccessAction(str, enum.Enum):
    """The lifecycle action represented by an event."""

    REQUEST = "request"
    USE = "use"
    CLOSE = "close"
    BOOT = "boot"
    SHUTDOWN = "shutdown"
    LOGON = "logon"
    LOGOFF = "logoff"
    GAP = "gap"
    UNKNOWN = "unknown"

    def __str__(self) -> str:
        return self.value


# ``EventKind`` and ``AccessMode`` are useful names for callers that treat these values as the
# mode of an individual event rather than as lifecycle actions.
EventKind = AccessAction
AccessMode = AccessAction


class GapKind(str, enum.Enum):
    """Kinds of gaps and anomalies retained by a review."""

    MISSING_REQUEST = "missing_request"
    MISSING_USE = "missing_use"
    MISSING_CLOSE = "missing_close"
    FAILED_REQUEST = "failed_request"
    FAILED_USE = "failed_use"
    DUPLICATE_REQUEST = "duplicate_request"
    DUPLICATE_CLOSE = "duplicate_close"
    EVENT_RECORD_GAP = "event_record_gap"
    EVENT_RECORD_OUT_OF_ORDER = "event_record_out_of_order"
    UNKNOWN_EVENT = "unknown_event"
    HANDLE_REUSE = "handle_reuse"
    MISSING_HANDLE_ID = "missing_handle_id"
    MISSING_BOOT_EVENT = "missing_boot_event"
    UNKNOWN_MASK_BITS = "unknown_mask_bits"

    def __str__(self) -> str:
        return self.value


class AccessRight(enum.IntFlag):
    """Windows object access rights that can appear in access masks."""

    READ_DATA = 0x00000001
    WRITE_DATA = 0x00000002
    APPEND_DATA = 0x00000004
    READ_EXTENDED_ATTRIBUTES = 0x00000008
    WRITE_EXTENDED_ATTRIBUTES = 0x00000010
    EXECUTE = 0x00000020
    DELETE_CHILD = 0x00000040
    READ_ATTRIBUTES = 0x00000080
    WRITE_ATTRIBUTES = 0x00000100
    DELETE = 0x00010000
    READ_CONTROL = 0x00020000
    WRITE_DAC = 0x00040000
    WRITE_OWNER = 0x00080000
    SYNCHRONIZE = 0x00100000
    ACCESS_SYSTEM_SECURITY = 0x01000000
    MAXIMUM_ALLOWED = 0x02000000
    GENERIC_ALL = 0x10000000
    GENERIC_EXECUTE = 0x20000000
    GENERIC_WRITE = 0x40000000
    GENERIC_READ = 0x80000000

    # Common aliases for object-specific names.  They intentionally share the same bit values.
    LIST_DIRECTORY = READ_DATA
    ADD_FILE = WRITE_DATA
    ADD_SUBDIRECTORY = APPEND_DATA
    TRAVERSE = EXECUTE
    DELETE_TREE = DELETE_CHILD
    READ_EA = READ_EXTENDED_ATTRIBUTES
    WRITE_EA = WRITE_EXTENDED_ATTRIBUTES
    FILE_READ_DATA = READ_DATA
    FILE_WRITE_DATA = WRITE_DATA
    FILE_APPEND_DATA = APPEND_DATA


ACCESS_RIGHT_BITS: dict[AccessRight, int] = {right: int(right) for right in AccessRight if int(right).bit_count() == 1}
KNOWN_ACCESS_MASK = sum(ACCESS_RIGHT_BITS.values())


def rights_from_mask(mask: int) -> frozenset[AccessRight]:
    """Return the known access rights contained in ``mask``.

    Unknown bits are deliberately not discarded from the original mask; this helper only
    decomposes the bits that have a documented name.
    """
    return frozenset(right for right, bit in ACCESS_RIGHT_BITS.items() if mask & bit)


def unknown_mask_bits(mask: int) -> int:
    """Return the bits in ``mask`` that do not correspond to a known access right."""
    return mask & ~KNOWN_ACCESS_MASK


@dataclass(frozen=True, slots=True)
class HandleInstanceKey:
    """Correlation key for one lifetime of a handle."""

    host: Any = None
    boot_generation: Any = None
    logon_session: Any = None
    process_id: Any = None
    handle_id: Any = None


@dataclass(frozen=True, slots=True)
class RightEvidence:
    """Per-right evidence for a handle instance or an aggregated review."""

    right: AccessRight
    requested: bool = False
    used: bool = False
    requested_count: int = 0
    used_count: int = 0

    @property
    def bit(self) -> int:
        """The access-mask bit for this right."""
        return int(self.right)

    @property
    def mask(self) -> int:
        """Alias for :attr:`bit`."""
        return int(self.right)

    @property
    def proven_used(self) -> bool:
        """Whether at least one use event proves this right was exercised."""
        return self.used

    @property
    def unused(self) -> bool:
        """Whether this right was requested but never observed in a use event."""
        return self.requested and not self.used

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-friendly representation."""
        return {
            "right": self.right.name,
            "bit": self.bit,
            "requested": self.requested,
            "used": self.used,
            "proven_used": self.proven_used,
            "requested_count": self.requested_count,
            "used_count": self.used_count,
        }


@dataclass(frozen=True, slots=True)
class ReviewGap:
    """A gap or anomaly retained by the review rather than silently repaired."""

    kind: GapKind
    message: str = ""
    host: Any = None
    boot_generation: Any = None
    logon_session: Any = None
    process_id: Any = None
    handle_id: Any = None
    event: Any = None
    expected: Any = None
    observed: Any = None
    missing: Any = None

    def __str__(self) -> str:
        return self.message or str(self.kind)

    @property
    def type(self) -> GapKind:
        """Alias for :attr:`kind`."""
        return self.kind

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-friendly representation."""
        return {
            "kind": str(self.kind),
            "message": self.message,
            "host": self.host,
            "boot_generation": self.boot_generation,
            "logon_session": self.logon_session,
            "process_id": self.process_id,
            "handle_id": self.handle_id,
            "expected": self.expected,
            "observed": self.observed,
            "missing": self.missing,
        }


@dataclass(frozen=True, slots=True)
class HandleReuse:
    """A description of a handle key that was reused over time."""

    key: HandleInstanceKey
    instance_count: int
    unclosed_instances: int = 0

    @property
    def handle_id(self) -> Any:
        """The handle ID that was reused."""
        return self.key.handle_id

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-friendly representation."""
        return {
            "host": self.key.host,
            "boot_generation": self.key.boot_generation,
            "logon_session": self.key.logon_session,
            "process_id": self.key.process_id,
            "handle_id": self.key.handle_id,
            "instance_count": self.instance_count,
            "unclosed_instances": self.unclosed_instances,
        }


@dataclass(slots=True)
class AccessReview:
    """The request/use/close history for one handle instance."""

    host: Any = None
    boot_generation: Any = None
    logon_session: Any = None
    process_id: Any = None
    handle_id: Any = None
    object_type: Any = None
    object_name: Any = None
    object_server: Any = None
    instance_generation: int = 0
    requested_mask: int = 0
    used_mask: int = 0
    attempted_mask: int = 0
    failed: bool = False
    closed: bool = False
    reused: bool = False
    request_event: Any = None
    use_events: list[Any] = field(default_factory=list)
    close_event: Any = None
    gaps: list[ReviewGap] = field(default_factory=list)
    events: list[Any] = field(default_factory=list)
    requested_counts: dict[AccessRight, int] = field(default_factory=dict)
    used_counts: dict[AccessRight, int] = field(default_factory=dict)

    @property
    def handle_instance(self) -> HandleInstanceKey:
        """The correlation key for this handle instance."""
        return HandleInstanceKey(
            host=self.host,
            boot_generation=self.boot_generation,
            logon_session=self.logon_session,
            process_id=self.process_id,
            handle_id=self.handle_id,
        )

    @property
    def handle_generation(self) -> int:
        """Alias for :attr:`instance_generation`."""
        return self.instance_generation

    @property
    def boot_id(self) -> Any:
        """Alias for :attr:`boot_generation`."""
        return self.boot_generation

    @property
    def logon_id(self) -> Any:
        """Alias for :attr:`logon_session`."""
        return self.logon_session

    @property
    def pid(self) -> Any:
        """Alias for :attr:`process_id`."""
        return self.process_id

    @property
    def instance_id(self) -> str:
        """A stable, human-readable identifier for this handle instance."""
        return (
            f"{self.host or '-'}:{self.boot_generation if self.boot_generation is not None else '-'}:"
            f"{self.logon_session if self.logon_session is not None else '-'}:"
            f"{self.process_id if self.process_id is not None else '-'}:"
            f"{self.handle_id if self.handle_id is not None else '-'}#{self.instance_generation}"
        )

    @property
    def handle_instance_id(self) -> str:
        """Alias for :attr:`instance_id`."""
        return self.instance_id

    @property
    def requested_rights(self) -> frozenset[AccessRight]:
        """Rights present in one or more request events."""
        return rights_from_mask(self.requested_mask)

    @property
    def requested(self) -> frozenset[AccessRight]:
        """Alias for :attr:`requested_rights`."""
        return self.requested_rights

    @property
    def used_rights(self) -> frozenset[AccessRight]:
        """Rights proven by one or more successful use events."""
        return rights_from_mask(self.used_mask)

    @property
    def used(self) -> frozenset[AccessRight]:
        """Alias for :attr:`used_rights`."""
        return self.used_rights

    @property
    def proven_used_rights(self) -> frozenset[AccessRight]:
        """Alias for :attr:`used_rights`."""
        return self.used_rights

    @property
    def used_proven_rights(self) -> frozenset[AccessRight]:
        """Alias for :attr:`used_rights`."""
        return self.used_rights

    @property
    def unused_requested_rights(self) -> frozenset[AccessRight]:
        """Rights that were requested but never seen in a use event."""
        return self.requested_rights - self.used_rights

    @property
    def unobserved_requested_rights(self) -> frozenset[AccessRight]:
        """Alias for :attr:`unused_requested_rights`."""
        return self.unused_requested_rights

    @property
    def unknown_requested_bits(self) -> int:
        """Requested mask bits without a documented access-right name."""
        return unknown_mask_bits(self.requested_mask)

    @property
    def unknown_requested_mask(self) -> int:
        """Alias for :attr:`unknown_requested_bits`."""
        return self.unknown_requested_bits

    @property
    def unknown_used_bits(self) -> int:
        """Used mask bits without a documented access-right name."""
        return unknown_mask_bits(self.used_mask)

    @property
    def unknown_used_mask(self) -> int:
        """Alias for :attr:`unknown_used_bits`."""
        return self.unknown_used_bits

    @property
    def unknown_mask_bits(self) -> int:
        """All requested or used mask bits without a documented name."""
        return self.unknown_requested_bits | self.unknown_used_bits

    @property
    def requested_access(self) -> int:
        """Alias for :attr:`requested_mask`."""
        return self.requested_mask

    @property
    def used_access(self) -> int:
        """Alias for :attr:`used_mask`."""
        return self.used_mask

    @property
    def requested_right_names(self) -> list[str]:
        """Sorted names of requested rights."""
        return sorted(right.name for right in self.requested_rights)

    @property
    def used_right_names(self) -> list[str]:
        """Sorted names of rights proven by use events."""
        return sorted(right.name for right in self.used_rights)

    @property
    def proven_used_right_names(self) -> list[str]:
        """Alias for :attr:`used_right_names`."""
        return self.used_right_names

    @property
    def unused_requested_right_names(self) -> list[str]:
        """Sorted names of requested rights without use evidence."""
        return sorted(right.name for right in self.unused_requested_rights)

    @property
    def missing_close(self) -> bool:
        """Whether a successful request has no observed close event."""
        return self.request_event is not None and not self.closed and not self.failed

    @property
    def handle_reused(self) -> bool:
        """Alias for :attr:`reused`."""
        return self.reused

    @property
    def failed_request(self) -> bool:
        """Alias for :attr:`failed`."""
        return self.failed

    @property
    def failed_use(self) -> bool:
        """Whether any use event failed and was excluded from the used mask."""
        return self.attempted_mask != 0

    @property
    def right_evidence(self) -> dict[AccessRight, RightEvidence]:
        """Itemized evidence for every known right requested or used on this handle."""
        evidence = {}
        for right in sorted(self.requested_rights | self.used_rights, key=int):
            evidence[right] = RightEvidence(
                right=right,
                requested=right in self.requested_rights,
                used=right in self.used_rights,
                requested_count=self.requested_counts.get(right, 0),
                used_count=self.used_counts.get(right, 0),
            )
        return evidence

    @property
    def rights(self) -> dict[AccessRight, RightEvidence]:
        """Alias for :attr:`right_evidence`."""
        return self.right_evidence

    @property
    def evidence(self) -> dict[AccessRight, RightEvidence]:
        """Alias for :attr:`right_evidence`."""
        return self.right_evidence

    @property
    def status(self) -> str:
        """A compact status for this handle instance."""
        if self.failed:
            return "failed"
        if self.closed:
            return "closed"
        return "open"

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-friendly representation."""
        return {
            "host": self.host,
            "boot_generation": self.boot_generation,
            "logon_session": self.logon_session,
            "process_id": self.process_id,
            "handle_id": self.handle_id,
            "handle_instance": {
                "host": self.host,
                "boot_generation": self.boot_generation,
                "logon_session": self.logon_session,
                "process_id": self.process_id,
                "handle_id": self.handle_id,
            },
            "instance_generation": self.instance_generation,
            "object_type": self.object_type,
            "object_name": self.object_name,
            "object_server": self.object_server,
            "requested_mask": self.requested_mask,
            "used_mask": self.used_mask,
            "attempted_mask": self.attempted_mask,
            "requested_rights": sorted(right.name for right in self.requested_rights),
            "used_rights": sorted(right.name for right in self.used_rights),
            "proven_used_rights": sorted(right.name for right in self.proven_used_rights),
            "unused_requested_rights": sorted(right.name for right in self.unused_requested_rights),
            "unknown_requested_bits": self.unknown_requested_bits,
            "unknown_used_bits": self.unknown_used_bits,
            "failed": self.failed,
            "closed": self.closed,
            "reused": self.reused,
            "status": self.status,
            "right_evidence": {right.name: item.to_dict() for right, item in self.right_evidence.items()},
            "gaps": [gap.to_dict() for gap in self.gaps],
        }

    def __getitem__(self, key: str) -> Any:
        """Allow attribute-style fields to be read with mapping syntax."""
        try:
            return getattr(self, key)
        except AttributeError as exc:
            raise KeyError(key) from exc


class AccessReviewResult(list[AccessReview]):
    """A list-like collection of handle reviews plus review-wide anomalies."""

    def __init__(
        self,
        reviews: Iterable[AccessReview] = (),
        *,
        gaps: Iterable[ReviewGap] = (),
        handle_reuses: Iterable[HandleReuse] = (),
    ):
        super().__init__(reviews)
        self.gaps = list(gaps)
        self.handle_reuses = list(handle_reuses)

    @property
    def instances(self) -> list[AccessReview]:
        """Alias for the reviewed handle instances."""
        return list(self)

    @property
    def handle_instances(self) -> list[AccessReview]:
        """Alias for the reviewed handle instances."""
        return list(self)

    @property
    def reviews(self) -> list[AccessReview]:
        """Alias for the reviewed handle instances."""
        return list(self)

    @property
    def reused_handles(self) -> list[HandleReuse]:
        """Handle keys that were observed more than once."""
        return self.handle_reuses

    @property
    def handle_reuse(self) -> list[HandleReuse]:
        """Alias for :attr:`handle_reuses`."""
        return self.handle_reuses

    @property
    def by_handle(self) -> dict[HandleInstanceKey, AccessReview]:
        """Map handle-instance keys to their reviews."""
        return {review.handle_instance: review for review in self}

    @property
    def by_instance(self) -> dict[HandleInstanceKey, AccessReview]:
        """Alias for :attr:`by_handle`."""
        return self.by_handle

    @property
    def requested_rights(self) -> frozenset[AccessRight]:
        """Union of all requested rights."""
        mask = 0
        for review in self:
            mask |= review.requested_mask
        return rights_from_mask(mask)

    @property
    def requested(self) -> frozenset[AccessRight]:
        """Alias for :attr:`requested_rights`."""
        return self.requested_rights

    @property
    def used_rights(self) -> frozenset[AccessRight]:
        """Union of all rights proven by use events."""
        mask = 0
        for review in self:
            mask |= review.used_mask
        return rights_from_mask(mask)

    @property
    def used(self) -> frozenset[AccessRight]:
        """Alias for :attr:`used_rights`."""
        return self.used_rights

    @property
    def proven_used_rights(self) -> frozenset[AccessRight]:
        """Alias for :attr:`used_rights`."""
        return self.used_rights

    @property
    def used_proven_rights(self) -> frozenset[AccessRight]:
        """Alias for :attr:`used_rights`."""
        return self.used_rights

    @property
    def unused_requested_rights(self) -> frozenset[AccessRight]:
        """Rights requested somewhere but never proven used in the same instance."""
        return frozenset().union(*(review.unused_requested_rights for review in self)) if self else frozenset()

    @property
    def unknown_requested_bits(self) -> int:
        """Union of unknown requested mask bits across all instances."""
        mask = 0
        for review in self:
            mask |= review.unknown_requested_bits
        return mask

    @property
    def unknown_requested_mask(self) -> int:
        """Alias for :attr:`unknown_requested_bits`."""
        return self.unknown_requested_bits

    @property
    def unknown_used_bits(self) -> int:
        """Union of unknown used mask bits across all instances."""
        mask = 0
        for review in self:
            mask |= review.unknown_used_bits
        return mask

    @property
    def unknown_used_mask(self) -> int:
        """Alias for :attr:`unknown_used_bits`."""
        return self.unknown_used_bits

    @property
    def unknown_mask_bits(self) -> int:
        """Union of all unknown mask bits across all instances."""
        return self.unknown_requested_bits | self.unknown_used_bits

    @property
    def requested_right_names(self) -> list[str]:
        """Sorted names of all requested rights."""
        return sorted(right.name for right in self.requested_rights)

    @property
    def used_right_names(self) -> list[str]:
        """Sorted names of all rights proven by use events."""
        return sorted(right.name for right in self.used_rights)

    @property
    def proven_used_right_names(self) -> list[str]:
        """Alias for :attr:`used_right_names`."""
        return self.used_right_names

    @property
    def unused_requested_right_names(self) -> list[str]:
        """Sorted names of rights requested without use evidence in the same instance."""
        return sorted(right.name for right in self.unused_requested_rights)

    @property
    def missing_close(self) -> list[AccessReview]:
        """Reviews for successful requests that have no observed close event."""
        return [review for review in self if review.missing_close]

    @property
    def event_gaps(self) -> list[ReviewGap]:
        """Record-sequence gaps retained by this review."""
        return [gap for gap in self.gaps if gap.kind in (GapKind.EVENT_RECORD_GAP, GapKind.EVENT_RECORD_OUT_OF_ORDER)]

    @property
    def lifecycle_gaps(self) -> list[ReviewGap]:
        """Missing request/close or other lifecycle anomalies."""
        return [
            gap for gap in self.gaps if gap.kind not in (GapKind.EVENT_RECORD_GAP, GapKind.EVENT_RECORD_OUT_OF_ORDER)
        ]

    @property
    def right_evidence(self) -> dict[AccessRight, RightEvidence]:
        """Aggregate itemized evidence across all handle instances."""
        requested_counts: dict[AccessRight, int] = {}
        used_counts: dict[AccessRight, int] = {}
        for review in self:
            for right, count in review.requested_counts.items():
                requested_counts[right] = requested_counts.get(right, 0) + count
            for right, count in review.used_counts.items():
                used_counts[right] = used_counts.get(right, 0) + count

        return {
            right: RightEvidence(
                right=right,
                requested=right in self.requested_rights,
                used=right in self.used_rights,
                requested_count=requested_counts.get(right, 0),
                used_count=used_counts.get(right, 0),
            )
            for right in sorted(self.requested_rights | self.used_rights, key=int)
        }

    @property
    def rights(self) -> dict[AccessRight, RightEvidence]:
        """Alias for :attr:`right_evidence`."""
        return self.right_evidence

    @property
    def evidence(self) -> dict[AccessRight, RightEvidence]:
        """Alias for :attr:`right_evidence`."""
        return self.right_evidence

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-friendly representation."""
        return {
            "instances": [review.to_dict() for review in self],
            "gaps": [gap.to_dict() for gap in self.gaps],
            "handle_reuses": [reuse.to_dict() for reuse in self.handle_reuses],
            "requested_rights": sorted(right.name for right in self.requested_rights),
            "used_rights": sorted(right.name for right in self.used_rights),
            "proven_used_rights": sorted(right.name for right in self.proven_used_rights),
            "unused_requested_rights": sorted(right.name for right in self.unused_requested_rights),
            "unknown_requested_bits": self.unknown_requested_bits,
            "unknown_used_bits": self.unknown_used_bits,
            "right_evidence": {right.name: item.to_dict() for right, item in self.right_evidence.items()},
        }

    def __getitem__(self, key: int | slice | str) -> Any:
        if isinstance(key, str):
            try:
                return getattr(self, key)
            except AttributeError as exc:
                raise KeyError(key) from exc
        return super().__getitem__(key)


_DEFAULT_FIELDS: dict[str, tuple[str, ...]] = {
    "action": ("action", "Action", "mode", "Mode", "kind", "Kind", "event_type", "EventType", "operation"),
    "event_id": ("event_id", "EventID", "EventId", "eventId", "eventid", "id", "Id"),
    "access_mask": (
        "access_mask",
        "AccessMask",
        "accessMask",
        "desired_access",
        "DesiredAccess",
        "mask",
        "Mask",
    ),
    "desired_access": (
        "desired_access",
        "DesiredAccess",
        "requested_access",
        "RequestedAccess",
        "requested_access_mask",
        "RequestedAccessMask",
        "RequestedMask",
    ),
    "observed_access": (
        "observed_access",
        "ObservedAccess",
        "observed_access_mask",
        "ObservedAccessMask",
        "used_access",
        "UsedAccess",
        "UsedMask",
    ),
    "status": ("status", "Status", "result", "Result", "outcome", "Outcome", "nt_status", "NTStatus"),
    "success": ("success", "Success", "succeeded", "Succeeded"),
    "boot_generation": (
        "boot_generation",
        "BootGeneration",
        "boot_id",
        "BootId",
        "BootID",
        "BootTime",
        "boot_time",
        "boot",
        "Boot",
    ),
    "logon_session": (
        "logon_session",
        "LogonSession",
        "logon_id",
        "LogonId",
        "LogonID",
        "SubjectLogonId",
        "subject_logon_id",
        "TargetLogonId",
        "LogonSessionId",
        "session_id",
    ),
    "handle_id": ("handle_id", "HandleId", "HandleID", "handleid", "handle", "Handle"),
    "process_id": ("process_id", "ProcessId", "ProcessID", "pid", "PID"),
    "host": ("host", "Host", "Computer", "computer", "hostname", "Hostname"),
    "object_type": ("object_type", "ObjectType", "objectType"),
    "object_name": ("object_name", "ObjectName", "objectName"),
    "object_server": ("object_server", "ObjectServer", "objectServer"),
    "timestamp": ("timestamp", "Timestamp", "TimeCreated_SystemTime", "time_created", "TimeCreated"),
    "record_id": ("record_id", "EventRecordID", "EventRecordId", "event_record_id", "RecordId", "RecordID"),
    "missing": ("missing", "Missing", "gap", "Gap"),
}

_ACTION_ALIASES = {
    "request": AccessAction.REQUEST,
    "requested": AccessAction.REQUEST,
    "open": AccessAction.REQUEST,
    "opened": AccessAction.REQUEST,
    "create": AccessAction.REQUEST,
    "handle_request": AccessAction.REQUEST,
    "use": AccessAction.USE,
    "used": AccessAction.USE,
    "access": AccessAction.USE,
    "accessed": AccessAction.USE,
    "access_event": AccessAction.USE,
    "event": AccessAction.USE,
    "observed": AccessAction.USE,
    "observation": AccessAction.USE,
    "attempt": AccessAction.USE,
    "attempted": AccessAction.USE,
    "close": AccessAction.CLOSE,
    "closed": AccessAction.CLOSE,
    "release": AccessAction.CLOSE,
    "released": AccessAction.CLOSE,
    "handle_closed": AccessAction.CLOSE,
    "close_handle": AccessAction.CLOSE,
    "boot": AccessAction.BOOT,
    "start": AccessAction.BOOT,
    "started": AccessAction.BOOT,
    "startup": AccessAction.BOOT,
    "os_start": AccessAction.BOOT,
    "shutdown": AccessAction.SHUTDOWN,
    "shut_down": AccessAction.SHUTDOWN,
    "stop": AccessAction.SHUTDOWN,
    "logon": AccessAction.LOGON,
    "logon_session": AccessAction.LOGON,
    "login": AccessAction.LOGON,
    "logoff": AccessAction.LOGOFF,
    "logout": AccessAction.LOGOFF,
    "gap": AccessAction.GAP,
    "event_gap": AccessAction.GAP,
    "missing": AccessAction.GAP,
}

_EVENT_ID_ACTIONS = {
    12: AccessAction.BOOT,
    13: AccessAction.SHUTDOWN,
    4608: AccessAction.BOOT,
    4609: AccessAction.SHUTDOWN,
    4624: AccessAction.LOGON,
    4634: AccessAction.LOGOFF,
    4647: AccessAction.LOGOFF,
    4656: AccessAction.REQUEST,
    4658: AccessAction.CLOSE,
    4663: AccessAction.USE,
    6005: AccessAction.BOOT,
    6006: AccessAction.SHUTDOWN,
}


def _as_int(value: Any, *, hex_fallback: bool = False) -> int | None:
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        value = value.strip()
        if not value:
            return None
        try:
            return int(value, 0)
        except ValueError:
            if value.isdecimal():
                return int(value, 10)
            if hex_fallback and all(character in "0123456789abcdefABCDEF" for character in value):
                return int(value, 16)
            return None
    return None


class EventIdentifier(str):
    """A string identifier that compares equal across decimal and hexadecimal spellings."""

    __slots__ = ()

    @property
    def number(self) -> int | None:
        """The numeric value of this identifier, if it has one."""
        return _as_int(str(self))

    def __new__(cls, value: Any) -> Self:
        raw = str(value).strip()
        number = _as_int(raw)
        canonical = f"0x{number:x}" if number is not None else raw.lower()
        return str.__new__(cls, canonical)

    def __eq__(self, other: object) -> bool:
        if isinstance(other, EventIdentifier):
            return (
                self.number == other.number
                if self.number is not None and other.number is not None
                else str.__eq__(self, other)
            )
        if isinstance(other, int) and not isinstance(other, bool):
            return self.number == other
        if isinstance(other, str):
            other_number = _as_int(other)
            if self.number is not None and other_number is not None:
                return self.number == other_number
            return str.__eq__(self, other)
        return NotImplemented

    def __hash__(self) -> int:
        return str.__hash__(self)

    def __repr__(self) -> str:
        return f"EventIdentifier({str(self)!r})"


def _canonical_id(value: Any) -> Any:
    if value is None:
        return None
    return EventIdentifier(value)


def _canonical_boot(value: Any) -> Any:
    if value is None:
        return None
    if isinstance(value, str) and not value.strip():
        return None
    number = _as_int(value)
    return number if number is not None else value


def _lookup(event: Mapping[str, Any], name: str, schema: Mapping[str, str] | None) -> Any:
    candidates = []
    if schema:
        mapped = schema.get(name)
        if isinstance(mapped, str):
            candidates.append(mapped)
        for key, value in schema.items():
            if value == name:
                candidates.append(key)
    candidates.extend(_DEFAULT_FIELDS.get(name, ()))

    for container in _event_containers(event):
        for candidate in candidates:
            if candidate in container and container[candidate] is not None:
                return container[candidate]
    return None


def _event_containers(event: Mapping[str, Any]) -> Iterable[Mapping[str, Any]]:
    yield event
    for key in ("Data", "EventData", "UserData", "data"):
        nested = event.get(key)
        if isinstance(nested, Mapping):
            yield nested


def _event_action(event: Mapping[str, Any], mode: ReviewMode, schema: Mapping[str, str] | None) -> AccessAction:
    raw = _lookup(event, "action", schema)
    explicit_action = None
    if raw is not None:
        if isinstance(raw, AccessAction):
            explicit_action = raw
        else:
            normalized = str(raw).strip().lower().replace("-", "_").replace(" ", "_")
            explicit_action = _ACTION_ALIASES.get(normalized)

    event_id = _as_int(_lookup(event, "event_id", schema))
    event_id_action = _EVENT_ID_ACTIONS.get(event_id) if event_id is not None else None

    if mode in (ReviewMode.EXPLICIT, ReviewMode.SYNTHETIC):
        action = explicit_action or event_id_action
    elif mode in (ReviewMode.SECURITY, ReviewMode.WINDOWS, ReviewMode.EVTX):
        action = event_id_action or explicit_action
    else:
        action = explicit_action or event_id_action
    if action is not None:
        return action

    if _lookup(event, "missing", schema) is not None:
        return AccessAction.GAP
    return AccessAction.UNKNOWN


def _mask_for(event: Mapping[str, Any], action: AccessAction, schema: Mapping[str, str] | None) -> int:
    field = "desired_access" if action is AccessAction.REQUEST else "observed_access"
    value = _lookup(event, field, schema)
    if value is None:
        value = _lookup(event, "access_mask", schema)
    return _as_int(value, hex_fallback=True) or 0


def _is_success(event: Mapping[str, Any], schema: Mapping[str, str] | None) -> bool:
    success = _lookup(event, "success", schema)
    if isinstance(success, bool):
        return success
    if isinstance(success, str):
        normalized = success.strip().lower()
        if normalized in ("false", "failure", "failed", "no", "0"):
            return False
        if normalized in ("true", "success", "succeeded", "yes", "1"):
            return True

    status = _lookup(event, "status", schema)
    if status is None:
        return True
    if isinstance(status, bool):
        return status
    if isinstance(status, str):
        normalized = status.strip().lower()
        if normalized in ("success", "succeeded", "ok", "true"):
            return True
        if normalized in ("failure", "failed", "false"):
            return False
    number = _as_int(status, hex_fallback=True)
    if number is not None:
        return number == 0
    return True


def _record_id(event: Mapping[str, Any], schema: Mapping[str, str] | None) -> int | None:
    return _as_int(_lookup(event, "record_id", schema))


def _normalize_mode(mode: ReviewMode | str | Mapping[str, str]) -> tuple[ReviewMode, Mapping[str, str] | None]:
    if isinstance(mode, Mapping):
        return ReviewMode.AUTO, mode
    if isinstance(mode, ReviewMode):
        return mode, None
    try:
        return ReviewMode(str(mode).lower()), None
    except ValueError:
        return ReviewMode.AUTO, None


def _add_gap(
    gaps: list[ReviewGap],
    kind: GapKind,
    message: str,
    **kwargs: Any,
) -> ReviewGap:
    gap = ReviewGap(kind=kind, message=message, **kwargs)
    gaps.append(gap)
    return gap


def _new_instance(
    context: tuple[Any, Any, Any, Any, Any],
    event: Mapping[str, Any],
    schema: Mapping[str, str] | None,
    generation: int,
    reused: bool,
) -> AccessReview:
    host, boot, logon, process_id, handle_id = context
    review = AccessReview(
        host=host,
        boot_generation=boot,
        logon_session=logon,
        process_id=process_id,
        handle_id=handle_id,
        object_type=_lookup(event, "object_type", schema),
        object_name=_lookup(event, "object_name", schema),
        object_server=_lookup(event, "object_server", schema),
        instance_generation=generation,
        reused=reused,
    )
    review.events.append(event)
    return review


def _accumulate(
    review: AccessReview,
    mask: int,
    counts: dict[AccessRight, int],
) -> None:
    for right in rights_from_mask(mask):
        counts[right] = counts.get(right, 0) + 1


def review_access(
    events: Iterable[Mapping[str, Any]],
    mode: ReviewMode | str | Mapping[str, str] = ReviewMode.AUTO,
    *,
    schema: Mapping[str, str] | None = None,
    default_host: Any = None,
    default_boot_generation: Any = None,
    default_logon_session: Any = None,
) -> AccessReviewResult:
    """Correlate Security access requests, uses and closes into handle-instance reviews.

    Access requests (for example event 4656) only populate ``requested_mask``.  A right is
    reported as used only when a use event (for example event 4663) proves it.  Events are
    correlated by host, boot generation, logon session, process and handle ID.  A handle ID
    observed again after a close, or without an intervening close, produces a new handle
    instance instead of being merged into the old one.

    Args:
        events: An iterable of event mappings, such as parsed EVTX records or synthetic dicts.
        mode: ``AUTO``, ``SECURITY``/``WINDOWS``/``EVTX``, or ``EXPLICIT``/``SYNTHETIC``.  A
            schema mapping may also be supplied directly.
        schema: Optional mapping of semantic field names (for example ``handle_id``) to event
            field names (for example ``HandleId``).
        default_host: Host to use when an event does not contain one.
        default_boot_generation: Boot generation to use when it cannot be derived.
        default_logon_session: Logon session to use when an event does not contain one.

    Returns:
        An :class:`AccessReviewResult`, which is a list of :class:`AccessReview` instances with
        review-wide gaps and handle-reuse records attached.
    """
    review_mode, mode_schema = _normalize_mode(mode)
    if schema is None:
        schema = mode_schema

    result = AccessReviewResult()
    active: dict[HandleInstanceKey, AccessReview] = {}
    key_instances: dict[HandleInstanceKey, list[AccessReview]] = {}
    key_generations: dict[HandleInstanceKey, int] = {}
    current_boot: dict[Any, Any] = {}
    current_logon: dict[Any, Any] = {}
    boot_counters: dict[Any, int] = {}
    previous_record_id: dict[Any, int] = {}

    for event in events:
        if not isinstance(event, Mapping):
            _add_gap(result.gaps, GapKind.UNKNOWN_EVENT, "Event is not a mapping", event=event)
            continue

        host = _lookup(event, "host", schema)
        if host is None:
            host = default_host

        record_id = _record_id(event, schema)
        if record_id is not None:
            previous = previous_record_id.get(host)
            if previous is not None:
                if record_id == previous + 1:
                    pass
                elif record_id > previous + 1:
                    missing = record_id - previous - 1
                    _add_gap(
                        result.gaps,
                        GapKind.EVENT_RECORD_GAP,
                        f"Event record jump from {previous} to {record_id} ({missing} missing)",
                        host=host,
                        observed=record_id,
                        expected=previous + 1,
                        missing=missing,
                    )
                else:
                    _add_gap(
                        result.gaps,
                        GapKind.EVENT_RECORD_OUT_OF_ORDER,
                        f"Event record out of order: {record_id} after {previous}",
                        host=host,
                        observed=record_id,
                        expected=previous + 1,
                    )
            previous_record_id[host] = record_id

        action = _event_action(event, review_mode, schema)
        if action is AccessAction.UNKNOWN:
            _add_gap(
                result.gaps,
                GapKind.UNKNOWN_EVENT,
                "Event does not identify a request, use, close, boot or logon action",
                host=host,
                event=event,
            )
            continue

        if action is AccessAction.GAP:
            missing = _as_int(_lookup(event, "missing", schema))
            _add_gap(
                result.gaps,
                GapKind.EVENT_RECORD_GAP,
                "Explicit event gap" + (f" of {missing}" if missing is not None else ""),
                host=host,
                event=event,
                missing=missing,
            )
            continue

        if action is AccessAction.BOOT:
            explicit_boot = _canonical_boot(_lookup(event, "boot_generation", schema))
            if explicit_boot is not None:
                current_boot[host] = explicit_boot
            else:
                boot_counters[host] = boot_counters.get(host, 0) + 1
                current_boot[host] = boot_counters[host]
            continue

        if action is AccessAction.SHUTDOWN:
            # A shutdown does not change the current generation; the next boot does.
            continue

        if action is AccessAction.LOGON:
            logon = _canonical_id(_lookup(event, "logon_session", schema))
            if logon is not None:
                current_logon[host] = logon
            continue

        if action is AccessAction.LOGOFF:
            current_logon[host] = None
            continue

        boot = _canonical_boot(_lookup(event, "boot_generation", schema))
        if boot is not None:
            current_boot[host] = boot
        elif host in current_boot:
            boot = current_boot[host]
        else:
            boot = default_boot_generation

        logon = _canonical_id(_lookup(event, "logon_session", schema))
        if logon is None:
            logon = current_logon.get(host, default_logon_session)
        process_id = _canonical_id(_lookup(event, "process_id", schema))
        handle_id = _canonical_id(_lookup(event, "handle_id", schema))
        context = (host, boot, logon, process_id, handle_id)
        key = HandleInstanceKey(
            host=host, boot_generation=boot, logon_session=logon, process_id=process_id, handle_id=handle_id
        )

        if action is AccessAction.REQUEST:
            mask = _mask_for(event, action, schema)
            success = _is_success(event, schema)
            previous_active = active.pop(key, None)
            if previous_active is not None:
                _add_gap(
                    previous_active.gaps,
                    GapKind.MISSING_CLOSE,
                    "A new request reused the handle before the previous instance was closed",
                    host=host,
                    boot_generation=boot,
                    logon_session=logon,
                    process_id=process_id,
                    handle_id=handle_id,
                    event=event,
                )

            generation = key_generations.get(key, 0)
            key_generations[key] = generation + 1
            reused = generation > 0
            review = _new_instance(context, event, schema, generation, reused)
            review.requested_mask = mask
            _accumulate(review, mask, review.requested_counts)
            review.request_event = event
            review.failed = not success
            result.append(review)
            key_instances.setdefault(key, []).append(review)

            if success:
                active[key] = review
            else:
                _add_gap(
                    review.gaps,
                    GapKind.FAILED_REQUEST,
                    "Handle request failed; no handle is available for subsequent use or close",
                    host=host,
                    boot_generation=boot,
                    logon_session=logon,
                    process_id=process_id,
                    handle_id=handle_id,
                    event=event,
                )
            continue

        if action is AccessAction.USE:
            mask = _mask_for(event, action, schema)
            success = _is_success(event, schema)
            review = active.get(key)
            if review is None:
                generation = key_generations.get(key, 0)
                key_generations[key] = generation + 1
                review = _new_instance(context, event, schema, generation, generation > 0)
                result.append(review)
                key_instances.setdefault(key, []).append(review)
                active[key] = review
                _add_gap(
                    review.gaps,
                    GapKind.MISSING_REQUEST,
                    "Use event has no preceding successful request for this handle instance",
                    host=host,
                    boot_generation=boot,
                    logon_session=logon,
                    process_id=process_id,
                    handle_id=handle_id,
                    event=event,
                )
            else:
                review.events.append(event)

            review.use_events.append(event)
            if success:
                review.used_mask |= mask
                _accumulate(review, mask, review.used_counts)
            else:
                review.attempted_mask |= mask
                _add_gap(
                    review.gaps,
                    GapKind.FAILED_USE,
                    "Use event did not succeed; its access mask is not counted as used",
                    host=host,
                    boot_generation=boot,
                    logon_session=logon,
                    process_id=process_id,
                    handle_id=handle_id,
                    event=event,
                )
            continue

        if action is AccessAction.CLOSE:
            review = active.pop(key, None)
            if review is None:
                generation = key_generations.get(key, 0)
                key_generations[key] = generation + 1
                review = _new_instance(context, event, schema, generation, generation > 0)
                result.append(review)
                key_instances.setdefault(key, []).append(review)
                _add_gap(
                    review.gaps,
                    GapKind.MISSING_REQUEST,
                    "Close event has no preceding successful request for this handle instance",
                    host=host,
                    boot_generation=boot,
                    logon_session=logon,
                    process_id=process_id,
                    handle_id=handle_id,
                    event=event,
                )
            else:
                review.events.append(event)
            review.closed = True
            review.close_event = event

    for review in active.values():
        _add_gap(
            review.gaps,
            GapKind.MISSING_CLOSE,
            "Successfully requested handle was never observed to close",
            host=review.host,
            boot_generation=review.boot_generation,
            logon_session=review.logon_session,
            process_id=review.process_id,
            handle_id=review.handle_id,
        )

    for key, instances in key_instances.items():
        if len(instances) > 1:
            result.handle_reuses.append(
                HandleReuse(
                    key=key,
                    instance_count=len(instances),
                    unclosed_instances=sum(1 for instance in instances if not instance.closed and not instance.failed),
                )
            )

    for review in result:
        result.gaps.extend(review.gaps)

    return result


# Descriptive aliases for callers that prefer a security-event or analysis-oriented name.
review_access_events = review_access
review_security_events = review_access
analyze_access = review_access
analyze_access_events = review_access
analyze_security_events = review_access
correlate_access_events = review_access
review_handle_access = review_access


class AccessReviewer:
    """A small state holder around :func:`review_access`."""

    def __init__(
        self,
        events: Iterable[Mapping[str, Any]] | None = None,
        mode: ReviewMode | str | Mapping[str, str] = ReviewMode.AUTO,
        *,
        schema: Mapping[str, str] | None = None,
        default_host: Any = None,
        default_boot_generation: Any = None,
        default_logon_session: Any = None,
    ):
        self.events = list(events or ())
        self.mode = mode
        self.schema = schema
        self.default_host = default_host
        self.default_boot_generation = default_boot_generation
        self.default_logon_session = default_logon_session

    def add(self, event: Mapping[str, Any]) -> AccessReviewer:
        """Add one event to this review."""
        self.events.append(event)
        return self

    def extend(self, events: Iterable[Mapping[str, Any]]) -> AccessReviewer:
        """Add multiple events to this review."""
        self.events.extend(events)
        return self

    def add_events(self, events: Iterable[Mapping[str, Any]]) -> AccessReviewer:
        """Alias for :meth:`extend`."""
        return self.extend(events)

    def review(self, events: Iterable[Mapping[str, Any]] | None = None) -> AccessReviewResult:
        """Run the review."""
        return review_access(
            self.events if events is None else events,
            self.mode,
            schema=self.schema,
            default_host=self.default_host,
            default_boot_generation=self.default_boot_generation,
            default_logon_session=self.default_logon_session,
        )

    def analyze(self, events: Iterable[Mapping[str, Any]] | None = None) -> AccessReviewResult:
        """Alias for :meth:`review`."""
        return self.review(events)

    def __call__(self, events: Iterable[Mapping[str, Any]] | None = None) -> AccessReviewResult:
        return self.review(events)


AccessAnalyzer = AccessReviewer
SecurityEventReviewer = AccessReviewer
SecurityAccessReviewer = AccessReviewer
AccessEventAnalyzer = AccessReviewer
AccessReviewMode = ReviewMode
AnalysisMode = ReviewMode
AccessEventReview = AccessReview
SecurityAccessReview = AccessReviewResult
SecurityHandleReview = AccessReview
