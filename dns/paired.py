"""Offline planning for paired forward (A/AAAA) and reverse (PTR) changes.

A device with several A or AAAA records must keep its forward records and the
PTR records that point back to the device in sync.  When an address is moved
away, the planner has to remove exactly the PTR that names the affected
device; deleting a whole PTR RRset could otherwise remove another device's
PTR.

A DNS Dynamic Update message carries exactly one zone in its ZONE section,
so the forward zone and the reverse zone are two separate Update messages
that cannot be committed as a single atomic transaction.  This module builds
both messages from the observed current records and the target state.  Every
deletion is guarded by a value-dependent prerequisite taken from the observed
state, and every operation is a precise RR or RDATA operation rather than a
broad RRset/name deletion.

The resulting :class:`PairedPlan` can be inspected (``describe()`` /
``as_dict()``), serialized to wire format through the embedded
:class:`dns.update.UpdateMessage` objects, or executed offline against
:class:`dns.zone.Zone` objects by :meth:`PairedPlan.execute`.  When the two
zones cannot be committed together, the plan describes the inverse
compensation updates and the execution report keeps completed steps and
items needing review strictly separate.

The DNS mechanics follow RFC 1035 (A/AAAA/PTR) and RFC 2136 (Dynamic
Update, prerequisites and deletion semantics).
"""

import dataclasses
import enum
from collections.abc import Mapping, Sequence
from typing import Any

import dns.exception
import dns.ipv4
import dns.ipv6
import dns.name
import dns.rdata
import dns.rdataclass
import dns.rdatatype
import dns.reversename
import dns.rrset
import dns.update
import dns.zone

DEFAULT_TTL = 300


class PairedPlanError(dns.exception.DNSException):
    """A paired change plan could not be constructed or executed."""


class PreconditionFailed(PairedPlanError):
    """One or more observed-state prerequisites did not hold."""

    def __init__(self, failures: Sequence["PreconditionFailure"]):
        self.failures = list(failures)
        details = "; ".join(failure.description for failure in self.failures)
        super().__init__(f"DNS update prerequisites failed: {details}")


class ZoneRole(enum.StrEnum):
    """Which side of the paired change a step targets."""

    FORWARD = "forward"
    REVERSE = "reverse"


class OperationKind(enum.StrEnum):
    """The kind of a planned update operation."""

    ADD = "add"
    DELETE_RDATA = "delete_rdata"
    DELETE_RRSET = "delete_rrset"
    DELETE_NAME = "delete_name"


class StepState(enum.StrEnum):
    """Lifecycle state of a plan step during offline execution."""

    PENDING = "pending"
    COMPLETED = "completed"
    NEEDS_REVIEW = "needs_review"
    FAILED = "failed"
    COMPENSATED = "compensated"
    SKIPPED = "skipped"


class ConflictKind(enum.StrEnum):
    """Why a paired change needs attention."""

    PTR_OCCUPIED = "ptr_occupied"
    PTR_OWNED_BY_OTHER = "ptr_owned_by_other"
    PTR_MISSING = "ptr_missing"
    PTR_SHARED = "ptr_shared"


class ConflictSeverity(enum.StrEnum):
    """How strongly a conflict affects safe execution."""

    INFO = "info"
    WARNING = "warning"
    BLOCKER = "blocker"


@dataclasses.dataclass(frozen=True)
class DeviceTarget:
    """The desired forward state of one named device."""

    name: dns.name.Name
    """Absolute forward owner name of the device."""

    addresses: tuple[str, ...]
    """Desired A/AAAA addresses, in target order."""

    ttl: int | None = None
    """TTL for newly added records; falls back to the planner default."""

    @classmethod
    def create(
        cls,
        name: dns.name.Name | str,
        addresses: Sequence[str],
        *,
        forward_origin: dns.name.Name | str | None = None,
        ttl: int | None = None,
    ) -> "DeviceTarget":
        """Create a device target, resolving a relative *name* against
        *forward_origin*.
        """
        return cls(
            name=resolve_owner_name(name, forward_origin),
            addresses=tuple(addresses),
            ttl=ttl,
        )


@dataclasses.dataclass(frozen=True)
class Precondition:
    """An observed-state prerequisite embedded in an Update message."""

    name: dns.name.Name
    rdclass: dns.rdataclass.RdataClass
    rdtype: dns.rdatatype.RdataType
    kind: str
    rdata: dns.rdata.Rdata | None = None
    description: str = ""


@dataclasses.dataclass(frozen=True)
class PlannedOperation:
    """One concrete record operation carried by a plan step."""

    kind: OperationKind
    name: dns.name.Name
    rdtype: dns.rdatatype.RdataType
    ttl: int = 0
    rdata: dns.rdata.Rdata | None = None
    description: str = ""


@dataclasses.dataclass(frozen=True)
class PairedConflict:
    """A occupancy or pairing problem found while planning."""

    kind: ConflictKind
    severity: ConflictSeverity
    reverse_name: dns.name.Name
    reason: str
    address: str | None = None
    device: dns.name.Name | None = None
    other_ptr_targets: tuple[dns.name.Name, ...] = ()
    other_record_types: tuple[str, ...] = ()
    safe_action: str = ""


@dataclasses.dataclass(frozen=True)
class PreconditionFailure:
    """A single prerequisite that the current zone state did not satisfy."""

    description: str
    name: dns.name.Name | None = None
    rdtype: dns.rdatatype.RdataType | None = None


@dataclasses.dataclass(frozen=True)
class AppliedOperation:
    """An operation actually applied to an offline zone."""

    kind: OperationKind
    name: dns.name.Name
    rdtype: dns.rdatatype.RdataType
    rdata: dns.rdata.Rdata | None
    detail: str


@dataclasses.dataclass
class UpdateApplyResult:
    """Result of applying one :class:`dns.update.UpdateMessage` to a zone."""

    ok: bool
    zone_origin: dns.name.Name | None
    prerequisites_checked: int
    applied: list[AppliedOperation]
    failures: list[PreconditionFailure]
    changed: bool


@dataclasses.dataclass
class CompensationAction:
    """The inverse Update that restores one step's observed state."""

    role: ZoneRole
    origin: dns.name.Name
    update: dns.update.UpdateMessage
    operations: list[PlannedOperation]
    description: str


@dataclasses.dataclass
class PlanStep:
    """One zone's contribution to a paired plan."""

    id: str
    role: ZoneRole
    origin: dns.name.Name
    update: dns.update.UpdateMessage
    operations: list[PlannedOperation]
    preconditions: list[Precondition]
    compensation: CompensationAction | None
    description: str
    review_reasons: list[str] = dataclasses.field(default_factory=list)
    state: StepState = StepState.PENDING
    result: UpdateApplyResult | None = None

    @property
    def needs_review(self) -> bool:
        """True if the step carries occupancy notes or failed verification."""
        if self.review_reasons:
            return True
        if self.state == StepState.NEEDS_REVIEW or self.state == StepState.FAILED:
            return True
        if self.result is not None and not self.result.ok:
            return True
        return False


@dataclasses.dataclass
class ExecutionReport:
    """Outcome of running a :class:`PairedPlan` against in-memory zones."""

    completed: list[str]
    needs_review: list[str]
    compensated: list[str]
    failed: list[str]
    compensation_failures: list[str]
    ok: bool
    status: str
    message: str

    def summary(self) -> str:
        """Return a compact human-readable status summary."""
        lines = [self.message]
        if self.completed:
            lines.append("completed: " + ", ".join(self.completed))
        if self.needs_review:
            lines.append("needs review: " + ", ".join(self.needs_review))
        if self.compensated:
            lines.append("compensated: " + ", ".join(self.compensated))
        if self.failed:
            lines.append("failed: " + ", ".join(self.failed))
        if self.compensation_failures:
            lines.append(
                "compensation failed for: " + ", ".join(self.compensation_failures)
            )
        return "\n".join(lines)


@dataclasses.dataclass(frozen=True)
class RecordSnapshot:
    """Immutable normalized view of the current records in one zone."""

    origin: dns.name.Name | None
    rdclass: dns.rdataclass.RdataClass
    rdatas_by_key: Mapping[
        tuple[dns.name.Name, dns.rdatatype.RdataType], tuple[dns.rdata.Rdata, ...]
    ]
    ttl_by_key: Mapping[tuple[dns.name.Name, dns.rdatatype.RdataType], int]

    @classmethod
    def from_zone(cls, zone: dns.zone.Zone) -> "RecordSnapshot":
        """Snapshot all rdatas in a :class:`dns.zone.Zone`."""
        origin = zone.origin
        rdclass = zone.rdclass
        rdatas_by_key: dict[
            tuple[dns.name.Name, dns.rdatatype.RdataType], list[dns.rdata.Rdata]
        ] = {}
        ttl_by_key: dict[tuple[dns.name.Name, dns.rdatatype.RdataType], int] = {}
        for node_name, node in zone.nodes.items():
            owner = _owner_from_zone_key(node_name, origin)
            for rdataset in node.rdatasets:
                key = (owner, rdataset.rdtype)
                rdatas_by_key.setdefault(key, []).extend(list(rdataset))
                ttl_by_key.setdefault(key, rdataset.ttl)
        return cls(
            origin=origin,
            rdclass=rdclass,
            rdatas_by_key={key: tuple(value) for key, value in rdatas_by_key.items()},
            ttl_by_key=dict(ttl_by_key),
        )

    @classmethod
    def from_mapping(
        cls,
        data: Mapping[Any, Any],
        origin: dns.name.Name | str | None,
        rdclass: dns.rdataclass.RdataClass = dns.rdataclass.IN,
    ) -> "RecordSnapshot":
        """Build a snapshot from ``{owner: {"A": ["1.2.3.4", ...]}}``."""
        origin_name = as_absolute_name(origin) if origin is not None else None
        rdclass = dns.rdataclass.RdataClass.make(rdclass)
        rdatas_by_key: dict[
            tuple[dns.name.Name, dns.rdatatype.RdataType], tuple[dns.rdata.Rdata, ...]
        ] = {}
        ttl_by_key: dict[tuple[dns.name.Name, dns.rdatatype.RdataType], int] = {}
        for raw_owner, types in data.items():
            owner = resolve_owner_name(raw_owner, origin_name)
            if not isinstance(types, Mapping):
                raise PairedPlanError(
                    "current record mapping must map each owner to a mapping "
                    "of rdtype to rdata strings"
                )
            for raw_type, values in types.items():
                rdtype = dns.rdatatype.RdataType.make(raw_type)
                rdatas = tuple(
                    dns.rdata.from_text(rdclass, rdtype, str(value), origin_name)
                    for value in values
                )
                rdatas_by_key[(owner, rdtype)] = rdatas
                ttl_by_key[(owner, rdtype)] = DEFAULT_TTL
        return cls(
            origin=origin_name,
            rdclass=rdclass,
            rdatas_by_key=rdatas_by_key,
            ttl_by_key=ttl_by_key,
        )

    def rdatas(
        self, name: dns.name.Name | str, rdtype: dns.rdatatype.RdataType | str
    ) -> tuple[dns.rdata.Rdata, ...]:
        """Return the observed rdatas of *rdtype* at *name*."""
        owner = resolve_owner_name(name, self.origin)
        rdtype = dns.rdatatype.RdataType.make(rdtype)
        return self.rdatas_by_key.get((owner, rdtype), ())

    def ttl(
        self, name: dns.name.Name | str, rdtype: dns.rdatatype.RdataType | str
    ) -> int:
        """Return the observed TTL of the rdataset, or the default."""
        owner = resolve_owner_name(name, self.origin)
        rdtype = dns.rdatatype.RdataType.make(rdtype)
        return self.ttl_by_key.get((owner, rdtype), DEFAULT_TTL)

    def ptr_targets(self, name: dns.name.Name | str) -> tuple[dns.name.Name, ...]:
        """Return the absolute PTR target names at *name*."""
        targets: list[dns.name.Name] = []
        for rd in self.rdatas(name, dns.rdatatype.PTR):
            target = getattr(rd, "target", None)
            if target is None:
                continue
            if not target.is_absolute() and self.origin is not None:
                target = target.derelativize(self.origin)
            targets.append(target)
        return tuple(targets)

    def record_types_at(self, name: dns.name.Name | str) -> tuple[str, ...]:
        """Return ``"TYPE:count"`` labels for every rdataset at *name*."""
        owner = resolve_owner_name(name, self.origin)
        labels: list[str] = []
        for (key_name, rdtype), rdatas in self.rdatas_by_key.items():
            if key_name == owner:
                labels.append(f"{dns.rdatatype.to_text(rdtype)}:{len(rdatas)}")
        return tuple(sorted(labels))


@dataclasses.dataclass
class PairedPlan:
    """A complete offline paired forward/reverse change plan."""

    forward_origin: dns.name.Name
    reverse_origin: dns.name.Name
    devices: tuple[DeviceTarget, ...]
    steps: list[PlanStep]
    conflicts: list[PairedConflict]
    notes: list[str]
    plan_id: str = "paired-plan"
    report: ExecutionReport | None = dataclasses.field(default=None, init=False)

    @property
    def forward_step(self) -> PlanStep:
        """The forward-zone step."""
        for step in self.steps:
            if step.role == ZoneRole.FORWARD:
                return step
        raise PairedPlanError("plan has no forward step")

    @property
    def reverse_step(self) -> PlanStep:
        """The reverse-zone step (the common two-zone case)."""
        reverse_steps = [step for step in self.steps if step.role == ZoneRole.REVERSE]
        if len(reverse_steps) != 1:
            raise PairedPlanError(
                f"plan has {len(reverse_steps)} reverse steps; use reverse_steps"
            )
        return reverse_steps[0]

    @property
    def reverse_steps(self) -> list[PlanStep]:
        """All reverse-zone steps."""
        return [step for step in self.steps if step.role == ZoneRole.REVERSE]

    @property
    def forward_update(self) -> dns.update.UpdateMessage:
        """The DNS Update message for the forward zone."""
        return self.forward_step.update

    @property
    def reverse_update(self) -> dns.update.UpdateMessage:
        """The DNS Update message for the reverse zone."""
        return self.reverse_step.update

    @property
    def compensations(self) -> list[CompensationAction]:
        """Compensation actions in safe rollback order (later steps first)."""
        actions: list[CompensationAction] = []
        for step in reversed(self.steps):
            if step.compensation is not None:
                actions.append(step.compensation)
        return actions

    def execute(
        self,
        forward_zone: dns.zone.Zone | None = None,
        reverse_zone: dns.zone.Zone | None = None,
        *,
        zones: Mapping[str, dns.zone.Zone] | None = None,
        compensate: bool = True,
        verify: bool = True,
    ) -> ExecutionReport:
        """Apply the plan offline to in-memory zones.

        Steps run in plan order (forward first, then reverse).  Each Update is
        checked against its prerequisites before any mutation.  If a step fails
        and *compensate* is true, the inverse updates of already completed
        steps are applied in reverse order.  The returned
        :class:`ExecutionReport` lists completed steps, steps needing review,
        compensated steps and failures separately.
        """
        zone_for_step = self._zone_resolver(forward_zone, reverse_zone, zones)
        completed: list[PlanStep] = []
        completed_ids: list[str] = []
        review_ids: list[str] = []
        compensated_ids: list[str] = []
        failed_ids: list[str] = []
        compensation_failures: list[str] = []
        messages: list[str] = []

        for step in self.steps:
            zone = zone_for_step(step)
            if zone is None:
                raise PairedPlanError(
                    f"no target Zone supplied for step {step.id!r} "
                    f"(zone origin {step.origin})"
                )
            result = apply_update_to_zone(zone, step)
            step.result = result
            if not result.ok:
                step.state = StepState.FAILED
                failed_ids.append(step.id)
                messages.append(
                    f"step {step.id!r} rejected by its prerequisites; "
                    "no records were changed by that step"
                )
                if compensate:
                    for prior in reversed(completed):
                        action = prior.compensation
                        prior_zone = zone_for_step(prior)
                        if action is None or prior_zone is None:
                            compensation_failures.append(prior.id)
                            continue
                        comp_result = apply_update_to_zone(
                            prior_zone, action.update, check_preconditions=True
                        )
                        if comp_result.ok:
                            prior.state = StepState.COMPENSATED
                            compensated_ids.append(prior.id)
                        else:
                            prior.state = StepState.FAILED
                            compensation_failures.append(prior.id)
                            messages.append(
                                f"compensation for step {prior.id!r} failed; "
                                "apply its compensation Update manually"
                            )
                status = "failed" if failed_ids else "needs_review"
                report = ExecutionReport(
                    completed=completed_ids,
                    needs_review=[*review_ids, step.id],
                    compensated=compensated_ids,
                    failed=failed_ids,
                    compensation_failures=compensation_failures,
                    ok=False,
                    status=status,
                    message="; ".join(messages) or "plan execution failed",
                )
                self.report = report
                return report

            verification_problems = []
            if verify:
                verification_problems = _verify_step(step, zone)
            if verification_problems:
                step.state = StepState.NEEDS_REVIEW
                step.review_reasons.extend(verification_problems)
                review_ids.append(step.id)
            else:
                step.state = StepState.COMPLETED
            completed.append(step)
            completed_ids.append(step.id)
            if step.needs_review and step.id not in review_ids:
                review_ids.append(step.id)

        if compensation_failures or failed_ids:
            status = "failed"
            ok = False
        elif compensated_ids:
            status = "compensated"
            ok = False
        elif review_ids:
            status = "needs_review"
            ok = True
        else:
            status = "completed"
            ok = True
        message = _build_report_message(
            status, completed_ids, review_ids, compensated_ids, compensation_failures
        )
        report = ExecutionReport(
            completed=completed_ids,
            needs_review=review_ids,
            compensated=compensated_ids,
            failed=failed_ids,
            compensation_failures=compensation_failures,
            ok=ok,
            status=status,
            message=message,
        )
        self.report = report
        return report

    @staticmethod
    def _zone_resolver(forward_zone, reverse_zone, zones):
        override = dict(zones or {})

        def resolve(step: PlanStep) -> dns.zone.Zone | None:
            if step.id in override:
                return override[step.id]
            if step.role == ZoneRole.FORWARD:
                return forward_zone
            if step.role == ZoneRole.REVERSE:
                return reverse_zone
            return override.get(step.id)

        return resolve

    def describe(self) -> str:
        """Return a human-readable description of the plan."""
        lines: list[str] = [
            f"Paired change plan {self.plan_id}",
            f"Forward origin: {self.forward_origin.to_text()}",
            f"Reverse origin: {self.reverse_origin.to_text()}",
            "Target devices:",
        ]
        for device in self.devices:
            observed = ", ".join(device.addresses)
            lines.append(
                f"  - {device.name.to_text()} -> [{observed}] "
                f"(ttl {device.ttl or DEFAULT_TTL})"
            )
        for step in self.steps:
            lines.append("")
            lines.append(_describe_step(step))
        if self.conflicts:
            lines.append("")
            lines.append("Occupancy conflicts and reasons:")
            for conflict in self.conflicts:
                lines.append(
                    f"  - [{conflict.severity.value}/{conflict.kind.value}] "
                    f"{conflict.reverse_name.to_text()}: {conflict.reason}"
                )
                if conflict.safe_action:
                    lines.append(f"      safe action: {conflict.safe_action}")
        lines.append("")
        lines.append(_describe_commit_and_compensation(self))
        if self.report is not None:
            lines.append("")
            lines.append("Execution report:")
            lines.append(self.report.summary())
        return "\n".join(lines)

    def to_text(self) -> str:
        """Alias for :meth:`describe`."""
        return self.describe()

    def as_dict(self) -> dict[str, Any]:
        """Return a JSON-friendly structured representation of the plan."""
        return {
            "plan_id": self.plan_id,
            "forward_origin": self.forward_origin.to_text(),
            "reverse_origin": self.reverse_origin.to_text(),
            "devices": [
                {
                    "name": device.name.to_text(),
                    "addresses": list(device.addresses),
                    "ttl": device.ttl or DEFAULT_TTL,
                }
                for device in self.devices
            ],
            "steps": [
                {
                    "id": step.id,
                    "role": step.role.value,
                    "origin": step.origin.to_text(),
                    "state": step.state.value,
                    "description": step.description,
                    "preconditions": [
                        {
                            "name": pre.name.to_text(),
                            "rdclass": dns.rdataclass.to_text(pre.rdclass),
                            "rdtype": dns.rdatatype.to_text(pre.rdtype),
                            "kind": pre.kind,
                            "rdata": str(pre.rdata) if pre.rdata is not None else None,
                            "description": pre.description,
                        }
                        for pre in step.preconditions
                    ],
                    "operations": [
                        {
                            "kind": op.kind.value,
                            "name": op.name.to_text(),
                            "rdtype": dns.rdatatype.to_text(op.rdtype),
                            "ttl": op.ttl,
                            "rdata": str(op.rdata) if op.rdata is not None else None,
                            "description": op.description,
                        }
                        for op in step.operations
                    ],
                    "review_reasons": list(step.review_reasons),
                    "compensation": (
                        None
                        if step.compensation is None
                        else {
                            "description": step.compensation.description,
                            "operations": [
                                op.description for op in step.compensation.operations
                            ],
                        }
                    ),
                }
                for step in self.steps
            ],
            "conflicts": [
                {
                    "kind": conflict.kind.value,
                    "severity": conflict.severity.value,
                    "reverse_name": conflict.reverse_name.to_text(),
                    "reason": conflict.reason,
                    "address": conflict.address,
                    "device": conflict.device.to_text() if conflict.device else None,
                    "other_ptr_targets": [
                        name.to_text() for name in conflict.other_ptr_targets
                    ],
                    "other_record_types": list(conflict.other_record_types),
                    "safe_action": conflict.safe_action,
                }
                for conflict in self.conflicts
            ],
            "notes": list(self.notes),
            "report": (
                None
                if self.report is None
                else {
                    "status": self.report.status,
                    "ok": self.report.ok,
                    "completed": list(self.report.completed),
                    "needs_review": list(self.report.needs_review),
                    "compensated": list(self.report.compensated),
                    "failed": list(self.report.failed),
                    "message": self.report.message,
                }
            ),
        }

    def __str__(self) -> str:
        return self.describe()


class PairedChangePlanner:
    """Configurable planner for paired forward/reverse changes.

    Example::

        planner = PairedChangePlanner("example.", "0.0.10.in-addr.arpa.")
        plan = planner.plan(forward_zone, reverse_zone, {"web": ["10.0.0.11"]})
        report = plan.execute(forward_zone, reverse_zone)
    """

    def __init__(
        self,
        forward_origin: dns.name.Name | str,
        reverse_origin: dns.name.Name | str | None = None,
        *,
        ttl: int = DEFAULT_TTL,
        rdclass: dns.rdataclass.RdataClass | str = dns.rdataclass.IN,
    ):
        self.forward_origin = as_absolute_name(forward_origin)
        self.reverse_origin = (
            as_absolute_name(reverse_origin)
            if reverse_origin is not None
            else dns.reversename.ipv4_reverse_domain
        )
        self.ttl = ttl
        self.rdclass = dns.rdataclass.RdataClass.make(rdclass)

    def plan(
        self,
        current_forward: Any,
        current_reverse: Any,
        target: Any,
    ) -> PairedPlan:
        """Build a :class:`PairedPlan` from current records and target state."""
        return plan_paired_changes(
            current_forward,
            current_reverse,
            target,
            self.forward_origin,
            self.reverse_origin,
            ttl=self.ttl,
            rdclass=self.rdclass,
        )


def as_absolute_name(value: dns.name.Name | str) -> dns.name.Name:
    """Return *value* as an absolute DNS name."""
    if isinstance(value, dns.name.Name):
        name = value
    else:
        name = dns.name.from_text(str(value))
    if not name.is_absolute():
        name = name.concatenate(dns.name.root)
    return name


def resolve_owner_name(
    value: dns.name.Name | str,
    origin: dns.name.Name | str | None = None,
) -> dns.name.Name:
    """Resolve an owner name, treating a bare label string as relative to
    *origin* while honoring a trailing dot / absolute Name.
    """
    if isinstance(value, dns.name.Name):
        name = value
    else:
        name = dns.name.from_text(str(value), None)
    if not name.is_absolute():
        if origin is None:
            name = name.concatenate(dns.name.root)
        else:
            name = name.derelativize(as_absolute_name(origin))
    return name


def _owner_from_zone_key(
    node_name: dns.name.Name, origin: dns.name.Name | None
) -> dns.name.Name:
    if node_name.is_absolute():
        return node_name
    if origin is None:
        return node_name.concatenate(dns.name.root)
    return node_name.derelativize(origin)


def _address_info(
    address: str,
) -> tuple[int, str, dns.rdatatype.RdataType, dns.rdata.Rdata]:
    """Validate an address and return ``(family, canonical, rdtype, rdata)``."""
    try:
        packed6 = dns.ipv6.inet_aton(address)
        if dns.ipv6.is_mapped(packed6):
            canonical4 = dns.ipv4.inet_ntoa(packed6[12:])
            rdtype = dns.rdatatype.A
            rdata = dns.rdata.from_text(dns.rdataclass.IN, rdtype, canonical4)
            return 4, canonical4, rdtype, rdata
        canonical6 = dns.ipv6.inet_ntoa(packed6)
        rdtype = dns.rdatatype.AAAA
        rdata = dns.rdata.from_text(dns.rdataclass.IN, rdtype, canonical6)
        return 6, canonical6, rdtype, rdata
    except Exception:
        try:
            canonical4 = dns.ipv4.inet_ntoa(dns.ipv4.inet_aton(address))
        except Exception as exc:
            raise PairedPlanError(f"invalid IP address: {address!r}") from exc
        rdtype = dns.rdatatype.A
        rdata = dns.rdata.from_text(dns.rdataclass.IN, rdtype, canonical4)
        return 4, canonical4, rdtype, rdata


def reverse_name_for_address(
    address: str,
    reverse_origin: dns.name.Name | str | None = None,
) -> dns.name.Name:
    """Return the PTR owner name for *address* within *reverse_origin*.

    With no origin the standard ``in-addr.arpa.`` / ``ip6.arpa.`` name is
    returned.  A delegated reverse zone apex (for example
    ``0.0.10.in-addr.arpa.``) is used as-is when the canonical reverse name
    is a subdomain of it; otherwise the origin is treated as a replacement
    suffix for the reversed address labels.
    """
    family, canonical, _, _ = _address_info(address)
    standard = dns.reversename.from_address(canonical)
    if reverse_origin is None:
        return standard
    origin_name = as_absolute_name(reverse_origin)
    if standard.is_subdomain(origin_name):
        return standard
    standard_suffix = (
        dns.reversename.ipv4_reverse_domain
        if family == 4
        else dns.reversename.ipv6_reverse_domain
    )
    prefix = standard.relativize(standard_suffix)
    return prefix.concatenate(origin_name)


def _coerce_snapshot(
    value: Any,
    origin: dns.name.Name | str | None,
    rdclass: dns.rdataclass.RdataClass,
    what: str,
) -> RecordSnapshot:
    if value is None:
        return RecordSnapshot(
            origin=as_absolute_name(origin) if origin is not None else None,
            rdclass=rdclass,
            rdatas_by_key={},
            ttl_by_key={},
        )
    if isinstance(value, RecordSnapshot):
        return value
    if isinstance(value, dns.zone.Zone):
        return RecordSnapshot.from_zone(value)
    if isinstance(value, Mapping):
        return RecordSnapshot.from_mapping(value, origin, rdclass)
    raise PairedPlanError(
        f"{what} must be a dns.zone.Zone, RecordSnapshot, or mapping, "
        f"got {type(value).__name__}"
    )


def _coerce_target(
    target: Any,
    forward_origin: dns.name.Name,
    default_ttl: int,
    rdclass: dns.rdataclass.RdataClass,
) -> tuple[DeviceTarget, ...]:
    devices: list[DeviceTarget] = []
    if isinstance(target, DeviceTarget):
        target = [target]
    if isinstance(target, dns.zone.Zone) or isinstance(target, RecordSnapshot):
        snapshot = (
            RecordSnapshot.from_zone(target)
            if isinstance(target, dns.zone.Zone)
            else target
        )
        owners: set[dns.name.Name] = set()
        for owner, rdtype in snapshot.rdatas_by_key:
            if rdtype in (dns.rdatatype.A, dns.rdatatype.AAAA):
                owners.add(owner)
        for owner in sorted(owners, key=lambda n: n.to_text()):
            addresses: list[str] = []
            ttls: list[int] = []
            for rdtype in (dns.rdatatype.A, dns.rdatatype.AAAA):
                for rd in snapshot.rdatas(owner, rdtype):
                    addresses.append(str(rd))
                    ttls.append(snapshot.ttl(owner, rdtype))
            devices.append(
                DeviceTarget(
                    name=owner,
                    addresses=tuple(addresses),
                    ttl=min(ttls) if ttls else default_ttl,
                )
            )
        return tuple(devices)
    if isinstance(target, Mapping):
        for raw_name, value in target.items():
            if isinstance(value, DeviceTarget):
                devices.append(value)
                continue
            if isinstance(value, (str, bytes)) or not isinstance(value, Sequence):
                raise PairedPlanError(
                    "target mapping values must be sequences of IP addresses"
                )
            addresses = tuple(str(item) for item in value)
            devices.append(
                DeviceTarget.create(
                    raw_name,
                    addresses,
                    forward_origin=forward_origin,
                )
            )
        return tuple(devices)
    if isinstance(target, Sequence) and not isinstance(target, (str, bytes)):
        for item in target:
            if isinstance(item, DeviceTarget):
                devices.append(item)
            elif isinstance(item, Mapping):
                devices.extend(
                    _coerce_target(item, forward_origin, default_ttl, rdclass)
                )
            else:
                raise PairedPlanError(
                    "target sequence items must be DeviceTarget or mappings"
                )
        return tuple(devices)
    raise PairedPlanError(
        "target must be a mapping of device names to addresses, a sequence "
        "of DeviceTarget, a Zone, or a RecordSnapshot"
    )


def _rdata_sort_key(rd: dns.rdata.Rdata) -> str:
    return rd.to_text()


def plan_paired_changes(
    current_forward: Any = None,
    current_reverse: Any = None,
    target: Any = None,
    forward_origin: dns.name.Name | str | None = None,
    reverse_origin: dns.name.Name | str | None = None,
    *,
    ttl: int = DEFAULT_TTL,
    rdclass: dns.rdataclass.RdataClass | str = dns.rdataclass.IN,
    forward_zone: Any = None,
    reverse_zone: Any = None,
) -> PairedPlan:
    """Plan offline paired forward/reverse changes.

    :param current_forward: Current forward records, as a
        :class:`dns.zone.Zone`, :class:`RecordSnapshot`, or mapping of
        ``{owner: {"A": [...], "AAAA": [...]}}``.
    :param current_reverse: Current reverse records, in the same forms.
    :param target: Desired state as ``{device_name: [ip, ...]}``, a sequence
        of :class:`DeviceTarget`, or a forward :class:`dns.zone.Zone` /
        :class:`RecordSnapshot` whose A/AAAA records define the target.
    :param forward_origin: Absolute origin of the forward zone.
    :param reverse_origin: Origin of the reverse zone (a delegated apex such
        as ``0.0.10.in-addr.arpa.`` is supported).
    :param ttl: Default TTL for newly created records.
    :param rdclass: DNS class (defaults to IN).
    :param forward_zone: Alias for *current_forward*.
    :param reverse_zone: Alias for *current_reverse*.
    :rtype: PairedPlan
    """
    if current_forward is None:
        current_forward = forward_zone
    if current_reverse is None:
        current_reverse = reverse_zone
    if target is None:
        raise PairedPlanError("target state is required")
    rdclass = dns.rdataclass.RdataClass.make(rdclass)
    if forward_origin is None:
        if isinstance(current_forward, dns.zone.Zone) and current_forward.origin:
            forward_origin = current_forward.origin
        else:
            raise PairedPlanError("forward_origin is required")
    if reverse_origin is None:
        if isinstance(current_reverse, dns.zone.Zone) and current_reverse.origin:
            reverse_origin = current_reverse.origin
        else:
            reverse_origin = dns.reversename.ipv4_reverse_domain
    fwd_origin = as_absolute_name(forward_origin)
    rev_origin = as_absolute_name(reverse_origin)
    fwd_snapshot = _coerce_snapshot(
        current_forward, fwd_origin, rdclass, "current forward records"
    )
    rev_snapshot = _coerce_snapshot(
        current_reverse, rev_origin, rdclass, "current reverse records"
    )
    devices = _coerce_target(target, fwd_origin, ttl, rdclass)
    if not devices:
        raise PairedPlanError("target state contains no devices")

    fwd_update = dns.update.Update(fwd_origin, rdclass=rdclass)
    rev_update = dns.update.Update(rev_origin, rdclass=rdclass)
    fwd_ops: list[PlannedOperation] = []
    rev_ops: list[PlannedOperation] = []
    fwd_preconditions: list[Precondition] = []
    rev_preconditions: list[Precondition] = []
    fwd_comp_ops: list[PlannedOperation] = []
    rev_comp_ops: list[PlannedOperation] = []
    fwd_comp_update = dns.update.Update(fwd_origin, rdclass=rdclass)
    rev_comp_update = dns.update.Update(rev_origin, rdclass=rdclass)
    conflicts: list[PairedConflict] = []
    notes: list[str] = []

    for device in devices:
        dname = device.name
        device_ttl = device.ttl if device.ttl is not None else ttl
        target_infos = [_address_info(address) for address in device.addresses]
        target_by_type: dict[dns.rdatatype.RdataType, set[dns.rdata.Rdata]] = {
            dns.rdatatype.A: set(),
            dns.rdatatype.AAAA: set(),
        }
        for _family, _canonical, rdtype, rdata in target_infos:
            target_by_type.setdefault(rdtype, set()).add(rdata)

        for rdtype in (dns.rdatatype.A, dns.rdatatype.AAAA):
            current_rdatas = set(fwd_snapshot.rdatas(dname, rdtype))
            wanted_rdatas = target_by_type.get(rdtype, set())
            added = sorted(wanted_rdatas - current_rdatas, key=_rdata_sort_key)
            removed = sorted(current_rdatas - wanted_rdatas, key=_rdata_sort_key)

            for rd in removed:
                addr_text = str(rd)
                observed_ttl = fwd_snapshot.ttl(dname, rdtype)
                pre = Precondition(
                    name=dname,
                    rdclass=rdclass,
                    rdtype=rdtype,
                    kind="rdata_exists",
                    rdata=rd,
                    description=(
                        f"observed {dname.to_text()} {rdtype.name} {addr_text} "
                        "must still exist (exact RR prerequisite)"
                    ),
                )
                fwd_preconditions.append(pre)
                fwd_update.present(dname, rdtype, addr_text)
                op = PlannedOperation(
                    kind=OperationKind.DELETE_RDATA,
                    name=dname,
                    rdtype=rdtype,
                    ttl=0,
                    rdata=rd,
                    description=(
                        f"delete exact {rdtype.name} {addr_text} at "
                        f"{dname.to_text()} (address moved away)"
                    ),
                )
                fwd_ops.append(op)
                fwd_update.delete(dname, rdtype, addr_text)
                comp_op = PlannedOperation(
                    kind=OperationKind.ADD,
                    name=dname,
                    rdtype=rdtype,
                    ttl=observed_ttl,
                    rdata=rd,
                    description=(
                        f"restore observed {rdtype.name} {addr_text} at "
                        f"{dname.to_text()} with TTL {observed_ttl}"
                    ),
                )
                fwd_comp_ops.append(comp_op)
                fwd_comp_update.add(dname, observed_ttl, rd)

            for rd in added:
                addr_text = str(rd)
                op = PlannedOperation(
                    kind=OperationKind.ADD,
                    name=dname,
                    rdtype=rdtype,
                    ttl=device_ttl,
                    rdata=rd,
                    description=(
                        f"add {dname.to_text()} {device_ttl} IN "
                        f"{rdtype.name} {addr_text}"
                    ),
                )
                fwd_ops.append(op)
                fwd_update.add(dname, device_ttl, rd)
                comp_op = PlannedOperation(
                    kind=OperationKind.DELETE_RDATA,
                    name=dname,
                    rdtype=rdtype,
                    ttl=0,
                    rdata=rd,
                    description=(
                        f"compensate forward add by deleting exact "
                        f"{rdtype.name} {addr_text}"
                    ),
                )
                fwd_comp_ops.append(comp_op)
                fwd_comp_update.present(dname, rdtype, addr_text)
                fwd_comp_update.delete(dname, rdtype, addr_text)

        # Reverse pairing for every address involved with this device.
        all_address_infos = list(target_infos)
        for rdtype in (dns.rdatatype.A, dns.rdatatype.AAAA):
            for rd in sorted(fwd_snapshot.rdatas(dname, rdtype), key=_rdata_sort_key):
                if not any(info[3] == rd for info in target_infos):
                    family, canonical, _rt, _r = _address_info(str(rd))
                    all_address_infos.append((family, canonical, rdtype, rd))

        seen_reverse_names: set[dns.name.Name] = set()
        for _family, address, _rdtype, _fwd_rd in all_address_infos:
            rname = reverse_name_for_address(address, rev_origin)
            if rname in seen_reverse_names:
                continue
            seen_reverse_names.add(rname)
            is_target_address = any(info[1] == address for info in target_infos)
            existing_ptr_rds = rev_snapshot.rdatas(rname, dns.rdatatype.PTR)
            existing_targets = rev_snapshot.ptr_targets(rname)
            other_targets = tuple(
                target for target in existing_targets if target != dname
            )
            other_types = rev_snapshot.record_types_at(rname)
            our_ptr_rd = next(
                (
                    ptr_rd
                    for ptr_rd in existing_ptr_rds
                    if _ptr_target_equal(
                        getattr(ptr_rd, "target", None), dname, rev_snapshot.origin
                    )
                ),
                None,
            )

            if is_target_address:
                if our_ptr_rd is not None:
                    notes.append(
                        f"PTR for {address} ({rname.to_text()}) already "
                        f"points to {dname.to_text()}"
                    )
                    if other_targets:
                        conflicts.append(
                            _occupancy_conflict(
                                kind=ConflictKind.PTR_SHARED,
                                severity=ConflictSeverity.INFO,
                                rname=rname,
                                address=address,
                                device=dname,
                                other_targets=other_targets,
                                other_types=other_types,
                                action="keep all existing PTRs; no change",
                            )
                        )
                    continue
                ptr_rdata = dns.rdata.from_text(
                    rdclass, dns.rdatatype.PTR, dname.to_text(), rev_origin
                )
                ptr_ttl = rev_snapshot.ttl(rname, dns.rdatatype.PTR) or ttl
                op = PlannedOperation(
                    kind=OperationKind.ADD,
                    name=rname,
                    rdtype=dns.rdatatype.PTR,
                    ttl=ptr_ttl,
                    rdata=ptr_rdata,
                    description=(
                        f"add {rname.to_text()} {ptr_ttl} IN PTR " f"{dname.to_text()}"
                    ),
                )
                rev_ops.append(op)
                rev_update.add(rname, ptr_ttl, ptr_rdata)
                comp_op = PlannedOperation(
                    kind=OperationKind.DELETE_RDATA,
                    name=rname,
                    rdtype=dns.rdatatype.PTR,
                    ttl=0,
                    rdata=ptr_rdata,
                    description=(
                        f"compensate PTR add by deleting exact PTR "
                        f"{dname.to_text()} at {rname.to_text()}"
                    ),
                )
                rev_comp_ops.append(comp_op)
                rev_comp_update.present(rname, dns.rdatatype.PTR, dname.to_text())
                rev_comp_update.delete(rname, dns.rdatatype.PTR, dname.to_text())
                if other_targets:
                    conflicts.append(
                        _occupancy_conflict(
                            kind=ConflictKind.PTR_SHARED,
                            severity=ConflictSeverity.WARNING,
                            rname=rname,
                            address=address,
                            device=dname,
                            other_targets=other_targets,
                            other_types=other_types,
                            action=(
                                "add the missing PTR for this device only; "
                                "existing PTRs for other names are preserved"
                            ),
                        )
                    )
                continue

            # The address is present in the observed forward state but absent
            # from the target: the address is being moved away.
            if our_ptr_rd is not None:
                pre = Precondition(
                    name=rname,
                    rdclass=rdclass,
                    rdtype=dns.rdatatype.PTR,
                    kind="rdata_exists",
                    rdata=our_ptr_rd,
                    description=(
                        f"observed {rname.to_text()} IN PTR "
                        f"{dname.to_text()} must still exist (exact RR "
                        "prerequisite)"
                    ),
                )
                rev_preconditions.append(pre)
                rev_update.present(rname, dns.rdatatype.PTR, dname.to_text())
                op = PlannedOperation(
                    kind=OperationKind.DELETE_RDATA,
                    name=rname,
                    rdtype=dns.rdatatype.PTR,
                    ttl=0,
                    rdata=our_ptr_rd,
                    description=(
                        f"delete only the PTR {dname.to_text()} at "
                        f"{rname.to_text()}; never delete the whole PTR "
                        "RRset"
                    ),
                )
                rev_ops.append(op)
                rev_update.delete(rname, dns.rdatatype.PTR, dname.to_text())
                observed_ptr_ttl = rev_snapshot.ttl(rname, dns.rdatatype.PTR)
                comp_op = PlannedOperation(
                    kind=OperationKind.ADD,
                    name=rname,
                    rdtype=dns.rdatatype.PTR,
                    ttl=observed_ptr_ttl,
                    rdata=our_ptr_rd,
                    description=(
                        f"restore observed PTR {dname.to_text()} at "
                        f"{rname.to_text()} with TTL {observed_ptr_ttl}"
                    ),
                )
                rev_comp_ops.append(comp_op)
                rev_comp_update.add(rname, observed_ptr_ttl, our_ptr_rd)
                non_ptr_types = tuple(
                    label for label in other_types if not label.startswith("PTR:")
                )
                if other_targets or non_ptr_types:
                    conflicts.append(
                        _occupancy_conflict(
                            kind=ConflictKind.PTR_OCCUPIED,
                            severity=ConflictSeverity.WARNING,
                            rname=rname,
                            address=address,
                            device=dname,
                            other_targets=other_targets,
                            other_types=other_types,
                            action=(
                                "the plan deletes only the exact PTR for "
                                f"{dname.to_text()}; the remaining PTR(s) "
                                "and any other records at the reverse name "
                                "are left untouched and must be reviewed"
                            ),
                        )
                    )
                continue

            if other_targets:
                conflicts.append(
                    _occupancy_conflict(
                        kind=ConflictKind.PTR_OWNED_BY_OTHER,
                        severity=ConflictSeverity.BLOCKER,
                        rname=rname,
                        address=address,
                        device=dname,
                        other_targets=other_targets,
                        other_types=other_types,
                        action=(
                            "no PTR is deleted for this address because the "
                            "reverse name is occupied by PTR(s) for other "
                            "device(s); investigate the reassignment and "
                            "re-plan from fresh state"
                        ),
                    )
                )
                continue

            conflicts.append(
                PairedConflict(
                    kind=ConflictKind.PTR_MISSING,
                    severity=ConflictSeverity.INFO,
                    reverse_name=rname,
                    reason=(
                        f"address {address} ({rname.to_text()}) has no PTR "
                        f"for {dname.to_text()} in the observed reverse "
                        "zone; there is nothing to remove"
                    ),
                    address=address,
                    device=dname,
                    other_record_types=other_types,
                    safe_action="no reverse deletion needed",
                )
            )

    fwd_description = (
        f"Forward zone {fwd_origin.to_text()}: reconcile A/AAAA records of "
        f"{len(devices)} device(s) with the target state using exact-RR "
        "deletes and adds"
    )
    rev_description = (
        f"Reverse zone {rev_origin.to_text()}: reconcile PTR records for "
        "the paired addresses; deletions are exact PTR RRs guarded by "
        "observed-state prerequisites"
    )
    fwd_compensation = (
        CompensationAction(
            role=ZoneRole.FORWARD,
            origin=fwd_origin,
            update=fwd_comp_update,
            operations=fwd_comp_ops,
            description=(
                "Inverse of the forward step: re-add records removed by the "
                "plan with their observed TTL and delete records newly added by "
                "the plan"
            ),
        )
        if fwd_comp_ops
        else None
    )
    rev_compensation = (
        CompensationAction(
            role=ZoneRole.REVERSE,
            origin=rev_origin,
            update=rev_comp_update,
            operations=rev_comp_ops,
            description=(
                "Inverse of the reverse step: restore removed PTR RRs and "
                "remove PTR RRs added by the plan"
            ),
        )
        if rev_comp_ops
        else None
    )

    fwd_step = PlanStep(
        id="forward",
        role=ZoneRole.FORWARD,
        origin=fwd_origin,
        update=fwd_update,
        operations=fwd_ops,
        preconditions=fwd_preconditions,
        compensation=fwd_compensation,
        description=fwd_description,
        review_reasons=[],
    )
    rev_step = PlanStep(
        id="reverse",
        role=ZoneRole.REVERSE,
        origin=rev_origin,
        update=rev_update,
        operations=rev_ops,
        preconditions=rev_preconditions,
        compensation=rev_compensation,
        description=rev_description,
        review_reasons=[
            conflict.reason
            for conflict in conflicts
            if conflict.severity
            in (
                ConflictSeverity.WARNING,
                ConflictSeverity.BLOCKER,
            )
        ],
    )
    plan = PairedPlan(
        forward_origin=fwd_origin,
        reverse_origin=rev_origin,
        devices=devices,
        steps=[fwd_step, rev_step],
        conflicts=conflicts,
        notes=notes,
    )
    return plan


def _ptr_target_equal(
    target: dns.name.Name | None,
    device: dns.name.Name,
    origin: dns.name.Name | None,
) -> bool:
    if target is None:
        return False
    if not target.is_absolute() and origin is not None:
        target = target.derelativize(origin)
    return target == device


def _occupancy_conflict(
    *,
    kind: ConflictKind,
    severity: ConflictSeverity,
    rname: dns.name.Name,
    address: str,
    device: dns.name.Name,
    other_targets: tuple[dns.name.Name, ...],
    other_types: tuple[str, ...],
    action: str,
) -> PairedConflict:
    other_text = ", ".join(target.to_text() for target in other_targets) or "-"
    types_text = ", ".join(other_types) or "-"
    reason = (
        f"PTR name {rname.to_text()} for {address} is occupied by other "
        f"records: other PTR target(s)=[{other_text}]; "
        f"all record types at name=[{types_text}]; managed device="
        f"{device.to_text()}"
    )
    return PairedConflict(
        kind=kind,
        severity=severity,
        reverse_name=rname,
        reason=reason,
        address=address,
        device=device,
        other_ptr_targets=other_targets,
        other_record_types=other_types,
        safe_action=action,
    )


def _describe_step(step: PlanStep) -> str:
    lines = [f"Step {step.id} [{step.role.value}] zone {step.origin.to_text()}"]
    lines.append(f"  purpose: {step.description}")
    if step.preconditions:
        lines.append("  observed-state preconditions:")
        for pre in step.preconditions:
            lines.append(f"    - REQUIRE {pre.description}")
    else:
        lines.append(
            "  observed-state preconditions: (none beyond the "
            "snapshot used to build this plan)"
        )
    if step.operations:
        lines.append("  changes:")
        for op in step.operations:
            lines.append(f"    - {op.description}")
    else:
        lines.append("  changes: (no operations for this zone)")
    if step.compensation is not None:
        lines.append("  safe compensation (inverse update):")
        for op in step.compensation.operations:
            lines.append(f"    - COMPENSATE {op.description}")
    if step.review_reasons:
        lines.append("  review notes:")
        for reason in step.review_reasons:
            lines.append(f"    - REVIEW {reason}")
    return "\n".join(lines)


def _describe_commit_and_compensation(plan: PairedPlan) -> str:
    lines = [
        "Commit strategy and compensation:",
        "  The forward and reverse zones are distinct DNS zones; each "
        "Update message has one ZONE section, so the two changes cannot be "
        "committed atomically by DNS.",
        "  Execute the forward step first and the reverse step second, "
        "checking each report.",
        "  If the reverse step fails its observed-state prerequisites, apply "
        "the forward compensation Update to restore the forward zone to the "
        "snapshot state, then re-plan from fresh records.",
        "  The embedded Update objects can also be sent with dns.query / "
        "dns.asyncquery; the prerequisite sections travel with them.",
    ]
    for action in plan.compensations:
        lines.append(
            f"  compensation for {action.role.value} zone "
            f"{action.origin.to_text()}: {len(action.operations)} inverse "
            "operation(s) in its Update message"
        )
    return "\n".join(lines)


def _build_report_message(
    status: str,
    completed: list[str],
    review: list[str],
    compensated: list[str],
    compensation_failures: list[str],
) -> str:
    if status == "completed":
        return (
            f"all {len(completed)} step(s) applied and verified; "
            "plan reached target state"
        )
    parts = [f"execution status: {status}"]
    if completed:
        parts.append(f"completed steps: {', '.join(completed)}")
    if review:
        parts.append(f"steps needing review: {', '.join(review)}")
    if compensated:
        parts.append(f"compensated steps: {', '.join(compensated)}")
    if compensation_failures:
        parts.append(
            "manual compensation required for: " + ", ".join(compensation_failures)
        )
    return "; ".join(parts)


# ---------------------------------------------------------------------------
# Offline Update -> Zone execution
# ---------------------------------------------------------------------------


def _update_owner_name(rrset: dns.rrset.RRset, zone: dns.zone.Zone) -> dns.name.Name:
    name = rrset.name
    if name.is_absolute():
        return name
    origin = zone.origin
    if origin is not None:
        return name.derelativize(origin)
    return name.concatenate(dns.name.root)


def evaluate_preconditions(
    zone: dns.zone.Zone, update: dns.update.UpdateMessage
) -> list[PreconditionFailure]:
    """Evaluate an Update's PREREQ section against an offline zone."""
    failures: list[PreconditionFailure] = []
    for rrset in update.prerequisite:
        owner = _update_owner_name(rrset, zone)
        if rrset.rdclass == dns.rdataclass.NONE:
            if rrset.rdtype == dns.rdatatype.ANY:
                node = zone.get_node(owner)
                if node is not None and len(node) > 0:
                    failures.append(
                        PreconditionFailure(
                            description=(
                                f"prerequisite requires {owner.to_text()} "
                                "to be absent but the name exists"
                            ),
                            name=owner,
                        )
                    )
            else:
                rdataset = zone.get_rdataset(owner, rrset.rdtype)
                if rdataset is not None and len(rdataset) > 0:
                    failures.append(
                        PreconditionFailure(
                            description=(
                                f"prerequisite requires "
                                f"{owner.to_text()} {rrset.rdtype.name} "
                                "to be absent but the RRset exists"
                            ),
                            name=owner,
                            rdtype=rrset.rdtype,
                        )
                    )
            continue
        if rrset.rdclass == dns.rdataclass.ANY:
            if rrset.rdtype == dns.rdatatype.ANY:
                if zone.get_node(owner) is None:
                    failures.append(
                        PreconditionFailure(
                            description=(
                                f"prerequisite requires {owner.to_text()} "
                                "to exist but the name is missing"
                            ),
                            name=owner,
                        )
                    )
            else:
                rdataset = zone.get_rdataset(owner, rrset.rdtype)
                if rdataset is None or len(rdataset) == 0:
                    failures.append(
                        PreconditionFailure(
                            description=(
                                f"prerequisite requires "
                                f"{owner.to_text()} {rrset.rdtype.name} "
                                "to exist but the RRset is missing"
                            ),
                            name=owner,
                            rdtype=rrset.rdtype,
                        )
                    )
            continue
        for required in rrset:
            rdataset = zone.get_rdataset(owner, rrset.rdtype, rrset.covers)
            if rdataset is None or not any(
                existing == required for existing in rdataset
            ):
                failures.append(
                    PreconditionFailure(
                        description=(
                            f"prerequisite requires {owner.to_text()} "
                            f"{rrset.rdtype.name} {required.to_text()} "
                            "to exist but it was not found in the zone"
                        ),
                        name=owner,
                        rdtype=rrset.rdtype,
                    )
                )
    return failures


def apply_update_to_zone(
    zone: dns.zone.Zone,
    update: dns.update.UpdateMessage | PlanStep,
    *,
    check_preconditions: bool = True,
    raise_on_failure: bool = False,
) -> UpdateApplyResult:
    """Apply a Dynamic Update message to an in-memory :class:`dns.zone.Zone`.

    Prerequisites are evaluated first; if any fail and *check_preconditions*
    is true, no update-section operation is applied.  The interpretation of
    update-section RRsets follows RFC 2136:

    * ``deleting=ANY`` with TYPE=ANY deletes the whole owner name;
    * ``deleting=ANY`` with a concrete type deletes that whole RRset;
    * ``deleting=NONE`` with rdata deletes exactly those RRs;
    * RRsets without a deleting marker add their rdata.

    Passing a :class:`PlanStep` uses its embedded Update.  When
    *raise_on_failure* is true, :class:`PreconditionFailed` is raised instead
    of returning a failed :class:`UpdateApplyResult`.
    """
    if isinstance(update, PlanStep):
        update = update.update
    failures = evaluate_preconditions(zone, update) if check_preconditions else []
    if failures:
        result = UpdateApplyResult(
            ok=False,
            zone_origin=zone.origin,
            prerequisites_checked=len(update.prerequisite),
            applied=[],
            failures=failures,
            changed=False,
        )
        if raise_on_failure:
            raise PreconditionFailed(failures)
        return result

    applied: list[AppliedOperation] = []
    changed = False
    for rrset in update.update:
        owner = _update_owner_name(rrset, zone)
        deleting = rrset.deleting
        if deleting is not None and deleting == dns.rdataclass.ANY:
            if rrset.rdtype == dns.rdatatype.ANY:
                zone.delete_node(owner)
                applied.append(
                    AppliedOperation(
                        OperationKind.DELETE_NAME,
                        owner,
                        dns.rdatatype.ANY,
                        None,
                        f"deleted name {owner.to_text()}",
                    )
                )
            else:
                zone.delete_rdataset(owner, rrset.rdtype, rrset.covers)
                applied.append(
                    AppliedOperation(
                        OperationKind.DELETE_RRSET,
                        owner,
                        rrset.rdtype,
                        None,
                        f"deleted {owner.to_text()} {rrset.rdtype.name} RRset",
                    )
                )
            changed = True
            continue
        if deleting is not None and deleting == dns.rdataclass.NONE:
            rdataset = zone.get_rdataset(owner, rrset.rdtype, rrset.covers)
            for rd in rrset:
                if rdataset is not None and any(
                    existing == rd for existing in rdataset
                ):
                    rdataset.discard(rd)
                    applied.append(
                        AppliedOperation(
                            OperationKind.DELETE_RDATA,
                            owner,
                            rrset.rdtype,
                            rd,
                            f"deleted exact {rrset.rdtype.name} "
                            f"{rd.to_text()} at {owner.to_text()}",
                        )
                    )
                    changed = True
                else:
                    applied.append(
                        AppliedOperation(
                            OperationKind.DELETE_RDATA,
                            owner,
                            rrset.rdtype,
                            rd,
                            f"no matching {rrset.rdtype.name} "
                            f"{rd.to_text()} at {owner.to_text()}",
                        )
                    )
            if rdataset is not None and len(rdataset) == 0:
                zone.delete_rdataset(owner, rrset.rdtype, rrset.covers)
            continue
        # Addition
        rdataset = zone.get_rdataset(owner, rrset.rdtype, rrset.covers, create=True)
        for rd in rrset:
            rdataset.add(rd, rrset.ttl if rrset.ttl > 0 else None)
            applied.append(
                AppliedOperation(
                    OperationKind.ADD,
                    owner,
                    rrset.rdtype,
                    rd,
                    f"added {rrset.rdtype.name} {rd.to_text()} at "
                    f"{owner.to_text()}",
                )
            )
            changed = True
    return UpdateApplyResult(
        ok=True,
        zone_origin=zone.origin,
        prerequisites_checked=len(update.prerequisite),
        applied=applied,
        failures=[],
        changed=changed,
    )


def execute_plan(
    plan: PairedPlan,
    forward_zone: dns.zone.Zone | None = None,
    reverse_zone: dns.zone.Zone | None = None,
    *,
    zones: Mapping[str, dns.zone.Zone] | None = None,
    compensate: bool = True,
    verify: bool = True,
) -> ExecutionReport:
    """Convenience wrapper for :meth:`PairedPlan.execute`."""
    return plan.execute(
        forward_zone,
        reverse_zone,
        zones=zones,
        compensate=compensate,
        verify=verify,
    )


def _verify_step(step: PlanStep, zone: dns.zone.Zone) -> list[str]:
    problems: list[str] = []
    for op in step.operations:
        owner = op.name
        if op.kind == OperationKind.ADD and op.rdata is not None:
            rdataset = zone.get_rdataset(owner, op.rdtype)
            if rdataset is None or not any(
                existing == op.rdata for existing in rdataset
            ):
                problems.append(f"verification failed: expected added {op.description}")
        elif op.kind == OperationKind.DELETE_RDATA and op.rdata is not None:
            rdataset = zone.get_rdataset(owner, op.rdtype)
            if rdataset is not None and any(
                existing == op.rdata for existing in rdataset
            ):
                problems.append(
                    f"verification failed: deleted record still present: "
                    f"{op.description}"
                )
        elif op.kind == OperationKind.DELETE_RRSET:
            rdataset = zone.get_rdataset(owner, op.rdtype)
            if rdataset is not None and len(rdataset) > 0:
                problems.append(
                    f"verification failed: RRset still present: {op.description}"
                )
        elif op.kind == OperationKind.DELETE_NAME:
            if zone.get_node(owner) is not None:
                problems.append(
                    f"verification failed: name still present: {op.description}"
                )
    return problems
