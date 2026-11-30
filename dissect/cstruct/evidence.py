from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from io import BytesIO
from typing import TYPE_CHECKING, Any

from dissect.cstruct.exception import Error
from dissect.cstruct.types.structure import StructureMetaType

if TYPE_CHECKING:
    from collections.abc import BinaryIO, Sequence

    from dissect.cstruct.types.structure import Structure


class EvidenceError(Error):
    """Raised when an evidence collection request is invalid."""


Predicate = Callable[[bytes], bool]


def _field_fingerprint(field: Any) -> tuple[str, str, int | None, int | None]:
    # A field is only shared between layouts when name, type and static offset all line up.
    # Dynamic fields have an unknown offset and can therefore never be shared.
    return (field._name, field.type.__name__, field.type.__size__, field.offset)


@dataclass(frozen=True)
class VersionClaim:
    """A single firmware version declaration and the offline condition that identifies it.

    The ``condition`` is evaluated against the raw bytes of the data segment. It must be
    completely offline: the segment itself is the only input. A ``None`` condition means
    no identifying evidence has been supplied for this version, so it can never be
    selected on its own.

    Args:
        name: Human-readable name of the firmware version.
        structure: The cstruct structure describing this version's layout.
        condition: Predicate taking the raw segment and returning whether this version
            applies, or ``None`` if no condition is available.
    """

    name: str
    structure: type[Structure]
    condition: Predicate | None = None


@dataclass(frozen=True)
class SharedField:
    """A field present in every declared version at the same static offset."""

    field: Any
    value: Any

    @property
    def name(self) -> str:
        return self.field._name

    @property
    def offset(self) -> int:
        return self.field.offset


@dataclass(frozen=True)
class ExclusiveField:
    """A field that only exists in a subset of the declared versions."""

    field: Any
    versions: tuple[str, ...]

    @property
    def name(self) -> str:
        return self.field._name


@dataclass(frozen=True)
class LayoutEvidence:
    """Static comparison of the field layouts of all declared versions.

    Args:
        version_names: Names of the compared versions, in declaration order.
        shared_fields: Fields with an identical name, type and static offset in every version.
        exclusive_fields: Fields that do not appear in every version, with the versions
            in which they do appear.
    """

    version_names: tuple[str, ...]
    shared_fields: tuple[Any, ...]
    exclusive_fields: tuple[ExclusiveField, ...]

    @property
    def shared_size(self) -> int:
        """Number of bytes covered by the shared fields, i.e. the common readable prefix."""
        if not self.shared_fields:
            return 0
        last = self.shared_fields[-1]
        return last.offset + (last.type.__size__ or 0)


@dataclass(frozen=True)
class VersionResult:
    """Outcome of evaluating one :class:`VersionClaim` against a data segment.

    States:
        ``matched``: the condition accepted the segment.
        ``rejected``: the condition denied the segment.
        ``error``: the condition raised an exception; the message is recorded in ``error``.
        ``unconditioned``: no condition was supplied, so the claim could not be judged.
    """

    claim: VersionClaim
    state: str
    error: str | None = None

    @property
    def matched(self) -> bool:
        return self.state == "matched"


@dataclass(frozen=True)
class EvidenceReport:
    """Offline evidence gathered for one data segment across multiple version declarations.

    The report never guesses a version-specific tail. If no single version can be
    selected from the supplied conditions, only :attr:`shared_fields` carry values and
    any remaining bytes are exposed uninterpreted in :attr:`unexplained_tail`.

    Args:
        layout: Static layout comparison of the declared versions.
        data: The raw bytes of the examined segment.
        shared_fields: Successfully parsed values for the shared layout fields.
        version_results: Condition evaluation result for every declared version.
        identified_version: Name of the uniquely identified version, if any.
        structure: Parsed structure of the identified version, if uniquely identified
            and parseable.
        unexplained_tail: Bytes that no evidence allows us to interpret.
    """

    layout: LayoutEvidence
    data: bytes
    shared_fields: tuple[SharedField, ...]
    version_results: tuple[VersionResult, ...]
    identified_version: str | None = None
    structure: Structure | None = None
    unexplained_tail: bytes = b""

    @property
    def fields(self) -> dict[str, Any]:
        """Mapping of shared field names to their parsed values."""
        return {shared.name: shared.value for shared in self.shared_fields}

    @property
    def shared(self) -> dict[str, Any]:
        """Alias of :attr:`fields` for readability at call sites."""
        return self.fields

    def exclusive(self, version: str) -> tuple[ExclusiveField, ...]:
        """Return the fields that can only be attributed to the given version."""
        return tuple(exclusive for exclusive in self.layout.exclusive_fields if version in exclusive.versions)

    @property
    def missing_conditions(self) -> tuple[str, ...]:
        """Names of versions whose condition could not decide (missing or erroring)."""
        return tuple(
            result.claim.name
            for result in self.version_results
            if result.state
            in (
                "unconditioned",
                "error",
            )
        )

    @property
    def ambiguous(self) -> bool:
        """Whether more than one version condition accepted the segment."""
        return sum(result.matched for result in self.version_results) > 1

    @property
    def identified(self) -> bool:
        """Whether exactly one version was selected and fully parsed."""
        return self.identified_version is not None and self.structure is not None

    def values_for(self, version: str) -> dict[str, Any] | None:
        """Return the parsed values of a uniquely identified version, or ``None``.

        A dict is only returned when ``version`` is the single identified version and its
        structure parsed completely. Otherwise the evidence does not support reading
        version-specific fields and ``None`` is returned instead of a guessed tail.
        """
        if not self.identified or self.identified_version != version:
            return None
        return {name: getattr(self.structure, name) for name in self.structure.__class__.__members__}


def compare_layouts(claims: Sequence[VersionClaim]) -> LayoutEvidence:
    """Compare the static field layouts of multiple version declarations.

    A field counts as shared only when every version declares it with the same name,
    type and static byte offset. Everything else is reported as exclusive to the
    versions that declare it.

    Args:
        claims: Version declarations to compare.

    Returns:
        A :class:`LayoutEvidence` describing shared and version-specific fields.
    """
    _validate_claims(claims)

    version_names = tuple(claim.name for claim in claims)
    fingerprints: dict[tuple[str, str, int | None, int | None], Any] = {
        _field_fingerprint(field): field for field in claims[0].structure.__members__.values()
    }

    for claim in claims[1:]:
        seen = {_field_fingerprint(field) for field in claim.structure.__members__.values()}
        for fingerprint in list(fingerprints):
            if fingerprint not in seen:
                del fingerprints[fingerprint]

    shared_fields = tuple(fingerprints.values())
    shared_names = {field._name for field in shared_fields}

    ownership: dict[str, list[str]] = {}
    field_by_name: dict[str, Any] = {}
    for claim in claims:
        for field in claim.structure.__members__.values():
            fingerprint = _field_fingerprint(field)
            field_by_name.setdefault(field._name, field)
            ownership.setdefault(field._name, []).append(claim.name)

    exclusive_fields = tuple(
        ExclusiveField(field=field_by_name[name], versions=tuple(owners))
        for name, owners in ownership.items()
        if name not in shared_names
    )

    return LayoutEvidence(
        version_names=version_names,
        shared_fields=shared_fields,
        exclusive_fields=exclusive_fields,
    )


def collect_evidence(claims: Sequence[VersionClaim], data: bytes | BinaryIO) -> EvidenceReport:
    """Gather offline evidence for a data segment across multiple version declarations.

    Each claim's independent condition is evaluated against the raw segment. When
    exactly one condition matches, that version's structure is parsed in full. When
    zero or multiple conditions match, or a match fails to parse, only the fields shared
    by every version are read and the remaining bytes are reported as an unexplained
    tail. Version-specific fields are therefore never fabricated for an unknown version.

    Args:
        claims: Version declarations with their independent identifying conditions.
        data: The raw data segment, as bytes or a binary stream.

    Returns:
        An :class:`EvidenceReport` with shared fields, per-version condition results,
        version-specific fields and any uninterpreted tail.
    """
    _validate_claims(claims)
    raw = _to_bytes(data)
    layout = compare_layouts(claims)

    results = []
    for claim in claims:
        if claim.condition is None:
            results.append(VersionResult(claim, "unconditioned"))
            continue
        try:
            accepted = claim.condition(raw)
        except Exception as e:  # A broken condition is missing evidence, not a crash
            results.append(VersionResult(claim, "error", str(e)))
        else:
            results.append(VersionResult(claim, "matched" if accepted else "rejected"))

    matched = [result for result in results if result.matched]

    identified_version = None
    parsed = None
    if len(matched) == 1:
        claim = matched[0].claim
        try:
            stream = BytesIO(raw)
            parsed = claim.structure._read(stream, endian=claim.structure.__cs__.endian)
            consumed = stream.tell()
            identified_version = claim.name
        except Exception as e:
            # The match is unsupported by the data; keep the condition outcome but fall
            # back to the shared prefix instead of emitting a partially parsed tail.
            matched_index = results.index(matched[0])
            results[matched_index] = VersionResult(claim, "error", str(e))

    endian = claims[0].structure.__cs__.endian
    shared_values = []
    for field in layout.shared_fields:
        stream = BytesIO(raw)
        stream.seek(field.offset)
        value = field.type._read(stream, endian=endian)
        shared_values.append(SharedField(field=field, value=value))

    if parsed is None:
        consumed = layout.shared_size
    unexplained_tail = raw[consumed:]

    return EvidenceReport(
        layout=layout,
        data=raw,
        shared_fields=tuple(shared_values),
        version_results=tuple(results),
        identified_version=identified_version,
        structure=parsed,
        unexplained_tail=unexplained_tail,
    )


def _validate_claims(claims: Sequence[VersionClaim]) -> None:
    if not claims:
        raise EvidenceError("At least one VersionClaim is required.")

    names = set()
    endiannesses = set()
    for claim in claims:
        if not isinstance(claim, VersionClaim):
            raise EvidenceError(f"Expected a VersionClaim, got {type(claim).__name__}.")
        if not claim.name:
            raise EvidenceError("VersionClaim requires a non-empty name.")
        if claim.name in names:
            raise EvidenceError(f"Duplicate version name: {claim.name}.")
        names.add(claim.name)
        if not isinstance(claim.structure, StructureMetaType):
            raise EvidenceError(
                f"VersionClaim {claim.name!r} structure must be a cstruct Structure, "
                f"got {type(claim.structure).__name__}."
            )
        endiannesses.add(claim.structure.__cs__.endian)

    if len(endiannesses) > 1:
        raise EvidenceError("All VersionClaim structures must use the same endianness.")


def _to_bytes(data: bytes | BinaryIO) -> bytes:
    if isinstance(data, bytes):
        return data
    if hasattr(data, "read"):
        current = data.tell() if hasattr(data, "tell") else 0
        payload = data.read()
        if hasattr(data, "seek"):
            data.seek(current)
        if not isinstance(payload, bytes):
            raise EvidenceError("Binary stream did not return bytes.")
        return payload
    raise EvidenceError(f"Unsupported data type: {type(data).__name__}.")


__all__ = [
    "EvidenceError",
    "EvidenceReport",
    "ExclusiveField",
    "LayoutEvidence",
    "SharedField",
    "VersionClaim",
    "VersionResult",
    "collect_evidence",
    "compare_layouts",
]
