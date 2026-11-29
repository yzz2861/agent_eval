from __future__ import annotations

import struct
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

from dissect.ntfs.c_ntfs import ATTRIBUTE_FLAG_ENCRYPTED

if TYPE_CHECKING:
    from collections.abc import Iterable, Iterator

    from dissect.ntfs.attr import AttributeHeader


EFS_HEADER_SIZE = 16
EFS_FILE_KEY_OFFSET = 8

EFS_CONTAINER_USER = 0x00000001
EFS_CONTAINER_RECOVERY = 0x00000002

ISSUE_TRUNCATED_HEADER = "truncated_header"
ISSUE_TRUNCATED_FILE_KEY = "truncated_file_key"
ISSUE_TRUNCATED_CONTAINER_COUNT = "truncated_container_count"
ISSUE_IMPLAUSIBLE_CONTAINER_COUNT = "implausible_container_count"
ISSUE_TRUNCATED_CONTAINER_HEADER = "truncated_container_header"
ISSUE_TRUNCATED_CONTAINER_DATA = "truncated_container_data"
ISSUE_TRUNCATED_IDENTIFIER = "truncated_identifier"
ISSUE_MISSING_IDENTIFIER = "missing_identifier"
ISSUE_INVALID_CONTAINER_LENGTH = "invalid_container_length"
ISSUE_OFFSET_CONFLICT = "offset_conflict"
ISSUE_TRAILING_DATA = "trailing_data"
ISSUE_DUPLICATE_IDENTIFIER = "duplicate_identifier"
ISSUE_UNKNOWN_CONTAINER_TYPE = "unknown_container_type"
ISSUE_UNKNOWN_EFS_VERSION = "unknown_efs_version"
ISSUE_METADATA_UNAVAILABLE = "metadata_unavailable"

INCOMPLETE_ISSUES = frozenset(
    {
        ISSUE_TRUNCATED_HEADER,
        ISSUE_TRUNCATED_FILE_KEY,
        ISSUE_TRUNCATED_CONTAINER_COUNT,
        ISSUE_IMPLAUSIBLE_CONTAINER_COUNT,
        ISSUE_TRUNCATED_CONTAINER_HEADER,
        ISSUE_TRUNCATED_CONTAINER_DATA,
        ISSUE_TRUNCATED_IDENTIFIER,
        ISSUE_MISSING_IDENTIFIER,
        ISSUE_INVALID_CONTAINER_LENGTH,
        ISSUE_OFFSET_CONFLICT,
        ISSUE_TRAILING_DATA,
        ISSUE_METADATA_UNAVAILABLE,
    }
)


@dataclass(frozen=True, eq=False)
class EfsRange:
    """A byte range relative to the start of the ``$EFS`` attribute value."""

    offset: int
    length: int

    def __post_init__(self) -> None:
        if self.offset < 0:
            raise ValueError("Range offset must not be negative")
        if self.length < 0:
            raise ValueError("Range length must not be negative")

    def __contains__(self, other: int | EfsRange) -> bool:
        if isinstance(other, int):
            return self.offset <= other < self.end
        return other.offset >= self.offset and other.end <= self.end

    def __eq__(self, other: object) -> bool:
        if isinstance(other, EfsRange):
            return (self.offset, self.length) == (other.offset, other.length)
        if isinstance(other, tuple) and len(other) == 2:
            return (self.offset, self.length) == other
        return NotImplemented

    def __hash__(self) -> int:
        return hash((self.offset, self.length))

    def __iter__(self) -> Iterator[int]:
        yield self.offset
        yield self.length

    @property
    def end(self) -> int:
        """Return the exclusive end offset of this range."""
        return self.offset + self.length

    def intersects(self, other: EfsRange) -> bool:
        """Return whether this range overlaps another range."""
        return self.offset < other.end and other.offset < self.end

    def absolute(self, origin: int | None) -> EfsRange | None:
        """Return this range translated by ``origin`` if an absolute origin is known."""
        if origin is None:
            return None
        return EfsRange(origin + self.offset, self.length)

    def as_tuple(self) -> tuple[int, int]:
        """Return the range as an ``(offset, length)`` tuple."""
        return (self.offset, self.length)


@dataclass(frozen=True)
class EfsIssue:
    """A parse or provenance issue encountered while reading EFS metadata."""

    code: str
    message: str
    offset: int | None = None
    container_index: int | None = None

    def __str__(self) -> str:
        location = []
        if self.container_index is not None:
            location.append(f"container {self.container_index}")
        if self.offset is not None:
            location.append(f"offset 0x{self.offset:x}")
        prefix = f" ({', '.join(location)})" if location else ""
        return f"{self.code}{prefix}: {self.message}"


@dataclass
class EfsIdentifier:
    """A public EFS identifier and the exact byte range from which it was read.

    The identifier is public metadata (historically a certificate hash). The
    surrounding protected data is deliberately not exposed or decrypted.
    """

    value: bytes
    range: EfsRange
    container_index: int | None = None
    declared_range: EfsRange | None = None
    complete: bool = True
    duplicate: bool = False

    def __bytes__(self) -> bytes:
        return self.value

    @property
    def offset(self) -> int:
        """Return the offset of the identifier bytes relative to the ``$EFS`` value."""
        return self.range.offset

    @property
    def length(self) -> int:
        """Return the number of identifier bytes actually present."""
        return self.range.length

    @property
    def raw(self) -> bytes:
        """Return the raw public identifier bytes."""
        return self.value

    @property
    def identifier(self) -> bytes:
        """Alias for :attr:`value`."""
        return self.value

    @property
    def original_range(self) -> EfsRange:
        """Alias for :attr:`range`."""
        return self.range

    @property
    def hex(self) -> str:
        """Return the public identifier as a hexadecimal string."""
        return self.value.hex()

    def absolute_range(self, origin: int | None) -> EfsRange | None:
        """Return the identifier range translated to an absolute record offset."""
        return self.range.absolute(origin)


@dataclass
class EfsContainer:
    """A user (decryptor) or recovery-agent container from ``$EFS`` metadata."""

    index: int
    header_offset: int
    container_type: int | None = None
    encryption_version: int | None = None
    declared_length: int | None = None
    data_offset: int | None = None
    data_length: int | None = None
    available_data_length: int = 0
    header_available: int = 0
    identifiers: list[EfsIdentifier] = field(default_factory=list)
    protected_range: EfsRange | None = None
    available_protected_range: EfsRange | None = None
    issues: list[EfsIssue] = field(default_factory=list)

    def __repr__(self) -> str:
        return f"<EfsContainer {self.index} type={self.container_type} identifiers={len(self.identifiers)}>"

    @property
    def type(self) -> int | None:
        """Return the raw container type."""
        return self.container_type

    @property
    def version(self) -> int | None:
        """Return the container encryption version."""
        return self.encryption_version

    @property
    def header_range(self) -> EfsRange:
        """Return the declared fixed-size container header range."""
        return EfsRange(self.header_offset, EFS_HEADER_SIZE)

    @property
    def available_header_range(self) -> EfsRange:
        """Return the container header bytes actually present."""
        return EfsRange(self.header_offset, self.header_available)

    @property
    def container_range(self) -> EfsRange | None:
        """Return the original declared container range, including its header."""
        if self.declared_length is None:
            return None
        return EfsRange(self.header_offset, self.declared_length)

    @property
    def original_range(self) -> EfsRange | None:
        """Alias for :attr:`container_range`."""
        return self.container_range

    @property
    def range(self) -> EfsRange | None:
        """Alias for :attr:`container_range`."""
        return self.container_range

    @property
    def data_range(self) -> EfsRange | None:
        """Return the original declared container data range."""
        if self.data_offset is None or self.data_length is None:
            return None
        return EfsRange(self.data_offset, self.data_length)

    @property
    def declared_data_length(self) -> int | None:
        """Return the data length declared in the container header."""
        return self.data_length

    @property
    def original_data_range(self) -> EfsRange | None:
        """Alias for :attr:`data_range`."""
        return self.data_range

    @property
    def available_data_range(self) -> EfsRange | None:
        """Return the container data bytes actually present."""
        if self.data_offset is None:
            return None
        return EfsRange(self.data_offset, self.available_data_length)

    @property
    def kind(self) -> str:
        """Return the interpreted container role."""
        if self.container_type == EFS_CONTAINER_USER:
            return "decryptor"
        if self.container_type == EFS_CONTAINER_RECOVERY:
            return "recovery_agent"
        return "unknown"

    @property
    def is_decryptor(self) -> bool:
        """Return whether this is a user/decryptor container."""
        return self.container_type == EFS_CONTAINER_USER

    @property
    def is_user(self) -> bool:
        """Alias for :attr:`is_decryptor`."""
        return self.is_decryptor

    @property
    def is_recovery_agent(self) -> bool:
        """Return whether this container is explicitly marked as a recovery agent."""
        return self.container_type == EFS_CONTAINER_RECOVERY

    @property
    def is_recovery(self) -> bool:
        """Alias for :attr:`is_recovery_agent`."""
        return self.is_recovery_agent

    @property
    def is_unknown(self) -> bool:
        """Return whether this container has an unknown or incomplete type."""
        return self.container_type not in (EFS_CONTAINER_USER, EFS_CONTAINER_RECOVERY)

    @property
    def public_identifiers(self) -> tuple[EfsIdentifier, ...]:
        """Return all public identifiers in this container, preserving duplicates."""
        return tuple(self.identifiers)

    @property
    def identifier(self) -> EfsIdentifier | None:
        """Return the first public identifier in this container, if any."""
        return self.identifiers[0] if self.identifiers else None

    @property
    def identifier_range(self) -> EfsRange | None:
        """Return the original range of the first public identifier, if any."""
        return self.identifier.range if self.identifier else None

    @property
    def issue_codes(self) -> frozenset[str]:
        """Return the issue codes attached to this container."""
        return frozenset(issue.code for issue in self.issues)

    @property
    def complete(self) -> bool:
        """Return whether this container header and declared data were fully captured."""
        return not bool(self.issue_codes & INCOMPLETE_ISSUES)

    @property
    def status(self) -> str:
        """Return a compact status for this container."""
        if not self.complete:
            return "partial"
        if self.is_unknown:
            return "unknown"
        return "complete"


@dataclass(frozen=True)
class EfsSource:
    """Location of the ``$EFS`` value in its owning MFT record."""

    attribute_offset: int | None = None
    attribute_length: int | None = None
    value_offset: int | None = None
    value_length: int | None = None
    resident: bool | None = None
    dataruns: tuple[tuple[int | None, int], ...] = ()

    @property
    def attribute_range(self) -> EfsRange | None:
        """Return the original attribute range in the MFT record."""
        if self.attribute_offset is None or self.attribute_length is None:
            return None
        return EfsRange(self.attribute_offset, self.attribute_length)

    @property
    def value_range(self) -> EfsRange | None:
        """Return the absolute resident value range in the MFT record, if known."""
        if self.value_offset is None or self.value_length is None:
            return None
        return EfsRange(self.value_offset, self.value_length)


@dataclass
class EfsMetadata:
    """Tolerant parser for the ``$EFS`` logged utility stream.

    Only public metadata is interpreted. The file key and per-container
    protected payloads are retained as ranges, never as readable key material,
    and no decryption is attempted.
    """

    version: int | None = None
    file_key_length: int | None = None
    file_key_range: EfsRange | None = None
    available_file_key_range: EfsRange | None = None
    container_count: int | None = None
    containers: list[EfsContainer] = field(default_factory=list)
    issues: list[EfsIssue] = field(default_factory=list)
    size: int = 0
    origin: int | None = 0
    source: EfsSource | None = None
    _status: str | None = None

    def __repr__(self) -> str:
        return f"<EfsMetadata version={self.version} containers={len(self.containers)}/{self.container_count}>"

    @classmethod
    def from_bytes(
        cls,
        data: bytes,
        *,
        origin: int | None = 0,
        source: EfsSource | None = None,
    ) -> EfsMetadata:
        """Parse an ``$EFS`` attribute value without raising on partial input."""
        data = bytes(data)
        metadata = cls(size=len(data), origin=origin, source=source)
        metadata._parse(data)
        return metadata

    @classmethod
    def unavailable(cls, message: str = "$EFS metadata could not be read") -> EfsMetadata:
        """Return an explicitly unknown metadata object for an unreadable attribute."""
        metadata = cls(_status="unavailable")
        metadata.issues.append(EfsIssue(ISSUE_METADATA_UNAVAILABLE, message))
        return metadata

    def _parse(self, data: bytes) -> None:
        if len(data) < EFS_FILE_KEY_OFFSET:
            self._issue(ISSUE_TRUNCATED_HEADER, "EFS metadata is shorter than its fixed header", 0)
            return

        self.version = _u32(data, 0)
        if self.version not in (1, 2):
            self._issue(
                ISSUE_UNKNOWN_EFS_VERSION,
                f"unrecognized EFS metadata version {self.version}",
                0,
            )
        self.file_key_length = _u32(data, 4)
        self.file_key_range = EfsRange(EFS_FILE_KEY_OFFSET, self.file_key_length)

        available_key_length = min(self.file_key_length, max(0, len(data) - EFS_FILE_KEY_OFFSET))
        self.available_file_key_range = EfsRange(EFS_FILE_KEY_OFFSET, available_key_length)
        if available_key_length < self.file_key_length:
            self._issue(
                ISSUE_TRUNCATED_FILE_KEY,
                f"file key declares {self.file_key_length} bytes but only {available_key_length} are present",
                EFS_FILE_KEY_OFFSET,
            )
            return

        position = EFS_FILE_KEY_OFFSET + self.file_key_length
        if position + 4 > len(data):
            self._issue(ISSUE_TRUNCATED_CONTAINER_COUNT, "container count is missing", position)
            return

        self.container_count = _u32(data, position)
        position += 4

        max_possible = max(0, (len(data) - position) // EFS_HEADER_SIZE) + 1
        if self.container_count > max_possible:
            self._issue(
                ISSUE_IMPLAUSIBLE_CONTAINER_COUNT,
                f"container count {self.container_count} exceeds the remaining metadata capacity",
                position - 4,
            )

        previous_container_end = 0
        previous_data_end = 0

        for index in range(self.container_count):
            container, position = self._parse_container(data, position, index)
            self.containers.append(container)

            container_range = container.container_range
            if container_range is not None:
                if container_range.offset < previous_container_end:
                    self._issue(
                        ISSUE_OFFSET_CONFLICT,
                        f"container {index} starts before the previous declared container ends",
                        container_range.offset,
                        index,
                    )
                previous_container_end = max(previous_container_end, container_range.end)

            data_range = container.data_range
            if data_range is not None:
                if data_range.offset < previous_data_end:
                    self._issue(
                        ISSUE_OFFSET_CONFLICT,
                        f"container {index} data overlaps previously declared container data",
                        data_range.offset,
                        index,
                    )
                previous_data_end = max(previous_data_end, data_range.end)

            if position > len(data):
                break
            if position == len(data):
                break

        if len(self.containers) < self.container_count:
            self._issue(
                ISSUE_TRUNCATED_CONTAINER_COUNT,
                f"only {len(self.containers)} of {self.container_count} declared containers were captured",
                position,
            )

        self._check_trailing_data(data, position)
        self._mark_duplicate_identifiers()

    def _parse_container(self, data: bytes, offset: int, index: int) -> tuple[EfsContainer, int]:
        remaining = len(data) - offset
        container = EfsContainer(index=index, header_offset=offset, header_available=min(remaining, EFS_HEADER_SIZE))

        if remaining >= 4:
            container.container_type = _u32(data, offset)
        if remaining >= 8:
            container.encryption_version = _u32(data, offset + 4)
        if remaining >= 12:
            container.declared_length = _u32(data, offset + 8)
        if remaining >= EFS_HEADER_SIZE:
            container.data_length = _u32(data, offset + 12)
            container.data_offset = offset + EFS_HEADER_SIZE
        else:
            self._issue(
                ISSUE_TRUNCATED_CONTAINER_HEADER,
                f"container {index} header is truncated ({remaining} of {EFS_HEADER_SIZE} bytes)",
                offset,
                index,
            )
            return container, len(data)

        if container.is_unknown:
            self._issue(
                ISSUE_UNKNOWN_CONTAINER_TYPE,
                f"container {index} has unrecognized type {container.container_type!r}",
                offset,
                index,
            )

        assert container.data_offset is not None
        assert container.data_length is not None
        assert container.declared_length is not None

        if container.declared_length < EFS_HEADER_SIZE:
            self._issue(
                ISSUE_INVALID_CONTAINER_LENGTH,
                f"container {index} length {container.declared_length} is smaller than the header",
                offset,
                index,
            )

        if container.declared_length < EFS_HEADER_SIZE + container.data_length:
            self._issue(
                ISSUE_OFFSET_CONFLICT,
                f"container {index} length {container.declared_length} does not contain its "
                f"{container.data_length}-byte data range",
                offset,
                index,
            )

        if offset + container.declared_length > len(data):
            self._issue(
                ISSUE_TRUNCATED_CONTAINER_DATA,
                f"container {index} declares an end at 0x{offset + container.declared_length:x} but the "
                f"metadata ends at 0x{len(data):x}",
                offset,
                index,
            )

        if container.declared_length >= EFS_HEADER_SIZE:
            container_available_end = min(len(data), offset + container.declared_length)
        else:
            container_available_end = len(data)
        available_data_length = min(container.data_length, max(0, container_available_end - container.data_offset))
        container.available_data_length = available_data_length
        if available_data_length < container.data_length:
            self._issue(
                ISSUE_TRUNCATED_CONTAINER_DATA,
                f"container {index} declares {container.data_length} data bytes but only "
                f"{available_data_length} are present",
                container.data_offset,
                index,
            )

        self._parse_container_identifiers(data, container)

        if container.declared_length >= EFS_HEADER_SIZE:
            next_offset = offset + container.declared_length
        else:
            next_offset = container.data_offset + container.data_length

        if next_offset <= offset:
            self._issue(
                ISSUE_INVALID_CONTAINER_LENGTH,
                f"container {index} has a non-advancing length",
                offset,
                index,
            )
            next_offset = len(data)

        return container, next_offset

    def _parse_container_identifiers(self, data: bytes, container: EfsContainer) -> None:
        assert container.data_offset is not None
        assert container.data_length is not None

        if container.available_data_length < 4:
            self._issue(
                ISSUE_TRUNCATED_IDENTIFIER,
                f"container {container.index} does not contain an identifier length",
                container.data_offset,
                container.index,
            )
            return

        identifier_length = _u32(data, container.data_offset)
        identifier_offset = container.data_offset + 4
        container_available_end = container.data_offset + container.available_data_length
        available_identifier_length = min(identifier_length, max(0, container_available_end - identifier_offset))

        if identifier_length == 0:
            self._issue(
                ISSUE_MISSING_IDENTIFIER,
                f"container {container.index} declares a zero-length public identifier",
                identifier_offset,
                container.index,
            )
        else:
            complete = available_identifier_length == identifier_length
            identifier = EfsIdentifier(
                value=data[identifier_offset : identifier_offset + available_identifier_length],
                range=EfsRange(identifier_offset, available_identifier_length),
                declared_range=EfsRange(identifier_offset, identifier_length),
                container_index=container.index,
                complete=complete,
            )
            container.identifiers.append(identifier)
            if not complete:
                self._issue(
                    ISSUE_TRUNCATED_IDENTIFIER,
                    f"container {container.index} declares a {identifier_length}-byte identifier but only "
                    f"{available_identifier_length} bytes are present",
                    identifier_offset,
                    container.index,
                )

        protected_offset = identifier_offset + identifier_length
        protected_length = max(0, container.data_length - 4 - identifier_length)
        container.protected_range = EfsRange(protected_offset, protected_length)

        available_protected_length = max(
            0,
            min(protected_offset + protected_length, container_available_end) - protected_offset,
        )
        container.available_protected_range = EfsRange(protected_offset, available_protected_length)

    def _check_trailing_data(self, data: bytes, position: int) -> None:
        if position >= len(data):
            return

        trailing = data[position:]
        if len(trailing) <= 7 and not any(trailing):
            return

        self._issue(
            ISSUE_TRAILING_DATA,
            f"{len(trailing)} unparsed bytes follow the declared containers",
            position,
        )

    def _mark_duplicate_identifiers(self) -> None:
        by_value: dict[bytes, list[EfsIdentifier]] = {}
        for container in self.containers:
            for identifier in container.identifiers:
                if identifier.complete and identifier.value:
                    by_value.setdefault(identifier.value, []).append(identifier)

        for identifiers in by_value.values():
            if len(identifiers) < 2:
                continue

            for identifier in identifiers:
                identifier.duplicate = True

            for identifier in identifiers[1:]:
                self._issue(
                    ISSUE_DUPLICATE_IDENTIFIER,
                    f"public identifier {identifier.hex} occurs more than once",
                    identifier.offset,
                    identifier.container_index,
                )

    def _issue(self, code: str, message: str, offset: int | None = None, container_index: int | None = None) -> None:
        self.issues.append(EfsIssue(code, message, offset, container_index))

    @property
    def issue_codes(self) -> frozenset[str]:
        """Return all issue codes attached to this metadata object."""
        return frozenset(issue.code for issue in self.issues)

    @property
    def status(self) -> str:
        """Return ``complete``, ``partial`` or ``unavailable`` for the metadata read."""
        if self._status is not None:
            return self._status
        if self.container_count is None:
            return "partial"
        if self.issue_codes & INCOMPLETE_ISSUES:
            return "partial"
        if len(self.containers) != self.container_count:
            return "partial"
        return "complete"

    @property
    def complete(self) -> bool:
        """Return whether all declared metadata bytes were captured."""
        return self.status == "complete"

    @property
    def available(self) -> bool:
        """Return whether any EFS metadata value was available for parsing."""
        return self.status != "unavailable"

    @property
    def attribute_range(self) -> EfsRange | None:
        """Return the original ``$EFS`` attribute range, if known."""
        return self.source.attribute_range if self.source else None

    @property
    def declared_container_count(self) -> int | None:
        """Return the container count declared in the metadata header."""
        return self.container_count

    @property
    def parsed_container_count(self) -> int:
        """Return the number of containers that were actually captured."""
        return len(self.containers)

    @property
    def value_range(self) -> EfsRange | None:
        """Return the absolute ``$EFS`` value range, if known."""
        return self.source.value_range if self.source else EfsRange(0, self.size)

    @property
    def data_range(self) -> EfsRange:
        """Return the parsed ``$EFS`` value range."""
        return EfsRange(0, self.size)

    @property
    def range(self) -> EfsRange:
        """Alias for :attr:`data_range`."""
        return self.data_range

    @property
    def decryptors(self) -> tuple[EfsContainer, ...]:
        """Return all explicitly typed user/decryptor containers."""
        return tuple(container for container in self.containers if container.is_decryptor)

    @property
    def users(self) -> tuple[EfsContainer, ...]:
        """Alias for :attr:`decryptors`."""
        return self.decryptors

    @property
    def recovery_agents(self) -> tuple[EfsContainer, ...]:
        """Return all explicitly typed recovery-agent containers."""
        return tuple(container for container in self.containers if container.is_recovery_agent)

    @property
    def recovery_entries(self) -> tuple[EfsContainer, ...]:
        """Alias for :attr:`recovery_agents`."""
        return self.recovery_agents

    @property
    def unknown_containers(self) -> tuple[EfsContainer, ...]:
        """Return containers whose role could not be established."""
        return tuple(container for container in self.containers if container.is_unknown or not container.complete)

    @property
    def identifiers(self) -> tuple[EfsIdentifier, ...]:
        """Return all public identifiers, preserving duplicates and order."""
        return tuple(identifier for container in self.containers for identifier in container.identifiers)

    @property
    def public_identifiers(self) -> tuple[EfsIdentifier, ...]:
        """Alias for :attr:`identifiers`."""
        return self.identifiers

    @property
    def duplicate_identifiers(self) -> dict[bytes, tuple[EfsIdentifier, ...]]:
        """Return public identifiers that occur more than once, keyed by their raw bytes."""
        by_value: dict[bytes, list[EfsIdentifier]] = {}
        for identifier in self.identifiers:
            if identifier.complete and identifier.value:
                by_value.setdefault(identifier.value, []).append(identifier)
        return {value: tuple(identifiers) for value, identifiers in by_value.items() if len(identifiers) > 1}

    @property
    def has_recovery_agents(self) -> bool | None:
        """Return whether a recovery entry is proven, disproven, or cannot be determined.

        ``None`` is returned whenever the metadata is incomplete, unavailable, or
        contains a container whose role is unknown. This prevents missing or
        truncated metadata from being interpreted as the absence of a recovery
        entry.
        """
        if self.recovery_agents:
            return True
        if not self.complete:
            return None
        if self.unknown_containers:
            return None
        if ISSUE_UNKNOWN_EFS_VERSION in self.issue_codes:
            return None
        return False

    @property
    def recovery_agent_status(self) -> bool | None:
        """Alias for :attr:`has_recovery_agents`."""
        return self.has_recovery_agents

    @property
    def proven(self) -> tuple[str, ...]:
        """Return the protection facts directly established by this metadata."""
        statements = []
        if self.version is not None:
            statements.append(f"EFS metadata version {self.version}")

        for container in self.containers:
            if container.is_unknown:
                continue
            statement = f"container {container.index}: {container.kind}"
            if container.encryption_version is not None:
                statement += f" (encryption version {container.encryption_version})"
            statements.append(statement)

        statements.extend(
            f"public identifier {identifier.hex} at offset {identifier.offset}"
            for identifier in self.identifiers
            if identifier.complete
        )

        return tuple(statements)

    @property
    def unconfirmed(self) -> tuple[str, ...]:
        """Return facts this metadata cannot establish, including unknown recoverability."""
        reasons = []
        if self.status == "unavailable":
            reasons.append("EFS metadata exists but could not be read")
        elif not self.complete:
            reasons.extend(str(issue) for issue in self.issues if issue.code in INCOMPLETE_ISSUES)

        reasons.extend(
            f"container {container.index} has unknown role or incomplete structure"
            for container in self.unknown_containers
        )

        if ISSUE_UNKNOWN_EFS_VERSION in self.issue_codes:
            reasons.append(f"EFS metadata version {self.version} has unknown recovery semantics")

        return tuple(dict.fromkeys(reasons))


class EfsMetadataCollection(list[EfsMetadata]):
    """List of EFS metadata that also delegates attribute access to the first entry."""

    def __getattr__(self, attr: str) -> object:
        if not self:
            raise AttributeError("EFS metadata not found")
        return getattr(self[0], attr)


@dataclass(frozen=True)
class StreamProtection:
    """Protection declaration for one named (or unnamed) data stream."""

    name: str
    declared_encrypted: bool
    attribute_flags: tuple[int, ...]
    attribute_ranges: tuple[EfsRange, ...]
    efs_metadata: tuple[EfsMetadata, ...] = ()
    efs_present: bool = False
    record_recovery_agents: tuple[EfsContainer, ...] = ()
    record_recovery_status: bool | None = None

    @property
    def recovery_entry_scope(self) -> str:
        """Return the scope of any recovery entry associated with this stream."""
        return "file_record" if self.record_recovery_agents else "none"

    @property
    def scope(self) -> str:
        """Alias for :attr:`recovery_entry_scope`."""
        return self.recovery_entry_scope

    @property
    def recovery_entry_attributable(self) -> bool:
        """Return whether a recovery entry can be tied specifically to this stream."""
        return False

    @property
    def attributable(self) -> bool:
        """Alias for :attr:`recovery_entry_attributable`."""
        return self.recovery_entry_attributable

    @property
    def recovery_agents(self) -> tuple[EfsContainer, ...]:
        """Return record-scoped recovery agents that may apply to this encrypted stream."""
        return self.record_recovery_agents if self.declared_encrypted else ()

    @property
    def recovery_entries(self) -> tuple[EfsContainer, ...]:
        """Alias for :attr:`recovery_agents`."""
        return self.recovery_agents

    @property
    def recovery_status(self) -> bool | None:
        """Return the record-scoped recovery status for this stream's protection claim."""
        if not self.declared_encrypted:
            return False
        return self.record_recovery_status

    @property
    def unconfirmed(self) -> tuple[str, ...]:
        """Return protection details this stream declaration cannot establish."""
        if not self.declared_encrypted:
            return ()

        reasons = []
        if not self.efs_present:
            reasons.append("stream declares encryption but the file record has no $EFS metadata")
        elif not any(metadata.available for metadata in self.efs_metadata):
            reasons.append("stream declares encryption but $EFS metadata is unreadable")

        for metadata in self.efs_metadata:
            reasons.extend(metadata.unconfirmed)

        reasons.append("recovery entries are record-scoped and cannot be attributed to this specific stream")
        return tuple(dict.fromkeys(reasons))


@dataclass(frozen=True)
class FileProtection:
    """Record-level protection declarations and associated EFS metadata."""

    declared_encrypted: bool
    efs_present: bool
    efs_metadata: tuple[EfsMetadata, ...] = ()
    streams: dict[str, StreamProtection] = field(default_factory=dict)
    record_attribute_flags: tuple[int, ...] = ()
    record_attribute_ranges: tuple[EfsRange, ...] = ()

    @property
    def record_declarations(self) -> tuple[tuple[int, EfsRange], ...]:
        """Return the file-record protection flags and their original attribute ranges."""
        return tuple(zip(self.record_attribute_flags, self.record_attribute_ranges, strict=False))

    @property
    def efs_readable(self) -> bool:
        """Return whether at least one ``$EFS`` value was readable."""
        return any(metadata.available for metadata in self.efs_metadata)

    @property
    def decryptors(self) -> tuple[EfsContainer, ...]:
        """Return all record-scoped decryptor containers."""
        return tuple(container for metadata in self.efs_metadata for container in metadata.decryptors)

    @property
    def users(self) -> tuple[EfsContainer, ...]:
        """Alias for :attr:`decryptors`."""
        return self.decryptors

    @property
    def recovery_agents(self) -> tuple[EfsContainer, ...]:
        """Return all record-scoped recovery-agent containers."""
        return tuple(container for metadata in self.efs_metadata for container in metadata.recovery_agents)

    @property
    def recovery_entries(self) -> tuple[EfsContainer, ...]:
        """Alias for :attr:`recovery_agents`."""
        return self.recovery_agents

    @property
    def identifiers(self) -> tuple[EfsIdentifier, ...]:
        """Return all public identifiers across the associated EFS metadata."""
        return tuple(identifier for metadata in self.efs_metadata for identifier in metadata.identifiers)

    @property
    def duplicate_identifiers(self) -> dict[bytes, tuple[EfsIdentifier, ...]]:
        """Return public identifiers that occur more than once across the record's metadata."""
        by_value: dict[bytes, list[EfsIdentifier]] = {}
        for identifier in self.identifiers:
            if identifier.complete and identifier.value:
                by_value.setdefault(identifier.value, []).append(identifier)
        return {value: tuple(identifiers) for value, identifiers in by_value.items() if len(identifiers) > 1}

    @property
    def recovery_status(self) -> bool | None:
        """Return whether recovery entries are proven, disproven, or unknown."""
        if not self.efs_present or not self.efs_metadata:
            return None
        if self.recovery_agents:
            return True
        if not self.efs_readable:
            return None

        statuses = [metadata.has_recovery_agents for metadata in self.efs_metadata if metadata.available]
        if not statuses or any(status is None for status in statuses):
            return None
        return any(statuses)

    @property
    def encrypted_streams(self) -> tuple[str, ...]:
        """Return names of data streams that independently declare encryption."""
        return tuple(name for name, stream in self.streams.items() if stream.declared_encrypted)

    @property
    def unconfirmed(self) -> tuple[str, ...]:
        """Return protection details that cannot be established from the captured metadata."""
        reasons = []
        if not self.efs_present:
            reasons.append("file record protection is declared without any $EFS metadata")
        elif not self.efs_readable:
            reasons.append("file record has $EFS metadata but it could not be read")

        for metadata in self.efs_metadata:
            reasons.extend(metadata.unconfirmed)

        if self.declared_encrypted and not self.encrypted_streams:
            reasons.append("record declares encryption but no data stream declares the encrypted attribute flag")

        if self.recovery_agents:
            reasons.append("recovery entries are associated with the file record, not a specific data stream")

        return tuple(dict.fromkeys(reasons))


def collect_stream_protections(
    stream_attributes: dict[str, Iterable[object]],
    efs_metadata: tuple[EfsMetadata, ...],
    efs_present: bool,
) -> dict[str, StreamProtection]:
    """Build per-stream protection declarations from grouped ``$DATA`` attributes."""
    recovery_agents = tuple(container for metadata in efs_metadata for container in metadata.recovery_agents)
    file_protection = FileProtection(False, efs_present, efs_metadata)
    record_status = file_protection.recovery_status

    result = {}
    for name, attributes in stream_attributes.items():
        attrs = list(attributes)
        flags = tuple(attr.header.flags for attr in attrs)
        ranges = tuple(EfsRange(attr.header.offset, attr.header.record_length) for attr in attrs)
        result[name] = StreamProtection(
            name=name,
            declared_encrypted=any(flag & ATTRIBUTE_FLAG_ENCRYPTED for flag in flags),
            attribute_flags=flags,
            attribute_ranges=ranges,
            efs_metadata=efs_metadata,
            efs_present=efs_present,
            record_recovery_agents=recovery_agents,
            record_recovery_status=record_status,
        )

    return result


def attach_source(metadata: EfsMetadata, header: AttributeHeader) -> None:
    """Attach the original MFT attribute location to parsed EFS metadata."""
    resident = header.resident
    value_offset = None
    if resident:
        value_offset = header.offset + header.header.Form.Resident.ValueOffset
        metadata.origin = value_offset
    else:
        metadata.origin = None

    dataruns: tuple[tuple[int | None, int], ...] = ()
    if not resident:
        try:
            dataruns = tuple(header.dataruns())
        except (EOFError, ValueError):
            dataruns = ()

    metadata.source = EfsSource(
        attribute_offset=header.offset,
        attribute_length=header.record_length,
        value_offset=value_offset,
        value_length=header.size,
        resident=resident,
        dataruns=dataruns,
    )


def _u32(data: bytes, offset: int) -> int:
    return struct.unpack_from("<I", data, offset)[0]


# Common spellings for callers that prefer the acronym casing.
Efs = EfsMetadata
EFS = EfsMetadata
EFSMetadata = EfsMetadata
EFSContainer = EfsContainer
EFSIdentifier = EfsIdentifier
EFSRange = EfsRange
EFSIssue = EfsIssue
EFSProtection = FileProtection
EFSStreamProtection = StreamProtection
EfsProtection = FileProtection
EfsStreamProtection = StreamProtection
RecordProtection = FileProtection


__all__ = [
    "EFS",
    "EFSContainer",
    "EFSIdentifier",
    "EFSIssue",
    "EFSMetadata",
    "EFSProtection",
    "EFSRange",
    "EFSStreamProtection",
    "Efs",
    "EfsContainer",
    "EfsIdentifier",
    "EfsIssue",
    "EfsMetadata",
    "EfsMetadataCollection",
    "EfsProtection",
    "EfsRange",
    "EfsSource",
    "EfsStreamProtection",
    "FileProtection",
    "RecordProtection",
    "StreamProtection",
    "attach_source",
    "collect_stream_protections",
]
