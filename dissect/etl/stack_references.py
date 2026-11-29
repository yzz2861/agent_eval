from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Mapping


class StackDefinitionKind(Enum):
    CREATE = "create"
    RUNDOWN = "rundown"
    DEFINITION = "definition"


class StackReferenceStatus(Enum):
    RESOLVED = "resolved"
    MISSING_DEFINITION = "missing_definition"
    CONFLICTING_DEFINITIONS = "conflicting_definitions"
    DEFINITION_NOT_CAPTURED = "definition_not_captured"


class StackRundownStatus(Enum):
    COMPLETE = "complete"
    NOT_CAPTURED = "not_captured"
    MISSING = "missing"


@dataclass(frozen=True)
class StackReferenceLayout:
    """Field layout for provider-specific stack definition and reference events."""

    event_id_field: str = "opcode"
    session_field: str = "session_id"
    sequence_field: str | None = None
    timestamp_field: str | None = None
    source_position_field: str | None = "position"
    definition_key_field: str = "key"
    reference_key_field: str = "StackKey"
    frame_field: str = "StackFrame"
    address_fields: tuple[str, ...] = ()
    create_event_ids: frozenset[Any] = frozenset({34, "KeyCreate"})
    delete_event_ids: frozenset[Any] = frozenset({35, "KeyDelete"})
    rundown_event_ids: frozenset[Any] = frozenset({36, "KeyRundown"})
    definition_event_ids: frozenset[Any] = frozenset()
    reference_event_ids: frozenset[Any] = frozenset({37, 38, "StackKeyKernel", "StackKeyUser"})

    def __post_init__(self) -> None:
        if not self.event_id_field or not self.session_field:
            raise ValueError("event and session fields are required")
        if not self.definition_key_field or not self.reference_key_field:
            raise ValueError("definition and reference key fields are required")
        if not self.address_fields and not self.frame_field:
            raise ValueError("either address fields or a frame field is required")
        if not self.create_event_ids:
            raise ValueError("create event identifiers are required")
        if not self.reference_event_ids:
            raise ValueError("reference event identifiers are required")

    @classmethod
    def kernel_stack_walk(cls) -> StackReferenceLayout:
        return cls()

    def event_id(self, event: Mapping[str, Any]) -> Any:
        return event.get(self.event_id_field)

    def session_id(self, event: Mapping[str, Any]) -> Any:
        return event.get(self.session_field)

    def order_value(
        self,
        event: Mapping[str, Any],
        event_index: int,
        sequence: int,
        sequence_explicit: bool,
    ) -> tuple[Any, int]:
        """Return the caller-declared effective order, falling back to stream position."""
        if sequence_explicit:
            return (sequence, event_index)
        if self.timestamp_field:
            timestamp = event.get(self.timestamp_field)
            if timestamp is not None:
                return (timestamp, event_index)
        return (sequence, event_index)

    def definition_key(self, event: Mapping[str, Any]) -> Any:
        return event.get(self.definition_key_field)

    def reference_key(self, event: Mapping[str, Any]) -> Any:
        return event.get(self.reference_key_field)

    def stack(self, event: Mapping[str, Any]) -> tuple[Any, ...]:
        if self.address_fields:
            return tuple(event.get(field_name) for field_name in self.address_fields)
        return (event.get(self.frame_field),)


@dataclass(frozen=True)
class EventPosition:
    sequence: int
    event_index: int
    source_position: Any = None


@dataclass(frozen=True)
class StackDefinitionEvent:
    kind: StackDefinitionKind
    position: EventPosition
    stack: tuple[Any, ...]


@dataclass(frozen=True)
class StackCandidate:
    stack: tuple[Any, ...]
    supporting_events: tuple[EventPosition, ...]


@dataclass(frozen=True)
class StackDefinition:
    key: Any
    session_id: Any
    generation: int
    valid_from: tuple[Any, int]
    valid_to: tuple[Any, int] | None
    events: tuple[StackDefinitionEvent, ...]


@dataclass(frozen=True)
class StackReference:
    key: Any
    session_id: Any
    position: EventPosition
    order: tuple[Any, int]
    candidates: tuple[StackCandidate, ...] = ()
    status: StackReferenceStatus = StackReferenceStatus.MISSING_DEFINITION

    @property
    def feasible_stacks(self) -> tuple[tuple[Any, ...], ...]:
        return tuple(candidate.stack for candidate in self.candidates)

    @property
    def supporting_events(self) -> tuple[EventPosition, ...]:
        return tuple(position for candidate in self.candidates for position in candidate.supporting_events)


@dataclass(frozen=True)
class StackRundown:
    session_id: Any
    status: StackRundownStatus
    positions: tuple[EventPosition, ...] = ()
    missing_keys: tuple[Any, ...] = ()


@dataclass(frozen=True)
class StackReferenceVerification:
    references: tuple[StackReference, ...]
    definitions: tuple[StackDefinition, ...]
    rundowns: tuple[StackRundown, ...]


@dataclass
class _ActiveDefinition:
    key: Any
    session_id: Any
    generation: int
    valid_from: tuple[Any, int]
    valid_to: tuple[Any, int] | None = None
    events: list[StackDefinitionEvent] = field(default_factory=list)
    stacks: dict[tuple[Any, ...], list[EventPosition]] = field(default_factory=dict)
    closed: bool = False


class StackReferenceVerifier:
    """Verify stack references without dereferencing captured addresses."""

    def __init__(self, layout: StackReferenceLayout | None = None):
        self.layout = layout or StackReferenceLayout.kernel_stack_walk()

    def verify(self, events: list[Mapping[str, Any]] | tuple[Mapping[str, Any], ...]) -> StackReferenceVerification:
        active: dict[tuple[Any, Any], _ActiveDefinition] = {}
        generations: dict[tuple[Any, Any], int] = {}
        sessions: dict[Any, dict[Any, _ActiveDefinition]] = {}
        rundown_positions: dict[Any, list[EventPosition]] = {}
        rundown_keys: dict[Any, set[Any]] = {}
        missing_rundown_keys: dict[Any, list[Any]] = {}
        definitions: list[StackDefinition] = []
        references: list[StackReference] = []

        for event_index, event in enumerate(events):
            sequence = event_index
            sequence_explicit = False
            if self.layout.sequence_field:
                if self.layout.sequence_field in event:
                    sequence = event[self.layout.sequence_field]
                    sequence_explicit = True
            if self.layout.source_position_field:
                source_position = event.get(self.layout.source_position_field)
            else:
                source_position = event_index
            position = EventPosition(
                sequence=sequence,
                event_index=event_index,
                source_position=source_position,
            )
            order = self.layout.order_value(event, event_index, sequence, sequence_explicit)
            event_id = self.layout.event_id(event)
            session_id = self.layout.session_id(event)
            session = sessions.setdefault(session_id, {})

            if event_id in self.layout.rundown_event_ids:
                rundown_positions.setdefault(session_id, []).append(position)
                key = self.layout.definition_key(event)
                if key is not None:
                    rundown_keys.setdefault(session_id, set()).add(key)
                    self._add_definition(
                        event=event,
                        session_id=session_id,
                        key=key,
                        order=order,
                        position=position,
                        kind=StackDefinitionKind.RUNDOWN,
                        active=active,
                        generations=generations,
                        session=session,
                        start_generation=False,
                    )
                continue

            if event_id in self.layout.delete_event_ids:
                key = self.layout.definition_key(event)
                current = active.pop((session_id, key), None)
                if current is not None:
                    self._close_definition(current, order, definitions)
                continue

            if event_id in self.layout.create_event_ids:
                key = self.layout.definition_key(event)
                if key is None:
                    continue
                current = active.pop((session_id, key), None)
                if current is not None:
                    self._close_definition(current, order, definitions)
                self._add_definition(
                    event=event,
                    session_id=session_id,
                    key=key,
                    order=order,
                    position=position,
                    kind=StackDefinitionKind.CREATE,
                    active=active,
                    generations=generations,
                    session=session,
                    start_generation=True,
                )
                continue

            if event_id in self.layout.definition_event_ids:
                key = self.layout.definition_key(event)
                if key is None:
                    continue
                self._add_definition(
                    event=event,
                    session_id=session_id,
                    key=key,
                    order=order,
                    position=position,
                    kind=StackDefinitionKind.DEFINITION,
                    active=active,
                    generations=generations,
                    session=session,
                    start_generation=False,
                )
                continue

            if event_id in self.layout.reference_event_ids:
                key = self.layout.reference_key(event)
                references.append(
                    self._resolve_reference(
                        key=key,
                        session_id=session_id,
                        order=order,
                        position=position,
                        session=session,
                        rundown_seen=session_id in rundown_positions,
                        rundown_contains_key=key in rundown_keys.get(session_id, set()),
                        missing_rundown_keys=missing_rundown_keys.setdefault(session_id, []),
                    )
                )

        active_keys_by_session: dict[Any, list[Any]] = {}
        for session_id, key in active:
            active_keys = active_keys_by_session.setdefault(session_id, [])
            if key not in active_keys:
                active_keys.append(key)

        rundowns = self._rundowns(
            sessions,
            rundown_positions,
            rundown_keys,
            missing_rundown_keys,
            active_keys_by_session,
        )

        for current in active.values():
            self._close_definition(current, None, definitions)

        return StackReferenceVerification(
            references=tuple(references),
            definitions=tuple(definitions),
            rundowns=rundowns,
        )

    def _add_definition(
        self,
        event: Mapping[str, Any],
        session_id: Any,
        key: Any,
        order: tuple[Any, int],
        position: EventPosition,
        kind: StackDefinitionKind,
        active: dict[tuple[Any, Any], _ActiveDefinition],
        generations: dict[tuple[Any, Any], int],
        session: dict[Any, _ActiveDefinition],
        start_generation: bool,
    ) -> None:
        session_key = (session_id, key)
        current = session.get(key)
        if current is None or current.closed or start_generation:
            generation = generations.get(session_key, 0) + 1
            generations[session_key] = generation
            current = _ActiveDefinition(
                key=key,
                session_id=session_id,
                generation=generation,
                valid_from=order,
            )
            active[session_key] = current
            session[key] = current

        stack = self.layout.stack(event)
        current.events.append(StackDefinitionEvent(kind=kind, position=position, stack=stack))
        current.stacks.setdefault(stack, []).append(position)

    def _resolve_reference(
        self,
        key: Any,
        session_id: Any,
        order: tuple[Any, int],
        position: EventPosition,
        session: dict[Any, _ActiveDefinition],
        rundown_seen: bool,
        rundown_contains_key: bool,
        missing_rundown_keys: list[Any],
    ) -> StackReference:
        current = session.get(key)
        if current is None or current.closed or not self._valid_at(current, order):
            if rundown_seen and not rundown_contains_key:
                status = StackReferenceStatus.MISSING_DEFINITION
            else:
                status = StackReferenceStatus.DEFINITION_NOT_CAPTURED
            if key not in missing_rundown_keys:
                missing_rundown_keys.append(key)
            return StackReference(key=key, session_id=session_id, position=position, order=order, status=status)

        candidates = tuple(
            StackCandidate(stack=stack, supporting_events=tuple(positions))
            for stack, positions in current.stacks.items()
        )
        status = (
            StackReferenceStatus.CONFLICTING_DEFINITIONS
            if len(candidates) > 1
            else StackReferenceStatus.RESOLVED
        )
        return StackReference(
            key=key,
            session_id=session_id,
            position=position,
            order=order,
            candidates=candidates,
            status=status,
        )

    @staticmethod
    def _valid_at(current: _ActiveDefinition, order: tuple[Any, int]) -> bool:
        return current.valid_from <= order and (current.valid_to is None or order <= current.valid_to)

    @staticmethod
    def _close_definition(
        current: _ActiveDefinition,
        valid_to: tuple[Any, int] | None,
        definitions: list[StackDefinition],
    ) -> None:
        if current.closed:
            return
        current.closed = True
        current.valid_to = valid_to
        definitions.append(
            StackDefinition(
                key=current.key,
                session_id=current.session_id,
                generation=current.generation,
                valid_from=current.valid_from,
                valid_to=valid_to,
                events=tuple(current.events),
            )
        )

    @staticmethod
    def _rundowns(
        sessions: dict[Any, dict[Any, _ActiveDefinition]],
        rundown_positions: dict[Any, list[EventPosition]],
        rundown_keys: dict[Any, set[Any]],
        missing_rundown_keys: dict[Any, list[Any]],
        active_keys_by_session: dict[Any, list[Any]],
    ) -> tuple[StackRundown, ...]:
        rundowns = []
        for session_id in sessions:
            positions = tuple(rundown_positions.get(session_id, ()))
            rundown_key_set = rundown_keys.get(session_id, set())
            expected_keys = [
                *missing_rundown_keys.get(session_id, ()),
                *active_keys_by_session.get(session_id, ()),
            ]
            missing_keys = tuple(dict.fromkeys(key for key in expected_keys if key not in rundown_key_set))
            if not positions:
                status = StackRundownStatus.NOT_CAPTURED
            elif missing_keys:
                status = StackRundownStatus.MISSING
            else:
                status = StackRundownStatus.COMPLETE
            rundowns.append(
                StackRundown(
                    session_id=session_id,
                    status=status,
                    positions=positions,
                    missing_keys=missing_keys,
                )
            )
        return tuple(rundowns)
