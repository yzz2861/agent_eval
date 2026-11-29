from __future__ import annotations

from dissect.etl.stack_references import (
    StackReferenceLayout,
    StackRundownStatus,
    StackReferenceStatus,
    StackReferenceVerifier,
)


def layout() -> StackReferenceLayout:
    return StackReferenceLayout.kernel_stack_walk()


def create(
    key: int,
    frame: int,
    session_id: int = 1,
    timestamp: int = 0,
    position: int | None = None,
) -> dict:
    return {
        "opcode": 34,
        "session_id": session_id,
        "timestamp": timestamp,
        "key": key,
        "StackFrame": frame,
        "position": position if position is not None else timestamp,
    }


def rundown(key: int, frame: int, session_id: int = 1, timestamp: int = 0) -> dict:
    event = create(key, frame, session_id, timestamp)
    event["opcode"] = 36
    return event


def reference(
    key: int,
    session_id: int = 1,
    timestamp: int = 0,
    position: int | None = None,
) -> dict:
    return {
        "opcode": 37,
        "session_id": session_id,
        "timestamp": timestamp,
        "StackKey": key,
        "position": position if position is not None else timestamp,
    }


def full_stack_layout() -> StackReferenceLayout:
    return StackReferenceLayout(
        definition_event_ids=frozenset({39}),
        reference_event_ids=frozenset({37}),
        address_fields=("first", "second"),
    )


def full_definition(key: int, first: int, second: int, timestamp: int) -> dict:
    return {
        "opcode": 39,
        "session_id": 1,
        "timestamp": timestamp,
        "key": key,
        "first": first,
        "second": second,
        "position": timestamp,
    }


def test_same_stack_key_is_scoped_to_generation_and_valid_order() -> None:
    events = [
        create(key=10, frame=100, timestamp=1),
        reference(key=10, timestamp=2, position=20),
        create(key=10, frame=200, timestamp=3),
        reference(key=10, timestamp=4, position=40),
    ]

    result = StackReferenceVerifier(layout()).verify(events)

    assert [reference.status for reference in result.references] == [
        StackReferenceStatus.RESOLVED,
        StackReferenceStatus.RESOLVED,
    ]
    assert result.references[0].feasible_stacks == ((100,),)
    assert result.references[1].feasible_stacks == ((200,),)
    assert result.references[0].supporting_events[0].source_position == 1
    assert result.references[1].supporting_events[0].source_position == 3
    assert [definition.generation for definition in result.definitions] == [1, 2]
    assert result.rundowns[0].status is StackRundownStatus.NOT_CAPTURED


def test_late_definition_does_not_match_earlier_reference() -> None:
    events = [
        reference(key=10, timestamp=1, position=10),
        create(key=10, frame=100, timestamp=2),
        reference(key=10, timestamp=3, position=30),
        rundown(key=10, frame=100, timestamp=4),
        reference(key=11, timestamp=5, position=50),
    ]

    result = StackReferenceVerifier(layout()).verify(events)

    assert [reference.status for reference in result.references] == [
        StackReferenceStatus.DEFINITION_NOT_CAPTURED,
        StackReferenceStatus.RESOLVED,
        StackReferenceStatus.MISSING_DEFINITION,
    ]
    assert result.references[0].feasible_stacks == ()
    assert result.references[1].feasible_stacks == ((100,),)
    assert result.references[1].supporting_events[0].source_position == 2
    assert result.rundowns[0].status == StackRundownStatus.MISSING
    assert result.rundowns[0].missing_keys == (11,)


def test_explicit_sequence_overrides_timestamps_for_valid_order() -> None:
    ordered_layout = StackReferenceLayout(
        sequence_field="effective_order",
        timestamp_field="timestamp",
    )
    events = [
        create(key=10, frame=100, timestamp=10, position=0) | {"effective_order": 2},
        reference(key=10, timestamp=1, position=1) | {"effective_order": 1},
        rundown(key=10, frame=100, timestamp=11) | {"effective_order": 3},
    ]

    result = StackReferenceVerifier(ordered_layout).verify(events)

    assert result.references[0].status is StackReferenceStatus.DEFINITION_NOT_CAPTURED


def test_rundown_completeness_includes_unreferenced_active_definitions() -> None:
    events = [
        create(key=10, frame=100, timestamp=1),
        create(key=11, frame=200, timestamp=2),
        rundown(key=10, frame=100, timestamp=3),
    ]

    result = StackReferenceVerifier(layout()).verify(events)

    assert result.rundowns[0].status is StackRundownStatus.MISSING
    assert result.rundowns[0].missing_keys == (11,)


def test_references_are_separated_by_session() -> None:
    events = [
        create(key=10, frame=100, session_id=1, timestamp=1),
        create(key=10, frame=300, session_id=2, timestamp=2),
        reference(key=10, session_id=1, timestamp=3, position=30),
        reference(key=10, session_id=2, timestamp=4, position=40),
        rundown(key=10, frame=100, session_id=1, timestamp=5),
        rundown(key=10, frame=300, session_id=2, timestamp=6),
    ]

    result = StackReferenceVerifier(layout()).verify(events)

    assert all(reference.status is StackReferenceStatus.RESOLVED for reference in result.references)
    assert [reference.feasible_stacks for reference in result.references] == [((100,),), ((300,),)]
    assert [reference.session_id for reference in result.references] == [1, 2]
    assert [rundown.status for rundown in result.rundowns] == [
        StackRundownStatus.COMPLETE,
        StackRundownStatus.COMPLETE,
    ]


def test_conflicting_definitions_keep_all_feasible_stacks_and_evidence() -> None:
    events = [
        full_definition(key=10, first=100, second=101, timestamp=1),
        full_definition(key=10, first=200, second=201, timestamp=2),
        reference(key=10, timestamp=3, position=30),
    ]

    result = StackReferenceVerifier(full_stack_layout()).verify(events)

    assert result.references[0].status is StackReferenceStatus.CONFLICTING_DEFINITIONS
    assert result.references[0].feasible_stacks == ((100, 101), (200, 201))
    assert [event.source_position for event in result.references[0].supporting_events] == [1, 2]
