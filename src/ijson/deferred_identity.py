'''Optional deferred attachment of object identities to ijson event streams.

Some streaming records are large objects whose business identifier is only
known at the very end of the object (for example a trailing archive_no
member after a large payload). Consumers processing early parse events
therefore cannot label those events with their source object identity yet.

This module provides an opt-in correlation layer on top of the
backend-independent (prefix, event, value) triples produced by ijson.parse:

* Every target object gets a stable CorrelationRef when its start_map event
  is seen. The ref is attached to every event belonging to that object,
  including the early segments emitted before the late identifier arrives.
* When the configured identity member (by default 'id') is read as a scalar,
  its value is bound to the ref and the structural position of the identity
  member (prefix path, member ordinal, event index and whether it is the
  last member of the object) is recorded and optionally verified.
* The number of concurrently open correlation slots is bounded by budget.
  Objects opened beyond the budget receive the recognizable IdentityMissing
  marker with reason 'budget_exceeded' instead of a real ref, so overflow is
  explicit and never confused with a real identifier or None.
* record_correlation captures a full ordered CorrelationTrace. Every
  recorded event is joined back to the final identity of its source object
  after the stream completes, so the output sequence of several same-shaped
  objects can be recorded and verified without cross-talk between them.

The layer is purely additive and never materializes object payloads: only
small correlation metadata is retained per target object.
'''

from __future__ import annotations

import argparse
import dataclasses
import json
import sys
from decimal import Decimal
from pathlib import Path
from typing import Any, Callable, Iterable, Iterator, NamedTuple

__all__ = [
    'DEFAULT_IDENTITY_KEY',
    'DEFAULT_BUDGET',
    'DeferredIdentityError',
    'IdentityPositionError',
    'IdentityMissing',
    'MissingIdentity',
    'MISSING_IDENTITY',
    'MISSING',
    'is_identity_missing',
    'CorrelationRef',
    'CorrelationToken',
    'IdentityPosition',
    'IdentityRecord',
    'CorrelatedEvent',
    'CorrelationEvent',
    'RecordedEvent',
    'CorrelationTrace',
    'DeferredIdentityBinder',
    'IdentityCorrelator',
    'DeferredIdentityTracker',
    'correlate_events',
    'correlated_parse',
    'parse_correlated',
    'record_correlation',
    'record_sequence',
    'capture_sequence',
    'normalize_scalar',
    'cli_main',
]

DEFAULT_IDENTITY_KEY = 'id'
DEFAULT_BUDGET = 64


class DeferredIdentityError(Exception):
    '''Base class for deferred-identity correlation errors.'''


class IdentityPositionError(DeferredIdentityError):
    '''Raised when an identity member fails the configured position policy.'''


@dataclasses.dataclass(frozen=True)
class IdentityMissing:
    '''Recognizable marker for an object identity that could not be attached.

    The marker is falsy so generic identity-or-fallback handling keeps
    working, while is_identity_missing provides an explicit, unambiguous
    check.
    '''

    reason: str = 'unresolved'
    object_seq: int | None = None
    limit: int | None = None

    def __bool__(self) -> bool:
        return False

    def to_dict(self) -> dict[str, Any]:
        return {
            'type': 'identity_missing',
            'reason': self.reason,
            'object_seq': self.object_seq,
            'budget': self.limit,
        }


MISSING_IDENTITY = IdentityMissing(reason='missing')
MISSING = MISSING_IDENTITY
MissingIdentity = IdentityMissing


def is_identity_missing(value: Any) -> bool:
    '''Return True if value is an IdentityMissing marker.'''
    return isinstance(value, IdentityMissing)


@dataclasses.dataclass(frozen=True)
class CorrelationRef:
    '''Stable handle linking an event to the correlation slot of one object.

    object_seq is the 1-based ordinal of the target object among all target
    objects seen by the binder, in input order.
    '''

    object_seq: int

    def to_dict(self) -> dict[str, Any]:
        return {'type': 'correlation_ref', 'object_seq': self.object_seq}


CorrelationToken = CorrelationRef


@dataclasses.dataclass(frozen=True)
class IdentityPosition:
    '''Structural position of the identity member inside its source object.'''

    prefix: str
    path: tuple[str, ...]
    key: str
    member_index: int
    event_index: int
    value_event_index: int | None = None
    member_count: int | None = None
    is_last_member: bool | None = None
    verified: bool = True

    def to_dict(self) -> dict[str, Any]:
        return {
            'prefix': self.prefix,
            'path': list(self.path),
            'key': self.key,
            'member_index': self.member_index,
            'event_index': self.event_index,
            'value_event_index': self.value_event_index,
            'member_count': self.member_count,
            'is_last_member': self.is_last_member,
            'verified': self.verified,
        }


@dataclasses.dataclass
class IdentityRecord:
    '''Correlation state and resolved identity for one target object.'''

    object_seq: int
    prefix: str
    ref: Any
    identity: Any = None
    status: str = 'open'
    position: IdentityPosition | None = None
    degraded: bool = False
    observed_identity: Any = None

    def to_dict(self) -> dict[str, Any]:
        return {
            'object_seq': self.object_seq,
            'prefix': self.prefix,
            'ref': _ref_to_dict(self.ref),
            'identity': normalize_scalar(self.identity),
            'status': self.status,
            'position': self.position.to_dict() if self.position is not None else None,
            'degraded': self.degraded,
            'observed_identity': normalize_scalar(self.observed_identity),
        }


class CorrelatedEvent(NamedTuple):
    '''One parse event annotated with its source-object correlation.

    identity is the identity known at the moment the event was emitted; it
    is None for early events before the late identifier arrives. Use ref
    with DeferredIdentityBinder.identity_of or the finalized CorrelationTrace
    to resolve the retroactive binding.
    '''

    prefix: str
    event: str
    value: Any
    object_seq: int | None
    ref: Any
    identity: Any


CorrelationEvent = CorrelatedEvent


@dataclasses.dataclass(frozen=True)
class RecordedEvent:
    '''A recorded event with its final, retroactively resolved identity.'''

    seq: int
    prefix: str
    event: str
    value: Any
    object_seq: int | None
    ref: dict[str, Any] | None
    identity: Any

    def to_dict(self) -> dict[str, Any]:
        return {
            'seq': self.seq,
            'prefix': self.prefix,
            'event': self.event,
            'value': normalize_scalar(self.value),
            'object_seq': self.object_seq,
            'ref': self.ref,
            'identity': normalize_scalar(self.identity),
        }


@dataclasses.dataclass
class CorrelationTrace:
    '''Ordered recording of an entire correlated stream.'''

    events: list[RecordedEvent]
    objects: list[IdentityRecord]
    stats: dict[str, Any]

    def to_jsonable(self) -> dict[str, Any]:
        return {
            'format': 'ijson.deferred_identity.sequence/v1',
            'stats': self.stats,
            'objects': [record.to_dict() for record in self.objects],
            'events': [event.to_dict() for event in self.events],
        }

    def write_json(self, path: str | Path, *, indent: int = 2) -> Path:
        path = Path(path)
        path.write_text(
            json.dumps(self.to_jsonable(), ensure_ascii=False, indent=indent) + '\n',
            encoding='utf-8',
        )
        return path

    def identities(self) -> list[Any]:
        return [normalize_scalar(record.identity) for record in self.objects]


@dataclasses.dataclass
class _Frame:
    kind: str
    prefix: str
    record: IdentityRecord | None = None
    member_count: int = 0
    last_key: str | None = None
    identity_member_index: int | None = None
    identity_event_index: int | None = None
    identity_value_event_index: int | None = None
    identity_bound: bool = False
    degraded: bool = False


def _prefix_path(prefix: str) -> tuple[str, ...]:
    if not prefix:
        return ()
    return tuple(part for part in prefix.split('.') if part != '')


def normalize_scalar(value: Any) -> Any:
    '''Convert parser scalar values into JSON-native, serializable values.'''
    if isinstance(value, Decimal):
        if value == value.to_integral_value():
            return int(value)
        return float(value)
    if is_identity_missing(value) or isinstance(value, CorrelationRef):
        return value.to_dict()
    if isinstance(value, (str, int, float, bool)) or value is None:
        return value
    return str(value)


def _ref_to_dict(ref: Any) -> dict[str, Any] | None:
    if ref is None:
        return None
    if isinstance(ref, (CorrelationRef, IdentityMissing)):
        return ref.to_dict()
    return {'type': 'unknown_ref', 'value': str(ref)}


class DeferredIdentityBinder:
    '''State machine attaching late object identities to early events.

    Feed it (prefix, event, value) triples from ijson.parse via process;
    each call returns one CorrelatedEvent. The binder keeps the small
    correlation metadata needed to resolve refs after the late identifiers
    arrive.
    '''

    def __init__(
        self,
        identity_key: str = DEFAULT_IDENTITY_KEY,
        object_prefix: str | Callable[[str], bool] | None = None,
        budget: int | None = DEFAULT_BUDGET,
        require_identity: bool = False,
        verify_trailing: bool = False,
        on_violation: str = 'record',
    ) -> None:
        if budget is not None and (
            not isinstance(budget, int) or isinstance(budget, bool) or budget < 0
        ):
            raise ValueError('budget must be a non-negative int or None')
        if on_violation not in ('record', 'raise'):
            raise ValueError("on_violation must be 'record' or 'raise'")
        if object_prefix is not None and not isinstance(object_prefix, str) and not callable(
            object_prefix
        ):
            raise TypeError('object_prefix must be None, a str, or a callable')
        self.identity_key = identity_key
        self.object_prefix = object_prefix
        self.budget = budget
        self.require_identity = require_identity
        self.verify_trailing = verify_trailing
        self.on_violation = on_violation

        self._stack: list[_Frame] = []
        self.records: list[IdentityRecord] = []
        self.event_count = 0
        self.active_slots = 0
        self.bound_count = 0
        self.missing_count = 0
        self.budget_rejections = 0
        self.position_violations = 0

    def _is_target_prefix(self, prefix: str) -> bool:
        selector = self.object_prefix
        if selector is None:
            return True
        if isinstance(selector, str):
            return prefix == selector
        return bool(selector(prefix))

    def _nearest_target_frame(self) -> _Frame | None:
        for frame in reversed(self._stack):
            if frame.record is not None:
                return frame
        return None

    def _make_event(
        self, prefix: str, event: str, value: Any, frame: _Frame | None
    ) -> CorrelatedEvent:
        record = frame.record if frame is not None else None
        if record is None:
            return CorrelatedEvent(prefix, event, value, None, None, None)
        return CorrelatedEvent(
            prefix, event, value, record.object_seq, record.ref, record.identity
        )

    def record_for(self, ref: Any) -> IdentityRecord | None:
        '''Return the IdentityRecord referenced by ref.'''
        object_seq = None
        if isinstance(ref, CorrelationRef):
            object_seq = ref.object_seq
        elif isinstance(ref, IdentityMissing) and ref.object_seq is not None:
            object_seq = ref.object_seq
        if object_seq is None or not 1 <= object_seq <= len(self.records):
            return None
        return self.records[object_seq - 1]

    def identity_of(self, ref: Any) -> Any:
        '''Resolve a correlation ref to the final identity or missing marker.'''
        record = self.record_for(ref)
        if record is not None:
            return record.identity
        if isinstance(ref, IdentityMissing):
            return ref
        return None

    def stats(self) -> dict[str, Any]:
        return {
            'events_processed': self.event_count,
            'target_objects': len(self.records),
            'bound': self.bound_count,
            'missing': self.missing_count,
            'budget_rejections': self.budget_rejections,
            'position_violations': self.position_violations,
            'active_slots': self.active_slots,
            'budget': self.budget,
            'identity_key': self.identity_key,
        }

    def process(self, triple: tuple[str, str, Any]) -> CorrelatedEvent:
        '''Process one (prefix, event, value) triple and annotate it.'''
        prefix, event, value = triple
        index = self.event_count
        self.event_count += 1
        if event == 'start_map':
            return self._handle_start_map(prefix, value)
        if event == 'start_array':
            return self._handle_start_array(prefix, value)
        if event == 'end_map':
            return self._handle_end_map(prefix, value)
        if event == 'end_array':
            return self._handle_end_array(prefix, value)
        if event == 'map_key':
            return self._handle_map_key(prefix, value, index)
        return self._handle_scalar(prefix, event, value, index)

    def _handle_start_map(self, prefix: str, value: Any) -> CorrelatedEvent:
        frame = _Frame(kind='map', prefix=prefix)
        if self._is_target_prefix(prefix):
            object_seq = len(self.records) + 1
            if self.budget is not None and self.active_slots >= self.budget:
                marker = IdentityMissing(
                    reason='budget_exceeded', object_seq=object_seq, limit=self.budget
                )
                record = IdentityRecord(
                    object_seq=object_seq,
                    prefix=prefix,
                    ref=marker,
                    identity=marker,
                    status='budget_exceeded',
                    degraded=True,
                )
                self.budget_rejections += 1
            else:
                record = IdentityRecord(
                    object_seq=object_seq,
                    prefix=prefix,
                    ref=CorrelationRef(object_seq),
                    status='open',
                )
                self.active_slots += 1
            frame.record = record
            frame.degraded = record.degraded
            self.records.append(record)
        self._stack.append(frame)
        event_frame = frame if frame.record is not None else self._nearest_target_frame()
        return self._make_event(prefix, 'start_map', value, event_frame)

    def _handle_start_array(self, prefix: str, value: Any) -> CorrelatedEvent:
        self._stack.append(_Frame(kind='array', prefix=prefix))
        return self._make_event(prefix, 'start_array', value, self._nearest_target_frame())

    def _handle_map_key(self, prefix: str, value: Any, index: int) -> CorrelatedEvent:
        frame = self._stack[-1] if self._stack and self._stack[-1].kind == 'map' else None
        if frame is not None:
            frame.member_count += 1
            frame.last_key = value
            if (
                frame.record is not None
                and value == self.identity_key
                and frame.identity_member_index is None
            ):
                frame.identity_member_index = frame.member_count - 1
                frame.identity_event_index = index
                frame.record.position = IdentityPosition(
                    prefix=frame.prefix,
                    path=_prefix_path(frame.prefix),
                    key=value,
                    member_index=frame.member_count - 1,
                    event_index=index,
                )
        return self._make_event(prefix, 'map_key', value, self._nearest_target_frame())

    def _handle_scalar(
        self, prefix: str, event: str, value: Any, index: int
    ) -> CorrelatedEvent:
        frame = self._stack[-1] if self._stack and self._stack[-1].kind == 'map' else None
        if (
            frame is not None
            and frame.record is not None
            and frame.identity_member_index is not None
            and frame.identity_value_event_index is None
            and frame.last_key == self.identity_key
        ):
            frame.identity_value_event_index = index
            if frame.record.position is not None:
                frame.record.position = dataclasses.replace(
                    frame.record.position, value_event_index=index
                )
            if frame.degraded:
                # Budget exhausted: the late number is observed for diagnostics,
                # but correlation stays on the recognizable missing marker.
                frame.record.observed_identity = value
            else:
                frame.identity_bound = True
                frame.record.identity = value
                frame.record.status = 'bound'
                self.bound_count += 1
        return self._make_event(prefix, event, value, self._nearest_target_frame())

    def _handle_end_map(self, prefix: str, value: Any) -> CorrelatedEvent:
        frame = self._stack.pop() if self._stack else _Frame(kind='map', prefix=prefix)
        record = frame.record
        if record is not None:
            self._finalize_position(frame, prefix)
            if frame.degraded:
                record.status = 'budget_exceeded'
                self.missing_count += 1
            elif frame.identity_bound:
                record.status = 'bound'
            elif self.require_identity:
                record.status = 'identity_absent'
                record.identity = IdentityMissing(
                    reason='identity_absent', object_seq=record.object_seq
                )
                self.missing_count += 1
            else:
                record.status = 'unbound'
            if not frame.degraded:
                self.active_slots = max(0, self.active_slots - 1)
            event_frame = frame
        else:
            event_frame = self._nearest_target_frame()
        return self._make_event(prefix, 'end_map', value, event_frame)

    def _handle_end_array(self, prefix: str, value: Any) -> CorrelatedEvent:
        if self._stack and self._stack[-1].kind == 'array':
            self._stack.pop()
        return self._make_event(prefix, 'end_array', value, self._nearest_target_frame())

    def _finalize_position(self, frame: _Frame, prefix: str) -> None:
        record = frame.record
        if record is None or record.position is None or frame.identity_member_index is None:
            return
        is_last = frame.identity_member_index == frame.member_count - 1
        verified = is_last if self.verify_trailing else True
        record.position = dataclasses.replace(
            record.position,
            member_count=frame.member_count,
            is_last_member=is_last,
            verified=verified,
        )
        if self.verify_trailing and not is_last:
            self.position_violations += 1
            if self.on_violation == 'raise':
                raise IdentityPositionError(
                    'identity key %r in object at prefix %r is member %d of %d, '
                    'not the final member'
                    % (
                        self.identity_key,
                        prefix,
                        frame.identity_member_index + 1,
                        frame.member_count,
                    )
                )


IdentityCorrelator = DeferredIdentityBinder
DeferredIdentityTracker = DeferredIdentityBinder


def _parse_events(source: Any) -> Any:
    import ijson

    return ijson.parse(source)


def correlate_events(
    events: Iterable[tuple[str, str, Any]],
    binder: DeferredIdentityBinder | None = None,
    *,
    identity_key: str = DEFAULT_IDENTITY_KEY,
    object_prefix: str | Callable[[str], bool] | None = None,
    budget: int | None = DEFAULT_BUDGET,
    require_identity: bool = False,
    verify_trailing: bool = False,
    on_violation: str = 'record',
) -> Iterator[CorrelatedEvent]:
    '''Correlate an iterable of ijson.parse triples with a binder.

    A binder may be supplied to inspect resolution state after iteration;
    otherwise a new one is constructed from the keyword configuration.
    '''
    if binder is None:
        binder = DeferredIdentityBinder(
            identity_key=identity_key,
            object_prefix=object_prefix,
            budget=budget,
            require_identity=require_identity,
            verify_trailing=verify_trailing,
            on_violation=on_violation,
        )
    for triple in events:
        yield binder.process(triple)


def correlated_parse(
    source: Any,
    *,
    binder: DeferredIdentityBinder | None = None,
    **config: Any,
) -> Iterator[CorrelatedEvent]:
    '''Run ijson.parse over source and annotate its events.

    source accepts anything ijson.parse accepts (bytes, str or a binary
    file-like object; chunk iterables can be wrapped with ijson.from_iter).
    '''
    if binder is None:
        binder = DeferredIdentityBinder(**config)
    for triple in _parse_events(source):
        yield binder.process(triple)


parse_correlated = correlated_parse


def record_correlation(
    source: Any = None,
    events: Iterable[tuple[str, str, Any]] | None = None,
    *,
    binder: DeferredIdentityBinder | None = None,
    identity_key: str = DEFAULT_IDENTITY_KEY,
    object_prefix: str | Callable[[str], bool] | None = None,
    budget: int | None = DEFAULT_BUDGET,
    require_identity: bool = False,
    verify_trailing: bool = False,
    on_violation: str = 'record',
) -> CorrelationTrace:
    '''Consume a source or event iterable and record the full sequence.

    The returned CorrelationTrace contains one RecordedEvent per parser
    event, each joined to the final identity of its source object after the
    late identifiers have arrived.
    '''
    if events is None:
        if source is None:
            raise ValueError('record_correlation requires a source or events')
        events = _parse_events(source)
    if binder is None:
        binder = DeferredIdentityBinder(
            identity_key=identity_key,
            object_prefix=object_prefix,
            budget=budget,
            require_identity=require_identity,
            verify_trailing=verify_trailing,
            on_violation=on_violation,
        )

    recorded: list[RecordedEvent] = []
    for ordinal, triple in enumerate(events, start=1):
        correlated = binder.process(triple)
        recorded.append(
            RecordedEvent(
                seq=ordinal,
                prefix=correlated.prefix,
                event=correlated.event,
                value=correlated.value,
                object_seq=correlated.object_seq,
                ref=_ref_to_dict(correlated.ref),
                identity=None,
            )
        )

    identity_by_seq = {record.object_seq: record.identity for record in binder.records}
    finalized = [
        dataclasses.replace(
            event,
            identity=(
                identity_by_seq.get(event.object_seq)
                if event.object_seq is not None
                else None
            ),
        )
        for event in recorded
    ]
    return CorrelationTrace(
        events=finalized, objects=list(binder.records), stats=binder.stats()
    )


record_sequence = record_correlation
capture_sequence = record_correlation


def cli_main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog='python -m ijson.deferred_identity',
        description='Record ijson events with deferred object-identity correlation.',
    )
    parser.add_argument('--input', '-i', required=True, help='JSON input file')
    parser.add_argument(
        '--identity-key',
        default=DEFAULT_IDENTITY_KEY,
        help='Member carrying the late business identity (default: id)',
    )
    parser.add_argument(
        '--object-prefix',
        default=None,
        help='Exact ijson prefix of target objects (default: every map)',
    )
    parser.add_argument(
        '--budget',
        type=int,
        default=DEFAULT_BUDGET,
        help='Max concurrently open correlation slots (default: %(default)s)',
    )
    parser.add_argument(
        '--require-identity',
        action='store_true',
        help='Mark target objects without the identity key as missing',
    )
    parser.add_argument(
        '--verify-trailing',
        action='store_true',
        help='Record whether the identity member is the last member',
    )
    parser.add_argument('--on-violation', choices=('record', 'raise'), default='record')
    parser.add_argument('--out', '-o', default=None,
                        help='Write the recorded sequence as JSON (default: stdout)')
    parser.add_argument('--stats', action='store_true',
                        help='Print correlation statistics to stderr')
    args = parser.parse_args(argv)

    with Path(args.input).open('rb') as handle:
        trace = record_correlation(
            handle,
            identity_key=args.identity_key,
            object_prefix=args.object_prefix,
            budget=args.budget,
            require_identity=args.require_identity,
            verify_trailing=args.verify_trailing,
            on_violation=args.on_violation,
        )

    payload = json.dumps(trace.to_jsonable(), ensure_ascii=False, indent=2)
    if args.out:
        Path(args.out).write_text(payload + '\n', encoding='utf-8')
        print(
            'wrote %s: %d events, %d objects, %d bound, %d missing'
            % (
                args.out,
                len(trace.events),
                len(trace.objects),
                trace.stats['bound'],
                trace.stats['missing'],
            ),
            file=sys.stderr,
        )
    else:
        print(payload)
    if args.stats:
        print(json.dumps(trace.stats, ensure_ascii=False, sort_keys=True), file=sys.stderr)
    return 0


if __name__ == '__main__':
    raise SystemExit(cli_main())
