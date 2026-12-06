'''
Streaming resolution of short references against scoped lookup tables.

Scientific data exports often place a *unit table* before the bulk of a JSON
document, then store only a short identifier in each later record.  The same
document may also contain nested groups with their own unit tables, either
reusing the table from their enclosing object or replacing it with a new one.
Resolving those references with ``ijson.items`` is awkward because the table
and the records live at different, possibly nested paths, and loading the
whole document defeats the point of streaming.

This module implements a small event-state machine on top of
:func:`ijson.parse`.  It keeps only the tables that are currently in scope,
one table-entry builder and one record builder, so memory use is bounded by
the configured table occupancy and the size of a single record.

Document layout
---------------

By default the resolver recognises this shape (all names are configurable)::

    {
      "units": {
        "T1": {"symbol": "mV", "scale": 1.0},
        "T2": {"symbol": "A", "scale": 1.0}
      },
      "records": [
        {"sample": "a", "unit_id": "T1"},
        {"sample": "b", "unit_id": "T2"}
      ],
      "groups": [
        {
          "units": {"T1": {"symbol": "uV", "scale": 0.001}},
          "records": [{"sample": "c", "unit_id": "T1"}]
        }
      ]
    }

Every object is a scope.  An object without a ``units`` map reuses the table
from its enclosing scope.  An object that contains a ``units`` map installs a
replacement table for itself and all of its descendants.  This lets nested
groups reuse an outer table or replace it, and lets two sibling groups define
the same short identifier with different, independent meanings.  Passing
``inherit=True`` to :class:`ReferenceResolver` instead layers a nested table on
top of its parent, so identifiers not redefined locally still resolve.

Results
-------

Iterating over :meth:`ReferenceResolver.results` yields these immutable records,
in stream order:

``ResolvedRecord``
    A record whose reference was found.  ``record`` is a copy of the decoded
    object with the real unit attached under ``unit_key``; ``location`` points
    at the record and ``reference_location`` at the short identifier.

``UndefinedReference``
    A record whose short identifier is absent from the active table (or whose
    reference field is missing).  It carries both the record location and the
    reference location when one exists, so the offending record can be found
    without keeping the document around.

``BudgetExceeded``
    A table definition was dropped because adding it would exceed the table's
    explicit entry limit.  It carries the table path, identifier, limit,
    occupancy and the exact location of the rejected definition.

``InvalidRecord``
    A non-object element was found in a ``records`` array.  It cannot carry a
    reference field and is reported with its location instead of being
    silently skipped.

Locations
---------

A :class:`Location` has three complementary coordinates:

``path``
    A concrete JSONPath-like location with array indexes, for example
    ``$.records[2].unit_id`` (the document root is ``$``).

``prefix``
    The prefix as reported by ``ijson.parse``, for example
    ``records.item.unit_id``.  This is useful when comparing against ijson's
    own event stream.

``event_index``
    The zero-based ordinal of the parse event that produced the value.

Example
-------

::

    from ijson.references import resolve_references

    for result in resolve_references(open('export.json', 'rb')):
        if isinstance(result, ResolvedRecord):
            print(result.record['sample'], result.unit)
        elif isinstance(result, UndefinedReference):
            print('undefined at', result.reference_location)
        elif isinstance(result, BudgetExceeded):
            print('table full at', result.location)
'''

from collections.abc import Mapping as MappingABC
from typing import Any, Mapping, NamedTuple, Optional

import ijson
from ijson.common import ObjectBuilder

__all__ = [
    'BudgetExceeded',
    'InvalidRecord',
    'Location',
    'ReferenceResolver',
    'ResolvedRecord',
    'UndefinedReference',
    'resolve_references',
]


class Location(NamedTuple):
    '''Coordinates of a value inside the parsed document.'''
    path: str
    prefix: str
    event_index: int


class ResolvedRecord(NamedTuple):
    '''A record whose short reference was resolved against the active table.'''
    record: Mapping
    unit_id: Any
    unit: Any
    location: Location
    reference_location: Location
    unit_table_path: str


class UndefinedReference(NamedTuple):
    '''A record whose short reference is missing from the active table.'''
    record: Mapping
    unit_id: Any
    reason: str
    location: Location
    reference_location: Optional[Location]
    table_path: Optional[str]


class BudgetExceeded(NamedTuple):
    '''A table definition rejected because the table's entry limit was reached.'''
    table_path: str
    key: str
    limit: int
    occupants: int
    location: Location
    scope_path: str


class InvalidRecord(NamedTuple):
    '''A non-object element found in a records array.'''
    value: Any
    location: Location


_MISSING = object()


class _Scope:
    __slots__ = ('path', 'table', 'parent')

    def __init__(self, path, table, parent):
        self.path = path
        self.table = table
        self.parent = parent


class _Table:
    __slots__ = ('path', 'owner_path', 'parent', 'entries', 'limit')

    def __init__(self, path, owner_path, parent, limit):
        self.path = path
        self.owner_path = owner_path
        self.parent = parent
        self.entries = {}
        self.limit = limit

    def lookup(self, key):
        table = self
        while table is not None:
            if key in table.entries:
                return table.entries[key], table
            table = table.parent
        return _MISSING, None


class _Frame:
    __slots__ = (
        'kind', 'path', 'key', 'index', 'scope', 'table', 'is_table',
        'is_records', 'is_record', 'record_scope', 'builder',
        'record_start', 'field_locations', 'suppress', 'entry_key',
    )

    def __init__(self, kind, path, suppress=False):
        self.kind = kind
        self.path = path
        self.key = None
        self.index = 0
        self.scope = None
        self.table = None
        self.is_table = False
        self.is_records = False
        self.is_record = False
        self.record_scope = None
        self.builder = None
        self.record_start = None
        self.field_locations = {}
        self.suppress = suppress
        self.entry_key = None


class _Entry:
    __slots__ = ('table', 'key', 'builder', 'depth', 'location')

    def __init__(self, table, key, builder, location):
        self.table = table
        self.key = key
        self.builder = builder
        self.depth = 1
        self.location = location


def _child_path(path, key):
    if path == '$':
        return '$.' + str(key)
    return path + '.' + str(key)


def _item_path(path, index):
    return '%s[%d]' % (path, index)


class ReferenceResolver:
    '''Event-driven resolver of short identifiers against scoped tables.

    Parameters are deliberately explicit rather than inferred so that the
    resolver can be reused for exports whose field names differ from the
    defaults.  ``max_entries`` is the hard occupancy limit of each table's own
    dictionary; inherited entries are looked up through the parent chain and
    are not copied into children.  A table that reaches its limit keeps the
    definitions it already holds and reports each further definition as a
    :class:`BudgetExceeded` result.

    By default a nested ``units`` map replaces the enclosing table.  Pass
    ``inherit=True`` to layer the nested table instead, so identifiers it does
    not redefine still fall back to the enclosing table.
    '''

    def __init__(
        self,
        table_key='units',
        records_key='records',
        ref_key='unit_id',
        unit_key='unit',
        max_entries=1024,
        inherit=False,
        map_type=dict,
    ):
        if not isinstance(max_entries, int) or isinstance(max_entries, bool):
            raise TypeError('max_entries must be an integer or None')
        if max_entries is not None and max_entries < 0:
            raise ValueError('max_entries must be >= 0')
        self.table_key = table_key
        self.records_key = records_key
        self.ref_key = ref_key
        self.unit_key = unit_key
        self.max_entries = max_entries
        self.inherit = bool(inherit)
        self.map_type = map_type

    def __call__(self, source):
        return self.results(source)

    def results(self, source):
        '''Iterate over resolved records and locatable problem results.'''
        frames = []
        root_scope = _Scope('$', None, None)
        active_entry = None
        active_record = None

        def nearest_scope():
            for frame in reversed(frames):
                if frame.scope is not None:
                    return frame.scope
            return root_scope

        def feed_record(event, value):
            if active_record is not None:
                active_record.builder.event(event, value)

        def feed_active(event, value):
            if active_entry is not None:
                active_entry.builder.event(event, value)
            feed_record(event, value)

        def value_path(parent):
            if parent is None:
                return '$'
            if parent.kind == 'array':
                return _item_path(parent.path, parent.index)
            key = parent.entry_key if parent.is_table and active_entry is None else parent.key
            return _child_path(parent.path, key)

        def register(table, key, value, location, scope_path):
            if key in table.entries:
                table.entries[key] = value
                return None
            if table.limit is not None and len(table.entries) >= table.limit:
                return BudgetExceeded(
                    table.path, str(key), table.limit,
                    len(table.entries), location, scope_path,
                )
            table.entries[key] = value
            return None

        def finish_record(frame):
            record = frame.builder.value
            scope = frame.record_scope
            table = scope.table if scope else None
            if not isinstance(record, MappingABC):
                yield InvalidRecord(record, frame.record_start)
                return
            unit_id = record.get(self.ref_key, _MISSING)
            reference_location = frame.field_locations.get(self.ref_key)
            if unit_id is _MISSING:
                yield UndefinedReference(
                    record, None, 'missing_ref_field', frame.record_start,
                    None, table.path if table else None,
                )
                return
            if table is None:
                yield UndefinedReference(
                    record, unit_id, 'no_table', frame.record_start,
                    reference_location, None,
                )
                return
            try:
                unit, source_table = table.lookup(unit_id)
            except TypeError:
                unit, source_table = _MISSING, None
            if unit is _MISSING:
                yield UndefinedReference(
                    record, unit_id, 'not_in_table', frame.record_start,
                    reference_location, table.path,
                )
                return
            delivered = dict(record)
            if self.unit_key is not None:
                delivered[self.unit_key] = unit
            yield ResolvedRecord(
                delivered, unit_id, unit, frame.record_start,
                reference_location or frame.record_start, source_table.path,
            )

        for event_index, (prefix, event, value) in enumerate(ijson.parse(source)):
            parent = frames[-1] if frames else None

            if event == 'map_key':
                if parent is not None:
                    if parent.is_table and active_entry is None:
                        parent.entry_key = value
                    else:
                        parent.key = value
                feed_active(event, value)
                continue

            if event in ('start_map', 'start_array'):
                path = value_path(parent)
                location = Location(path, prefix, event_index)

                if parent is not None and parent.kind == 'array':
                    parent.index += 1

                # A value directly inside a table map is one table definition.
                if parent is not None and parent.is_table and active_entry is None:
                    feed_record(event, value)
                    entry = _Entry(
                        parent.table, parent.entry_key,
                        ObjectBuilder(map_type=self.map_type), location,
                    )
                    entry.builder.event(event, value)
                    frame = _Frame('map' if event == 'start_map' else 'array', path, suppress=True)
                    frames.append(frame)
                    active_entry = entry
                    continue

                if active_entry is not None:
                    feed_active(event, value)
                    active_entry.depth += 1
                    frame = _Frame('map' if event == 'start_map' else 'array', path, suppress=True)
                    frames.append(frame)
                    continue

                # Inside a record only the record builder needs the events;
                # nested 'units'/'records' keys are regular record data.
                if active_record is not None:
                    if parent is active_record and parent.key == self.ref_key:
                        parent.field_locations[self.ref_key] = location
                    feed_record(event, value)
                    frame = _Frame('map' if event == 'start_map' else 'array', path, suppress=True)
                    frames.append(frame)
                    continue

                is_table = (
                    event == 'start_map'
                    and parent is not None
                    and parent.kind == 'map'
                    and parent.key == self.table_key
                    and not parent.suppress
                )
                is_record = (
                    event == 'start_map'
                    and parent is not None
                    and parent.kind == 'array'
                    and parent.is_records
                    and not parent.suppress
                )

                if is_table:
                    inherited = parent.scope.table if self.inherit and parent.scope else None
                    table = _Table(location.path, parent.path, inherited, self.max_entries)
                    parent.scope.table = table
                    frame = _Frame('map', path)
                    frame.is_table = True
                    frame.table = table
                    frames.append(frame)
                    continue

                parent_scope = nearest_scope()
                frame = _Frame('map' if event == 'start_map' else 'array', path)
                if event == 'start_map':
                    frame.scope = _Scope(path, parent_scope.table, parent_scope)
                if event == 'start_array':
                    frame.is_records = (
                        parent is not None
                        and parent.kind == 'map'
                        and parent.key == self.records_key
                        and not parent.suppress
                    )
                if is_record:
                    frame.is_record = True
                    frame.record_scope = parent_scope
                    frame.builder = ObjectBuilder(map_type=self.map_type)
                    frame.record_start = location
                    frame.builder.event(event, value)
                    active_record = frame
                frames.append(frame)
                continue

            if event in ('end_map', 'end_array'):
                if active_entry is not None:
                    feed_active(event, value)
                    active_entry.depth -= 1
                    finished = active_entry if active_entry.depth == 0 else None
                    if frames:
                        frames.pop()
                    if finished is not None:
                        active_entry = None
                        problem = register(
                            finished.table, finished.key, finished.builder.value,
                            finished.location, finished.table.owner_path,
                        )
                        if problem is not None:
                            yield problem
                    continue

                if parent is not None and parent.is_record:
                    feed_record(event, value)
                    frames.pop()
                    active_record = None
                    yield from finish_record(parent)
                    continue

                if active_record is not None:
                    feed_record(event, value)
                if frames:
                    frames.pop()
                continue

            # Scalar value.
            path = value_path(parent)
            location = Location(path, prefix, event_index)
            if parent is not None and parent.kind == 'array':
                parent.index += 1

            if parent is not None and parent.is_table and active_entry is None:
                feed_record(event, value)
                problem = register(
                    parent.table, parent.entry_key, value, location,
                    parent.table.owner_path,
                )
                if problem is not None:
                    yield problem
                continue

            if active_entry is not None:
                feed_active(event, value)
                continue

            if active_record is not None:
                if parent is active_record and parent.key == self.ref_key:
                    parent.field_locations[self.ref_key] = location
                feed_record(event, value)
                continue

            if parent is not None and parent.kind == 'array' and parent.is_records:
                yield InvalidRecord(value, location)
                continue


def resolve_references(source, **kwargs):
    '''One-shot convenience wrapper around :class:`ReferenceResolver`.

    ``source`` is any input accepted by :func:`ijson.parse` (a binary file,
    ``bytes``, an iterable, etc.).  Keyword arguments are forwarded to
    :class:`ReferenceResolver`.
    '''
    return ReferenceResolver(**kwargs).results(source)
