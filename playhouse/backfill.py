"""Resumable, dependency-aware backfills for SQLite databases.

This module is intended for the common migration pattern where a new table
(for example, a station mapping derived from route history) must be populated
from an existing table, but some rows refer to nodes that are not available
until a later upgrade step.

The backfiller:

* reads source rows in stable order using the model's primary key (including
  :class:`~peewee.CompositeKey` models);
* records a per-row checkpoint in the same transaction as the target writes;
* tolerates dependencies arriving out of order by deferring rows until their
  dependencies have been written;
* reports cycles and unresolvable references with the exact keys and edges;
* verifies the versions of rows that were processed on a previous run so that
  concurrent edits can be located rather than silently overwritten.

Example::

    from playhouse.backfill import SQLiteBackfiller

    def dependencies(row):
        if row.upstream_station_id is None:
            return ()
        return [(row.line_id, row.upstream_station_id)]

    def write_mapping(row, deps, ctx):
        # Use the application's normal write entry-point, not raw SQL.
        StationMapping.record(
            line_id=row.line_id,
            station_id=row.station_id,
            upstream_line_id=deps[0][0] if deps else None,
            upstream_station_id=deps[0][1] if deps else None,
            version=row.version)

    result = SQLiteBackfiller(
        RouteHistory,
        StationMapping,
        version_field='version',
        dependencies=dependencies,
        apply=write_mapping,
        segment_size=2).run()

After an exception, calling ``run()`` again resumes at the last committed
segment.  A row is only marked complete after its target write has succeeded.
"""
import base64
import datetime
import decimal
import functools
import inspect
import json
import operator
import time
import uuid

from peewee import CompositeKey
from peewee import Database
from peewee import Field
from peewee import IntegerField
from peewee import Model
from peewee import TextField


__all__ = [
    'BackfillError', 'BackfillGraphError', 'BackfillCycleError',
    'BackfillReferenceError', 'BackfillUnresolvedReferenceError',
    'BackfillConflict', 'BackfillConflictError', 'BackfillResult',
    'BackfillContext', 'SQLiteBackfiller', 'Backfill', 'Backfiller',
    'BackfillRunner', 'backfill', 'run_backfill',
]


class BackfillError(Exception):
    """Base-class for errors raised by the backfiller."""


class BackfillGraphError(BackfillError):
    """Raised when pending dependencies contain cycles or missing edges."""

    def __init__(self, message, keys=None, edges=None, cycles=None,
                 missing=None):
        self.keys = list(keys or ())
        self.edges = list(edges or ())
        self.cycles = list(cycles or ())
        self.missing = dict(missing or {})

        lines = [message]
        if self.keys:
            lines.append('Keys:')
            lines.extend('  %s' % _format_key(key) for key in self.keys)
        if self.edges:
            lines.append('Edges:')
            lines.extend('  %s -> %s' % (_format_key(a), _format_key(b))
                         for a, b in self.edges)
        if self.cycles:
            lines.append('Cycles:')
            lines.extend('  %s' % ' -> '.join(_format_key(k) for k in cycle)
                         for cycle in self.cycles)
        if self.missing:
            lines.append('Unresolved references:')
            for dep, dependents in sorted(self.missing.items(),
                                          key=lambda item: repr(item[0])):
                lines.append('  %s referenced by %s' % (
                    _format_key(dep),
                    ', '.join(_format_key(k) for k in dependents)))

        super(BackfillGraphError, self).__init__('\n'.join(lines))


class BackfillCycleError(BackfillGraphError):
    """Raised when the pending dependency graph contains a cycle."""


class BackfillUnresolvedReferenceError(BackfillGraphError):
    """Raised when a dependency cannot be found or resolved."""


# A descriptive alias used by some callers.
BackfillReferenceError = BackfillUnresolvedReferenceError


class BackfillConflict(object):
    """A version mismatch for a row processed on an earlier run."""

    __slots__ = ('key', 'kind', 'expected', 'actual')

    def __init__(self, key, kind, expected, actual):
        self.key = tuple(key)
        self.kind = kind
        self.expected = expected
        self.actual = actual

    def __iter__(self):
        return iter((self.key, self.kind, self.expected, self.actual))

    def __repr__(self):
        return 'BackfillConflict(%r, %r, %r, %r)' % (
            self.key, self.kind, self.expected, self.actual)


class BackfillConflictError(BackfillError):
    """Raised when previously processed rows have been changed."""

    def __init__(self, conflicts):
        self.conflicts = list(conflicts)
        self.keys = [conflict.key for conflict in self.conflicts]

        lines = ['Backfill conflict detected for %d row(s):' % len(self.keys)]
        for conflict in self.conflicts:
            lines.append('  %s: %s (expected %r, found %r)' % (
                _format_key(conflict.key), conflict.kind,
                conflict.expected, conflict.actual))
        super(BackfillConflictError, self).__init__('\n'.join(lines))


class BackfillResult(object):
    """Summary returned by :meth:`SQLiteBackfiller.run`."""

    def __init__(self, run_name, processed, pending, segments, resumed,
                 complete, applied=0):
        self.run_name = run_name
        self.processed = processed
        self.pending = pending
        self.segments = segments
        self.resumed = resumed
        self.complete = complete
        self.applied = applied

    @property
    def deferred(self):
        return self.pending

    def as_dict(self):
        return {
            'run_name': self.run_name,
            'processed': self.processed,
            'pending': self.pending,
            'segments': self.segments,
            'resumed': self.resumed,
            'complete': self.complete,
            'applied': self.applied,
        }

    to_dict = as_dict

    def __repr__(self):
        return ('BackfillResult(run_name=%r, processed=%r, pending=%r, '
                'segments=%r, resumed=%r, complete=%r, applied=%r)' % (
                    self.run_name, self.processed, self.pending,
                    self.segments, self.resumed, self.complete,
                    self.applied))


class BackfillContext(object):
    """Per-row context passed to ``apply`` and dependency callbacks."""

    __slots__ = ('backfiller', 'run_name', 'key', 'dependencies', 'segment')

    def __init__(self, backfiller, key, dependencies, segment=None):
        self.backfiller = backfiller
        self.run_name = backfiller.name
        self.key = tuple(key)
        self.dependencies = list(dependencies)
        self.segment = segment


class _CheckpointBase(Model):
    run_name = TextField(primary_key=True)
    status = TextField(default='new')
    last_key = TextField(null=True)
    processed = IntegerField(default=0)
    deferred = IntegerField(default=0)
    segments = IntegerField(default=0)
    created_at = IntegerField(default=0)
    updated_at = IntegerField(default=0)

    class Meta:
        legacy_table_names = False


class _ProgressBase(Model):
    run_name = TextField()
    key_json = TextField()
    status = TextField(default='pending')
    source_version = TextField(null=True)
    output_version = TextField(null=True)
    deps_json = TextField(default='[]')
    created_at = IntegerField(default=0)
    updated_at = IntegerField(default=0)

    class Meta:
        legacy_table_names = False
        primary_key = CompositeKey('run_name', 'key_json')
        indexes = ((('run_name', 'status'), False),)


def _model_for_base(base, database, table_name):
    meta = type('Meta', (object,), {
        'database': database,
        'table_name': table_name,
        'legacy_table_names': False,
    })
    return type(base.__name__, (base,), {
        'Meta': meta,
        '__module__': __name__,
    })


def _encode_value(value):
    """Encode a key/version value to a JSON-friendly tagged object."""
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    if isinstance(value, bytes):
        return {'__type__': 'bytes',
                'value': base64.b64encode(value).decode('ascii')}
    if isinstance(value, datetime.datetime):
        return {'__type__': 'datetime', 'value': value.isoformat()}
    if isinstance(value, datetime.date):
        return {'__type__': 'date', 'value': value.isoformat()}
    if isinstance(value, datetime.time):
        return {'__type__': 'time', 'value': value.isoformat()}
    if isinstance(value, decimal.Decimal):
        return {'__type__': 'decimal', 'value': str(value)}
    if isinstance(value, uuid.UUID):
        return {'__type__': 'uuid', 'value': str(value)}
    if isinstance(value, (tuple, list)):
        return {'__type__': 'tuple',
                'value': [_encode_value(item) for item in value]}
    return {'__type__': 'str', 'value': str(value)}


def _decode_value(value):
    if not isinstance(value, dict):
        return value
    kind = value.get('__type__')
    raw = value.get('value')
    if kind == 'bytes':
        return base64.b64decode(raw.encode('ascii'))
    if kind == 'datetime':
        return datetime.datetime.fromisoformat(raw)
    if kind == 'date':
        return datetime.date.fromisoformat(raw)
    if kind == 'time':
        return datetime.time.fromisoformat(raw)
    if kind == 'decimal':
        return decimal.Decimal(raw)
    if kind == 'uuid':
        return uuid.UUID(raw)
    if kind == 'tuple':
        return tuple(_decode_value(item) for item in raw)
    return raw


def _encode_key(key):
    return json.dumps([_encode_value(item) for item in key],
                      sort_keys=True, separators=(',', ':'))


def _decode_key(value):
    return tuple(_decode_value(item) for item in json.loads(value))


def _encode_version(value):
    return json.dumps(_encode_value(value), sort_keys=True,
                      separators=(',', ':'))


def _format_key(key):
    return '(%s)' % ', '.join(repr(item) for item in key)


def _sort_key(key):
    return repr(tuple(key))


def _callable_positional_count(fn):
    try:
        signature = inspect.signature(fn)
    except (TypeError, ValueError):
        return None

    count = 0
    for param in signature.parameters.values():
        if param.kind in (param.POSITIONAL_ONLY, param.POSITIONAL_OR_KEYWORD):
            count += 1
        elif param.kind == param.VAR_POSITIONAL:
            return None
    return count


def _invoke(fn, *args):
    """Invoke ``fn`` with as many arguments as it can accept."""
    count = _callable_positional_count(fn)
    if count is None:
        return fn(*args)
    return fn(*args[:count])


class SQLiteBackfiller(object):
    """Populate a target table from a dependency-ordered source table.

    :param source: Source model.  Its primary key may be a
        :class:`~peewee.CompositeKey`.
    :param target: Optional target model.  When supplied, the default writer
        copies matching fields using the model API.
    :param database: Database to use.  Defaults to the source model's database.
    :param key_fields: Names of the stable key fields.  Defaults to the model's
        primary key fields.
    :param version_field: Field used to detect concurrent changes to source
        rows.  If omitted, a fingerprint of all source field values is used.
    :param target_version_field: Optional version field on the target model.
        When set, changes made to already-processed target rows are conflicts.
    :param target_key_fields: Optional key fields on the target model, for a
        target whose primary key is not the same as the source key.
    :param dependencies: Callable accepting ``(row[, context])`` and returning
        zero or more dependency keys.  May also be a field name or a sequence
        of field names.
    :param apply: Callable accepting ``(row, deps[, context])`` that writes the
        target row.  Use this to call the application's normal write entry
        point.  It must use the same database/transaction.  If omitted,
        ``target`` and ``mapping`` are used.
    :param mapping: Callable or dictionary used to build target values when
        using the default writer.
    :param dependency_exists: Optional callable accepting ``(key[, context])``
        and returning true when a dependency exists outside the source table.
    :param resolve_dependency: Optional callable accepting ``(key[, context])``
        and returning true, a source model instance, or a key.
    :param segment_size: Number of source rows scanned per transaction.
    :param checkpoint_table: Name for the checkpoint table.
    :param progress_table: Name for the per-row progress table.
    :param name: Logical run name.  Defaults to ``source->target``.
    :param skip_existing: If true, rows already present in the target are
        marked complete without calling ``apply``.
    :param verify_versions: Verify previously processed rows before resuming.
    """

    def __init__(self, *args, **kwargs):
        source = kwargs.pop('source', None)
        target = kwargs.pop('target', None)
        database = kwargs.pop('database', None) or kwargs.pop('db', None)

        if args:
            if isinstance(args[0], Database):
                database = args[0]
                if len(args) > 1:
                    source = args[1]
                if len(args) > 2:
                    target = args[2]
                if len(args) > 3:
                    raise TypeError('Too many positional arguments.')
            else:
                source = args[0]
                if len(args) > 1:
                    target = args[1]
                if len(args) > 2:
                    database = args[2]
                if len(args) > 3:
                    raise TypeError('Too many positional arguments.')

        if source is None:
            source = (kwargs.pop('model', None) or
                      kwargs.pop('source_model', None))
        if target is None:
            target = kwargs.pop('target_model', None) or \
                kwargs.pop('mapping_model', None) or \
                kwargs.pop('destination', None)

        mapping = kwargs.pop('mapping', None)
        if target is None and isinstance(mapping, type) and \
                issubclass(mapping, Model):
            target = mapping
            mapping = None

        dependencies = kwargs.pop('dependencies', None)
        if dependencies is None:
            dependencies = kwargs.pop('dependency', None)
        if dependencies is None:
            dependencies = kwargs.pop('parent', None)
        if dependencies is None:
            dependencies = kwargs.pop('depends_on', None)
        if dependencies is None:
            dependencies = kwargs.pop('parent_field', None)

        apply = kwargs.pop('apply', None)
        if apply is None:
            apply = kwargs.pop('write', None)
        if apply is None:
            apply = kwargs.pop('writer', None)
        if apply is None:
            apply = kwargs.pop('on_row', None)
        if apply is None:
            apply = kwargs.pop('write_fn', None)

        if not isinstance(source, type) or not issubclass(source, Model):
            raise TypeError('source must be a peewee Model class.')
        if target is not None and (not isinstance(target, type) or
                                   not issubclass(target, Model)):
            raise TypeError('target must be a peewee Model class.')

        if database is None:
            database = source._meta.database
        if database is None:
            raise ValueError('No database configured for the source model.')

        key_fields = (kwargs.pop('key_fields', None) or
                      kwargs.pop('keys', None) or
                      kwargs.pop('primary_key', None) or
                      kwargs.pop('key', None))
        if isinstance(key_fields, CompositeKey):
            key_fields = key_fields.field_names
        if key_fields is None:
            pk = source._meta.primary_key
            if isinstance(pk, CompositeKey):
                key_fields = pk.field_names
            elif pk is not False:
                key_fields = (pk.name,)
            else:
                raise ValueError('Source model has no primary key.')
        elif isinstance(key_fields, str):
            key_fields = (key_fields,)
        key_fields = tuple(field.name if isinstance(field, Field) else field
                           for field in key_fields)
        if not key_fields:
            raise ValueError('At least one key field is required.')

        missing_keys = [name for name in key_fields
                        if name not in source._meta.fields]
        if missing_keys:
            raise ValueError('Unknown key field(s): %s.' %
                             ', '.join(missing_keys))

        self.source = source
        self.target = target
        self.database = database
        self.key_fields = key_fields
        self._key_fields = tuple(source._meta.fields[name]
                                 for name in key_fields)

        target_key_fields = (kwargs.pop('target_key_fields', None) or
                             kwargs.pop('target_keys', None))
        if target_key_fields is not None:
            if isinstance(target_key_fields, CompositeKey):
                target_key_fields = target_key_fields.field_names
            elif isinstance(target_key_fields, str):
                target_key_fields = (target_key_fields,)
            target_key_fields = tuple(
                field.name if isinstance(field, Field) else field
                for field in target_key_fields)
            if target is None:
                raise ValueError('target_key_fields requires a target model.')
            unknown = [name for name in target_key_fields
                       if name not in target._meta.fields]
            if unknown:
                raise ValueError('Unknown target key field(s): %s.' %
                                 ', '.join(unknown))
        self._explicit_target_key_fields = target_key_fields

        source_version_supplied = any(
            name in kwargs for name in
            ('version_field', 'version_column', 'version'))
        target_version_supplied = any(
            name in kwargs for name in
            ('target_version_field', 'target_version_column'))
        self.version_field = (kwargs.pop('version_field', None) or
                              kwargs.pop('version_column', None) or
                              kwargs.pop('version', None))
        if isinstance(self.version_field, Field):
            self.version_field = self.version_field.name
        if not source_version_supplied and 'version' in source._meta.fields:
            self.version_field = 'version'
        if (self.version_field and
                self.version_field not in source._meta.fields):
            raise ValueError('Unknown version field: %s.' %
                             self.version_field)
        self.target_version_field = (
            kwargs.pop('target_version_field', None) or
            kwargs.pop('target_version_column', None))
        if isinstance(self.target_version_field, Field):
            self.target_version_field = self.target_version_field.name
        if (not target_version_supplied and target is not None and
                'version' in target._meta.fields):
            self.target_version_field = 'version'

        self.dependencies = dependencies
        transform = kwargs.pop('transform', None)
        self.apply = apply
        self.mapping = mapping if mapping is not None else transform
        self.dependency_exists = kwargs.pop('dependency_exists', None)
        self.resolve_dependency = kwargs.pop('resolve_dependency', None)

        self.segment_size = int(kwargs.pop('segment_size', None) or
                                kwargs.pop('batch_size', None) or
                                kwargs.pop('chunk_size', None) or
                                kwargs.pop('page_size', None) or 100)
        if self.segment_size <= 0:
            raise ValueError('segment_size must be greater than zero.')

        self.skip_existing = bool(kwargs.pop('skip_existing', False))
        self.verify_versions = bool(kwargs.pop('verify_versions', True))
        self.max_conflicts = int(kwargs.pop('max_conflicts', 100))
        self.force_restart = bool(kwargs.pop('force_restart', False))

        checkpoint_table = kwargs.pop('checkpoint_table', None) or \
            kwargs.pop('checkpoint_table_name', None) or \
            '%s_backfill_checkpoint' % source._meta.table_name
        progress_table = kwargs.pop('progress_table', None) or \
            kwargs.pop('progress_table_name', None) or \
            '%s_backfill_progress' % source._meta.table_name

        self.name = kwargs.pop('name', None) or kwargs.pop('run_name', None)
        if self.name is None:
            suffix = ('->%s' % target._meta.table_name
                      if target is not None else '')
            self.name = '%s%s' % (source._meta.table_name, suffix)

        if kwargs:
            raise TypeError('Unexpected keyword argument(s): %s.' %
                            ', '.join(sorted(kwargs)))

        self.Checkpoint = _model_for_base(
            _CheckpointBase, database, checkpoint_table)
        self.Progress = _model_for_base(
            _ProgressBase, database, progress_table)
        self.checkpoint_table = checkpoint_table
        self.progress_table = progress_table
        self.checkpoint_model = self.Checkpoint
        self.progress_model = self.Progress
        self._storage_ready = False
        self._source_cache = {}
        self._target_cache = {}

    # -- storage -----------------------------------------------------------

    def _ensure_storage(self):
        if self._storage_ready:
            return
        self.database.create_tables([self.Checkpoint, self.Progress],
                                    safe=True)
        self._storage_ready = True

    def _load_checkpoint(self):
        checkpoint = self.Checkpoint.get_or_none(
            self.Checkpoint.run_name == self.name)
        if checkpoint is None:
            now = int(time.time())
            checkpoint = self.Checkpoint.create(
                run_name=self.name, status='new', created_at=now,
                updated_at=now)
        return checkpoint

    def _reset_checkpoint(self):
        self.Progress.delete().where(
            self.Progress.run_name == self.name).execute()
        checkpoint = self._load_checkpoint()
        now = int(time.time())
        checkpoint.status = 'new'
        checkpoint.last_key = None
        checkpoint.processed = 0
        checkpoint.deferred = 0
        checkpoint.segments = 0
        checkpoint.updated_at = now
        checkpoint.save()
        return checkpoint

    def _count_done(self):
        return (self.Progress.select()
                .where((self.Progress.run_name == self.name) &
                       (self.Progress.status == 'done'))
                .count())

    def _count_pending(self):
        return (self.Progress.select()
                .where((self.Progress.run_name == self.name) &
                       (self.Progress.status == 'pending'))
                .count())

    def _count_source(self):
        return self.source.select().count()

    # -- keys / versions ---------------------------------------------------

    def _row_key(self, row):
        return tuple(getattr(row, name) for name in self.key_fields)

    def _model_key(self, instance):
        return tuple(getattr(instance, field.name)
                     for field in instance._meta.get_primary_keys())

    def _source_version(self, row):
        if self.version_field:
            value = getattr(row, self.version_field)
        else:
            value = tuple(getattr(row, field.name)
                          for field in self.source._meta.sorted_fields)
        return _encode_version(value)

    def _target_version(self, row):
        if row is None or not self.target_version_field:
            return None
        value = getattr(row, self.target_version_field)
        return _encode_version(value)

    def _source_conditions(self, key):
        if len(key) != len(self._key_fields):
            return None
        return functools.reduce(operator.and_, [
            field == value
            for field, value in zip(self._key_fields, key)])

    def _get_source(self, key):
        key = tuple(key)
        cache_key = _encode_key(key)
        if cache_key not in self._source_cache:
            condition = self._source_conditions(key)
            if condition is None:
                row = None
            else:
                row = self.source.get_or_none(condition)
            self._source_cache[cache_key] = row
        return self._source_cache[cache_key]

    def _target_key_fields(self):
        if self.target is None:
            return ()
        if self._explicit_target_key_fields is not None:
            return tuple(self.target._meta.fields[name]
                         for name in self._explicit_target_key_fields)
        return tuple(self.target._meta.get_primary_keys())

    def _target_conditions(self, key):
        fields = self._target_key_fields()
        if not fields or len(fields) != len(key):
            return None
        return functools.reduce(operator.and_, [
            field == value for field, value in zip(fields, key)])

    def _get_target(self, key):
        if self.target is None:
            return None
        cache_key = _encode_key(key)
        if cache_key not in self._target_cache:
            condition = self._target_conditions(key)
            row = (self.target.get_or_none(condition)
                   if condition is not None else None)
            self._target_cache[cache_key] = row
        return self._target_cache[cache_key]

    def _target_has(self, key):
        return self._get_target(key) is not None

    # -- dependencies ------------------------------------------------------

    def _normalize_key(self, value):
        if isinstance(value, Model):
            return self._model_key(value)
        if isinstance(value, dict):
            return tuple(value.get(name) for name in self.key_fields)
        if isinstance(value, (tuple, list)):
            return tuple(value)
        return (value,)

    def _normalize_dependencies(self, value):
        if value is None:
            return []
        if isinstance(value, Model):
            return [self._model_key(value)]
        if isinstance(value, dict):
            return [self._normalize_key(value)]
        if isinstance(value, (tuple, list)) or (
                hasattr(value, '__iter__') and
                not isinstance(value, (str, bytes))):
            value = list(value)
            if not value:
                return []
            simple = all(not isinstance(item, (tuple, list, dict, Model))
                         for item in value)
            if simple and len(value) == len(self.key_fields):
                return [tuple(value)]
            keys = []
            for item in value:
                keys.extend(self._normalize_dependencies(item))
            return keys
        return [(value,)]

    def _row_dependencies(self, row, context=None):
        spec = self.dependencies
        if spec is None:
            return []
        if callable(spec):
            value = _invoke(spec, row, context)
        elif isinstance(spec, str):
            value = getattr(row, spec, None)
        elif isinstance(spec, (tuple, list)) and \
                all(isinstance(item, str) for item in spec):
            value = [getattr(row, name) for name in spec]
        else:
            value = spec

        keys = []
        seen = set()
        for key in self._normalize_dependencies(value):
            key = tuple(key)
            marker = _encode_key(key)
            if marker not in seen:
                seen.add(marker)
                keys.append(key)
        return keys

    def _dependency_state(self, key, own_key):
        key = tuple(key)
        if key == own_key:
            return 'pending'

        record = self.Progress.get_or_none(
            (self.Progress.run_name == self.name) &
            (self.Progress.key_json == _encode_key(key)))
        if record is not None:
            return record.status

        if self._target_has(key):
            return 'done'

        context = BackfillContext(self, own_key, [key])
        if self.dependency_exists is not None:
            if _invoke(self.dependency_exists, key, context):
                return 'done'

        if self.resolve_dependency is not None:
            resolved = _invoke(self.resolve_dependency, key, context)
            if resolved:
                if isinstance(resolved, Model):
                    resolved_key = self._model_key(resolved)
                    record = self._progress(resolved_key)
                    if record is not None and record.status == 'done':
                        return 'done'
                    return 'pending'
                if isinstance(resolved, (tuple, list)) and \
                        tuple(resolved) != key:
                    record = self._progress(tuple(resolved))
                    if record is not None and record.status == 'done':
                        return 'done'
                    return 'pending'
                return 'done'

        if self._get_source(key) is not None:
            return 'pending'
        return 'missing'

    # -- progress ----------------------------------------------------------

    def _progress(self, key):
        return self.Progress.get_or_none(
            (self.Progress.run_name == self.name) &
            (self.Progress.key_json == _encode_key(key)))

    def _register_row(self, row):
        key = self._row_key(row)
        key_json = _encode_key(key)
        now = int(time.time())
        version = self._source_version(row)
        record = self.Progress.get_or_none(
            (self.Progress.run_name == self.name) &
            (self.Progress.key_json == key_json))

        if record is not None:
            if record.source_version != version:
                raise BackfillConflictError([BackfillConflict(
                    key, 'source_changed', record.source_version, version)])
            if record.status == 'pending':
                deps = self._row_dependencies(row)
                record.deps_json = json.dumps(
                    [_encode_key(dep) for dep in deps],
                    separators=(',', ':'))
                record.updated_at = now
                record.save()
            return record

        deps = self._row_dependencies(row)
        status = 'pending'
        output_version = None
        if self.skip_existing and self._target_has(key):
            status = 'done'
            output_version = self._target_version(self._get_target(key))

        return self.Progress.create(
            run_name=self.name,
            key_json=key_json,
            status=status,
            source_version=version,
            output_version=output_version,
            deps_json=json.dumps([_encode_key(dep) for dep in deps],
                                 separators=(',', ':')),
            created_at=now,
            updated_at=now)

    def _mark_done(self, record, key, row):
        result = None
        context = BackfillContext(self, key, self._decode_dependencies(record))
        if self.apply is not None:
            result = _invoke(self.apply, row, context.dependencies, context)
        else:
            result = self._default_apply(row, context.dependencies, context)

        # The write may have changed the target row; do not read a stale
        # version from the pre-write cache.
        self._target_cache.pop(_encode_key(key), None)
        record.status = 'done'
        record.output_version = self._target_version(self._get_target(key))
        record.updated_at = int(time.time())
        record.save()
        return result

    def _default_apply(self, row, dependencies, context):
        if self.target is None:
            raise ValueError('No apply callback or target model was supplied.')

        if callable(self.mapping):
            values = _invoke(self.mapping, row, dependencies)
        elif isinstance(self.mapping, dict):
            values = {}
            for dest, source in self.mapping.items():
                if callable(source):
                    values[dest] = _invoke(source, row, dependencies)
                elif (isinstance(source, str) and
                        source in self.source._meta.fields):
                    values[dest] = getattr(row, source)
                else:
                    values[dest] = source
        else:
            values = {}
            for field in self.target._meta.sorted_fields:
                if field.name in self.source._meta.fields:
                    values[field.name] = getattr(row, field.name)

        for field, value in zip(self._target_key_fields(), context.key):
            values.setdefault(field.name, value)

        if self._explicit_target_key_fields is not None:
            conflict_fields = [
                self.target._meta.fields[name]
                for name in self._explicit_target_key_fields]
            update = dict(
                (name, value) for name, value in values.items()
                if name not in self._explicit_target_key_fields)
            insert = self.target.insert(**values)
            if update:
                insert = insert.on_conflict(
                    conflict_target=conflict_fields, update=update)
            else:
                insert = insert.on_conflict(conflict_target=conflict_fields)
            return insert.execute()

        return self.target.replace(**values).execute()

    def _decode_dependencies(self, record):
        return [_decode_key(marker)
                for marker in json.loads(record.deps_json or '[]')]

    def _drain_pending(self):
        applied = 0
        while True:
            pending = list(self.Progress.select()
                           .where((self.Progress.run_name == self.name) &
                                  (self.Progress.status == 'pending'))
                           .order_by(self.Progress.key_json))
            if not pending:
                break

            ready = []
            for record in pending:
                key = _decode_key(record.key_json)
                deps = self._decode_dependencies(record)
                if all(self._dependency_state(dep, key) in ('done',)
                       for dep in deps):
                    ready.append((record, key, deps))

            if not ready:
                break

            for record, key, deps in ready:
                row = self._get_source(key)
                if row is None:
                    raise BackfillConflictError([BackfillConflict(
                        key, 'source_missing', record.source_version, None)])
                version = self._source_version(row)
                if record.source_version != version:
                    raise BackfillConflictError([BackfillConflict(
                        key, 'source_changed', record.source_version,
                        version)])
                self._mark_done(record, key, row)
                applied += 1
        return applied

    def _discover_dependencies(self):
        pending = list(self.Progress.select()
                       .where((self.Progress.run_name == self.name) &
                              (self.Progress.status == 'pending'))
                       .order_by(self.Progress.key_json))
        added = 0
        for record in pending:
            key = _decode_key(record.key_json)
            for dep in self._decode_dependencies(record):
                if dep == key or self._progress(dep) is not None:
                    continue
                if self._target_has(dep):
                    continue
                context = BackfillContext(self, key, [dep])
                if self.dependency_exists is not None and \
                        _invoke(self.dependency_exists, dep, context):
                    continue
                if self.resolve_dependency is not None:
                    resolved = _invoke(self.resolve_dependency, dep, context)
                    if isinstance(resolved, Model):
                        resolved_key = self._model_key(resolved)
                        if self._progress(resolved_key) is None:
                            self._register_row(resolved)
                            added += 1
                        continue
                    if (isinstance(resolved, (tuple, list)) and
                            tuple(resolved) != dep):
                        resolved_key = tuple(resolved)
                        if self._progress(resolved_key) is None:
                            resolved_row = self._get_source(resolved_key)
                            if resolved_row is not None:
                                self._register_row(resolved_row)
                                added += 1
                        continue
                row = self._get_source(dep)
                if row is not None:
                    self._register_row(row)
                    added += 1
        return added

    # -- conflict detection ------------------------------------------------

    def _verify_processed(self):
        if not self.verify_versions:
            return

        conflicts = []
        query = (self.Progress.select()
                 .where((self.Progress.run_name == self.name) &
                        (self.Progress.status == 'done'))
                 .order_by(self.Progress.key_json))
        for record in query:
            key = _decode_key(record.key_json)
            row = self._get_source(key)
            if row is None:
                conflicts.append(BackfillConflict(
                    key, 'source_missing', record.source_version, None))
            else:
                version = self._source_version(row)
                if version != record.source_version:
                    conflicts.append(BackfillConflict(
                        key, 'source_changed', record.source_version,
                        version))

            if self.target is not None and self.target_version_field:
                target_row = self._get_target(key)
                if target_row is None:
                    conflicts.append(BackfillConflict(
                        key, 'target_missing', record.output_version, None))
                else:
                    target_version = self._target_version(target_row)
                    if target_version != record.output_version:
                        conflicts.append(BackfillConflict(
                            key, 'target_changed', record.output_version,
                            target_version))

            if len(conflicts) >= self.max_conflicts:
                break

        if conflicts:
            raise BackfillConflictError(conflicts)

    # -- graph diagnostics -------------------------------------------------

    def _find_cycles(self, nodes, edges):
        index = {}
        low = {}
        stack = []
        on_stack = set()
        components = []
        counter = [0]

        def visit(node):
            index[node] = low[node] = counter[0]
            counter[0] += 1
            stack.append(node)
            on_stack.add(node)

            for dep in edges.get(node, ()):
                if dep not in nodes:
                    continue
                if dep not in index:
                    visit(dep)
                    low[node] = min(low[node], low[dep])
                elif dep in on_stack:
                    low[node] = min(low[node], index[dep])

            if low[node] == index[node]:
                component = []
                while True:
                    member = stack.pop()
                    on_stack.remove(member)
                    component.append(member)
                    if member == node:
                        break
                if len(component) > 1 or node in edges.get(node, ()):
                    components.append(tuple(sorted(component, key=_sort_key)))

        for node in sorted(nodes, key=_sort_key):
            if node not in index:
                visit(node)
        return components

    def _cycle_path(self, component, edges):
        members = set(component)
        start = min(component, key=_sort_key)
        if start in edges.get(start, ()):
            return (start, start)
        path = [start]
        positions = {start: 0}
        current = start
        while True:
            choices = [dep for dep in edges.get(current, ())
                       if dep in members]
            if not choices:
                return tuple(path + [start])
            nxt = sorted(choices, key=_sort_key)[0]
            if nxt in positions:
                return tuple(path[positions[nxt]:] + [nxt])
            positions[nxt] = len(path)
            path.append(nxt)
            current = nxt

    def _blocked_error(self):
        pending = list(self.Progress.select()
                       .where((self.Progress.run_name == self.name) &
                              (self.Progress.status == 'pending'))
                       .order_by(self.Progress.key_json))
        if not pending:
            return None

        pending_keys = set()
        records = {}
        for record in pending:
            key = _decode_key(record.key_json)
            pending_keys.add(key)
            records[key] = record

        edges = {}
        all_edges = []
        missing = {}
        for key, record in records.items():
            for dep in self._decode_dependencies(record):
                state = self._dependency_state(dep, key)
                if state == 'done':
                    continue
                all_edges.append((key, dep))
                if dep in pending_keys:
                    edges.setdefault(key, []).append(dep)
                else:
                    missing.setdefault(dep, []).append(key)

        keys = sorted(pending_keys, key=_sort_key)
        all_edges.sort(key=lambda edge: (_sort_key(edge[0]),
                                         _sort_key(edge[1])))
        components = self._find_cycles(pending_keys, edges)
        cycles = [self._cycle_path(component, edges)
                  for component in components]

        if not cycles and not missing:
            return BackfillUnresolvedReferenceError(
                'Backfill is blocked by %d pending row(s).' % len(keys),
                keys=keys, edges=all_edges)

        parts = []
        if cycles:
            parts.append('%d cycle(s)' % len(cycles))
        if missing:
            parts.append('%d unresolved reference(s)' % len(missing))
        message = ('Backfill is blocked by %s.' % ' and '.join(parts))

        if cycles:
            return BackfillCycleError(
                message, keys=keys, edges=all_edges, cycles=cycles,
                missing=missing)
        return BackfillUnresolvedReferenceError(
            message, keys=keys, edges=all_edges, missing=missing)

    # -- scanning ----------------------------------------------------------

    def _keyset_condition(self, key):
        clauses = []
        for idx, (field, value) in enumerate(zip(self._key_fields, key)):
            terms = [self._key_fields[pos] == key[pos]
                     for pos in range(idx)]
            terms.append(field > value)
            clauses.append(functools.reduce(operator.and_, terms))
        return functools.reduce(operator.or_, clauses)

    def _scan_segment(self, last_key=None):
        query = self.source.select()
        if last_key is not None:
            query = query.where(self._keyset_condition(last_key))
        query = (query.order_by(*self._key_fields)
                 .limit(self.segment_size))
        return list(query)

    # -- public API --------------------------------------------------------

    @property
    def checkpoint(self):
        self._ensure_storage()
        return self._load_checkpoint()

    def resume(self):
        return self.run()

    def backfill(self, **kwargs):
        return self.run(**kwargs)

    def run(self, force_restart=None, restart=None):
        """Run or resume the backfill and return a :class:`BackfillResult`."""
        if force_restart is None:
            force_restart = self.force_restart
        if restart is not None:
            force_restart = restart
        self._ensure_storage()
        self._source_cache = {}
        self._target_cache = {}

        if force_restart:
            checkpoint = self._reset_checkpoint()
        else:
            checkpoint = self._load_checkpoint()

        resumed = checkpoint.last_key is not None or \
            checkpoint.status not in ('new',)

        if checkpoint.status == 'complete':
            self._verify_processed()
            source_count = self._count_source()
            done_count = self._count_done()
            if source_count == done_count and self._count_pending() == 0:
                return BackfillResult(
                    self.name, done_count, 0, checkpoint.segments, True,
                    True, 0)
            # New source rows appeared after the previous completion.  Re-scan
            # while retaining completed progress records.
            checkpoint.status = 'running'
            checkpoint.last_key = None
            checkpoint.updated_at = int(time.time())
            checkpoint.save()
            resumed = True
        elif checkpoint.status == 'new':
            checkpoint.status = 'running'
            checkpoint.updated_at = int(time.time())
            checkpoint.save()

        self._verify_processed()

        last_key = _decode_key(checkpoint.last_key) \
            if checkpoint.last_key else None
        applied_total = 0
        segments = checkpoint.segments

        while True:
            rows = self._scan_segment(last_key)
            if not rows:
                break

            with self.database.atomic():
                for row in rows:
                    self._register_row(row)
                applied_total += self._drain_pending()

                last_key = self._row_key(rows[-1])
                checkpoint = self._load_checkpoint()
                checkpoint.status = 'running'
                checkpoint.last_key = _encode_key(last_key)
                checkpoint.processed = self._count_done()
                checkpoint.deferred = self._count_pending()
                checkpoint.segments += 1
                checkpoint.updated_at = int(time.time())
                checkpoint.save()
                segments = checkpoint.segments

            if len(rows) < self.segment_size:
                break

        # Dependencies may point at rows before the scan watermark (for
        # example, an upgrade inserting an older upstream node).  Discover
        # those rows directly and keep draining until no further progress.
        while True:
            with self.database.atomic():
                applied_total += self._drain_pending()
                discovered = self._discover_dependencies()
                error = None if discovered else self._blocked_error()
                if error is not None:
                    raise error

                checkpoint = self._load_checkpoint()
                checkpoint.processed = self._count_done()
                checkpoint.deferred = self._count_pending()
                checkpoint.updated_at = int(time.time())
                checkpoint.save()

            if not discovered:
                break

        with self.database.atomic():
            checkpoint = self._load_checkpoint()
            checkpoint.status = 'complete'
            checkpoint.processed = self._count_done()
            checkpoint.deferred = self._count_pending()
            checkpoint.updated_at = int(time.time())
            checkpoint.save()

        return BackfillResult(
            self.name, checkpoint.processed, checkpoint.deferred,
            checkpoint.segments, resumed, True, applied_total)


# Friendly aliases for callers that prefer a shorter name.
Backfill = SQLiteBackfiller
Backfiller = SQLiteBackfiller
BackfillRunner = SQLiteBackfiller


def run_backfill(*args, **kwargs):
    """Convenience wrapper around :class:`SQLiteBackfiller`."""
    return SQLiteBackfiller(*args, **kwargs).run()


backfill = run_backfill
