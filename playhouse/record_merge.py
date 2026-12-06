"""Preview and apply record-merge foreign-key remounts.

The planner only relies on Peewee model metadata.  Previewing opens a
transaction, performs the complete merge, and rolls it back so callers can
inspect the same plan that would be applied.
"""
from collections import namedtuple
import hashlib

from peewee import *


__all__ = [
    'ConflictGroup',
    'MergeConflictError',
    'MergePlan',
    'MergePreview',
    'PlannedDeletion',
    'PlannedReference',
    'StaleMergePlanError',
    'apply_merge_plan',
    'preview_merge',
]


class StaleMergePlanError(Exception):
    """Raised when the database no longer matches a stored merge plan."""


class MergeConflictError(Exception):
    """Raised when a merge contains unresolved unique-constraint conflicts."""


_MergePlan = namedtuple('_MergePlan', (
    'model',
    'source',
    'target',
    'operations',
    'deletions',
    'conflicts',
    'snapshot',
    'fingerprint',
    'delete_source',
    'fields'))


class MergePlan(_MergePlan):
    __slots__ = ()


_MergePreview = namedtuple('_MergePreview', ('plan', 'operations', 'conflicts'))


class MergePreview(_MergePreview):
    __slots__ = ()


_PlannedReference = namedtuple('_PlannedReference', (
    'model',
    'field',
    'row',
    'old_value',
    'new_value'))


class PlannedReference(_PlannedReference):
    __slots__ = ()


_PlannedDeletion = namedtuple('_PlannedDeletion', ('model', 'row'))


class PlannedDeletion(_PlannedDeletion):
    __slots__ = ()


_ConflictGroup = namedtuple('_ConflictGroup', (
    'model',
    'field',
    'index_fields',
    'key',
    'rows',
    'keep',
    'drop'))


class ConflictGroup(_ConflictGroup):
    __slots__ = ()


class _PreviewRollback(Exception):
    pass


def _pk_tuple(instance):
    pk = instance._pk
    if isinstance(pk, (list, tuple)):
        return tuple(pk)
    return (pk,)


def _relation_value(instance, fk_field):
    value = getattr(instance, fk_field.rel_field.name)
    if isinstance(value, (list, tuple)):
        return tuple(value)
    return (value,)


def _pk_field_names(model):
    primary_key = model._meta.primary_key
    if isinstance(primary_key, CompositeKey):
        return primary_key.field_names
    return (primary_key.name,)


def _pk_fields(model):
    return tuple(model._meta.fields[name] for name in _pk_field_names(model))


def _pk_predicate(model, values):
    fields = _pk_fields(model)
    if len(fields) == 1:
        return fields[0] == values[0]
    predicate = fields[0] == values[0]
    for field, value in zip(fields[1:], values[1:]):
        predicate = predicate & (field == value)
    return predicate


def _pk_in_predicate(model, rows):
    predicate = _pk_predicate(model, rows[0])
    for row in rows[1:]:
        predicate = predicate | _pk_predicate(model, row)
    return predicate


def _unique_indexes(model, fk_field):
    indexes = []
    for index in model._meta.fields_to_index():
        if not getattr(index, '_unique', False):
            continue
        columns = [field.column_name
                   for field in index._expressions
                   if isinstance(field, Field)]
        if fk_field.column_name in columns and len(columns) == len(
                index._expressions):
            indexes.append(tuple(model._meta.columns[column]
                                 for column in columns))
    return indexes


def _database_foreign_keys(database, model):
    metadata = []
    raw_metadata = database.get_foreign_keys(model._meta.table_name,
                                              model._meta.schema)
    expected = {
        field.column_name: field
        for fields in model._meta.model_refs.values()
        for field in fields
        if field.model is model}
    if set(expected) != {fk.column for fk in raw_metadata}:
        raise StaleMergePlanError(
            'Merge plan is stale: foreign-key metadata changed.')
    for fk in raw_metadata:
        field = model._meta.columns.get(fk.column)
        if field is None or not isinstance(field, ForeignKeyField):
            raise StaleMergePlanError(
                'Merge plan is stale: foreign-key metadata changed.')
        if (field.rel_field.column_name != fk.dest_column or
                field.rel_model._meta.table_name != fk.dest_table):
            raise StaleMergePlanError(
                'Merge plan is stale: foreign-key destination changed.')
        metadata.append((fk.column, fk.dest_table, fk.dest_column))
    return tuple(sorted(metadata))


def _database_unique_indexes(database, model):
    database_indexes = set()
    for index in database.get_indexes(model._meta.table_name,
                                      model._meta.schema):
        if not index.unique:
            continue
        if any(column not in model._meta.columns for column in index.columns):
            raise StaleMergePlanError(
                'Merge plan is stale: unique-index metadata changed.')
        database_indexes.add((index.name, tuple(index.columns)))

    model_indexes = set()
    for index in model._meta.fields_to_index():
        if not getattr(index, '_unique', False):
            continue
        columns = tuple(field.column_name
                        for field in index._expressions
                        if isinstance(field, Field))
        if len(columns) != len(index._expressions):
            continue
        model_indexes.add((index._name, columns))

    if {columns for _, columns in database_indexes} != {
            columns for _, columns in model_indexes}:
        raise StaleMergePlanError(
            'Merge plan is stale: unique-index metadata changed.')
    return tuple(sorted(database_indexes))


def _database_schema_metadata(database, model):
    return {
        'foreign_keys': _database_foreign_keys(database, model),
        'unique_indexes': _database_unique_indexes(database, model)}


def _foreign_key_fields(model):
    return tuple(sorted(
        (field for fields in model._meta.model_backrefs.values()
         for field in fields),
        key=lambda field: field.column_name))


def _rows_using(model, field, value):
    value = value[0] if len(value) == 1 else value
    if value is None:
        condition = field.is_null()
    else:
        condition = field == value
    return list(model.select().where(condition).order_by(*_pk_fields(model)))


def _projected_key(row, fields, fk_field, target_value):
    values = []
    for field in fields:
        value = getattr(row, field.name)
        if field is fk_field:
            value = target_value[0] if len(target_value) == 1 else target_value
        values.append(value)
    return tuple(values)


def _build_conflicts(source_rows, target_rows, model, fk_field, target_value,
                     deleted):
    conflicts = []
    projected_rows = source_rows + target_rows
    for index_fields in _unique_indexes(model, fk_field):
        groups = {}
        for row in projected_rows:
            if (model, _pk_tuple(row)) in deleted:
                continue
            key = _projected_key(row, index_fields, fk_field, target_value)
            if any(value is None for value in key):
                continue
            groups.setdefault(key, []).append(row)

        for key, grouped_rows in sorted(groups.items(),
                                        key=lambda item: item[0]):
            if len(grouped_rows) < 2:
                continue
            target_rows_in_group = [
                row for row in grouped_rows
                if _row_field_value(row, fk_field) == target_value]
            keep = target_rows_in_group[0] if target_rows_in_group else None
            conflicts.append(ConflictGroup(
                model=model,
                field=fk_field,
                index_fields=index_fields,
                key=key,
                rows=tuple(_pk_tuple(row) for row in grouped_rows),
                keep=_pk_tuple(keep) if keep is not None else None,
                drop=()))
    return conflicts


def _row_field_value(row, field):
    value = row.__data__.get(field.name)
    return (value,) if not isinstance(value, (list, tuple)) else tuple(value)


def _resolve_conflicts(conflicts, resolver):
    if not conflicts:
        return (), set()
    if resolver is None:
        return tuple(conflicts), set()

    resolved = set()
    resolved_conflicts = []
    for conflict in conflicts:
        active_rows = [row for row in conflict.rows
                       if (conflict.model, row) not in resolved]
        if len(active_rows) < 2:
            continue

        active = conflict._replace(rows=tuple(active_rows))
        keep = resolver(active)
        if isinstance(keep, Model):
            keep = _pk_tuple(keep)
        elif not isinstance(keep, tuple):
            keep = (keep,)
        if keep not in active_rows:
            raise ValueError('Conflict resolver must select one of the '
                             'conflicting rows.')
        if (conflict.model, keep) in resolved:
            raise ValueError('Conflict resolver selected a row already '
                             'scheduled for deletion.')

        drop = tuple(row for row in active_rows if row != keep)
        resolved_conflicts.append(active._replace(keep=keep, drop=drop))
        resolved.update((conflict.model, row) for row in drop)
    return tuple(resolved_conflicts), resolved


def _row_snapshot(model, pks):
    pks = tuple(pks)
    if not pks:
        return ()
    pk_fields = _pk_fields(model)
    fields = pk_fields + tuple(
        field for field in model._meta.sorted_fields
        if field not in pk_fields)
    query = model.select(*fields).where(_pk_in_predicate(model, pks))
    return tuple(sorted(query.tuples(), key=lambda row: row[:len(fields)]))


def _reference_snapshot(fk_field, source_value, target_value):
    related_model = fk_field.model
    source_rows = tuple(_pk_tuple(row)
                        for row in _rows_using(related_model, fk_field,
                                               source_value))
    target_rows = tuple(_pk_tuple(row)
                        for row in _rows_using(related_model, fk_field,
                                               target_value))
    rows = _row_snapshot(related_model, set(source_rows + target_rows))
    return (related_model._meta.table_name, fk_field.column_name), {
        'source_rows': source_rows,
        'target_rows': target_rows,
        'rows': rows}


def _make_snapshot(database, model, source_pk, target_pk, fk_fields,
                   relation_values):
    main_rows = _row_snapshot(model, (source_pk, target_pk))
    references = {}
    schema = {}
    for fk_field in fk_fields:
        source_value, target_value = relation_values[fk_field]
        key, snapshot = _reference_snapshot(fk_field, source_value,
                                            target_value)
        references[key] = snapshot
        schema[(fk_field.model._meta.table_name,
                fk_field.column_name)] = _database_schema_metadata(
            database, fk_field.model)
    snapshot = {
        'model': model._meta.table_name,
        'rows': main_rows,
        'references': references,
        'schema': schema}
    digest = hashlib.sha256(repr(snapshot).encode('utf-8')).hexdigest()
    snapshot['digest'] = digest
    return snapshot


def _validate_snapshot(plan):
    current_main = _row_snapshot(plan.model, (plan.source, plan.target))
    if current_main != plan.snapshot['rows']:
        raise StaleMergePlanError('Merge plan is stale: merged rows changed.')

    source = plan.model.get_or_none(_pk_predicate(plan.model, plan.source))
    target = plan.model.get_or_none(_pk_predicate(plan.model, plan.target))
    if source is None or target is None:
        raise StaleMergePlanError('Merge plan is stale: merged row is missing.')
    for field in plan.fields:
        key = (field.model._meta.table_name, field.column_name)
        current_schema = _database_schema_metadata(plan.model._meta.database,
                                                   field.model)
        if current_schema != plan.snapshot['schema'][key]:
            raise StaleMergePlanError(
                'Merge plan is stale: database schema metadata changed.')
    for field in plan.fields:
        key = (field.model._meta.table_name, field.column_name)
        expected = plan.snapshot['references'][key]
        source_value = _relation_value(source, field)
        target_value = _relation_value(target, field)
        current_source = tuple(
            _pk_tuple(row)
            for row in _rows_using(field.model, field, source_value))
        current_target = tuple(
            _pk_tuple(row)
            for row in _rows_using(field.model, field, target_value))
        if current_source != expected['source_rows']:
            raise StaleMergePlanError(
                'Merge plan is stale: source foreign-key references changed.')
        if current_target != expected['target_rows']:
            raise StaleMergePlanError(
                'Merge plan is stale: target foreign-key references changed.')
        affected_rows = set(expected['source_rows'] + expected['target_rows'])
        current_rows = (_row_snapshot(field.model, affected_rows)
                        if affected_rows else ())
        if current_rows != expected['rows']:
            raise StaleMergePlanError(
                'Merge plan is stale: referenced rows changed.')


def _build_plan(database, model, source, target, resolver=None,
                delete_source=True):
    if not isinstance(database, SqliteDatabase):
        raise ValueError('Record merge planning requires a SqliteDatabase.')
    if type(source) is not model or type(target) is not model:
        raise ValueError('Source and target must be instances of the same model.')

    source_pk, target_pk = _pk_tuple(source), _pk_tuple(target)
    if source_pk == target_pk:
        raise ValueError('Cannot merge a record into itself.')

    fk_fields = _foreign_key_fields(model)
    relation_values = {
        fk_field: (_relation_value(source, fk_field),
                   _relation_value(target, fk_field))
        for fk_field in fk_fields}
    operations = []
    all_conflicts = []
    deleted = set()
    for fk_field in fk_fields:
        source_value, target_value = relation_values[fk_field]
        source_rows = _rows_using(fk_field.model, fk_field, source_value)
        target_rows = _rows_using(fk_field.model, fk_field, target_value)
        field_conflicts = _build_conflicts(
            source_rows, target_rows, fk_field.model, fk_field, target_value,
            deleted)
        resolved, dropped = _resolve_conflicts(field_conflicts, resolver)
        all_conflicts.extend(resolved)
        for dropped_model, dropped_pk in dropped:
            if (dropped_model, dropped_pk) in deleted:
                continue
            deleted.add((dropped_model, dropped_pk))
        for row in source_rows:
            row_pk = _pk_tuple(row)
            if (fk_field.model, row_pk) in deleted:
                continue
            operations.append(PlannedReference(
                model=fk_field.model,
                field=fk_field,
                row=row_pk,
                old_value=source_value,
                new_value=target_value))

    if resolver is None and all_conflicts:
        raise MergeConflictError(all_conflicts)
    unresolved = [conflict for conflict in all_conflicts if not conflict.drop]
    if unresolved:
        raise MergeConflictError(unresolved)

    if delete_source:
        source_deletion = PlannedDeletion(model, source_pk)
    else:
        source_deletion = None
    deletions = [PlannedDeletion(deleted_model, deleted_pk)
                 for deleted_model, deleted_pk in
                 sorted(deleted, key=lambda item: item[1])]
    if source_deletion is not None:
        deletions.append(source_deletion)
    snapshot = _make_snapshot(database, model, source_pk, target_pk,
                              fk_fields, relation_values)
    fingerprint = hashlib.sha256(repr((
        model._meta.table_name,
        source_pk,
        target_pk,
        operations,
        tuple(deletions),
        all_conflicts,
        delete_source,
        tuple((field.model._meta.table_name, field.column_name)
              for field in fk_fields))).encode('utf-8')).hexdigest()
    return MergePlan(model, source_pk, target_pk, tuple(operations),
                     tuple(deletions), tuple(all_conflicts), snapshot,
                     fingerprint, delete_source, tuple(fk_fields))


def _execute_plan(plan):
    _validate_snapshot(plan)
    for operation in plan.operations:
        new_value = (operation.new_value[0]
                     if len(operation.new_value) == 1
                     else operation.new_value)
        (operation.model.update(**{operation.field.name: new_value})
         .where(_pk_predicate(operation.model, operation.row)).execute())

    delete_by_model = {}
    for deletion in plan.deletions:
        delete_by_model.setdefault(deletion.model, []).append(deletion.row)
    for model, rows in delete_by_model.items():
        condition = _pk_in_predicate(model, rows)
        model.delete().where(condition).execute()


def preview_merge(database, model, source, target, resolver=None,
                  delete_source=True):
    """Build and dry-run a merge plan inside one rolled-back transaction."""
    database.connect(reuse_if_open=True)
    try:
        with database.atomic():
            plan = _build_plan(database, model, source, target, resolver,
                               delete_source)
            _execute_plan(plan)
            raise _PreviewRollback()
    except _PreviewRollback:
        return MergePreview(plan, plan.operations, plan.conflicts)


def apply_merge_plan(plan):
    """Validate and apply a previously generated merge plan."""
    database = plan.model._meta.database
    database.connect(reuse_if_open=True)
    with database.atomic('IMMEDIATE'):
        _validate_snapshot(plan)
        _execute_plan(plan)
    return plan
