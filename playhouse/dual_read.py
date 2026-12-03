"""Compare two read models against the same SQLite snapshot."""

import decimal
from collections import namedtuple

from peewee import BaseQuery
from peewee import SqliteDatabase


__all__ = ['DualReadDifference', 'DualReadResult', 'execute_dual_read']


_DualReadDifference = namedtuple('_DualReadDifference', (
    'kind',
    'row_key',
    'column',
    'old_value',
    'new_value'))


class DualReadDifference(_DualReadDifference):
    __slots__ = ()


_DualReadResult = namedtuple('_DualReadResult', (
    'matched',
    'differences',
    'old_rows',
    'new_rows'))


class DualReadResult(_DualReadResult):
    __slots__ = ()

    def __bool__(self):
        return self.matched


def _execute(query):
    if isinstance(query, BaseQuery):
        return list(query.dicts().execute())
    if callable(query):
        query = query()
    if isinstance(query, BaseQuery):
        return list(query.dicts().execute())
    return list(query)


def _normalized_value(value):
    if value is None:
        return None
    if isinstance(value, bool):
        return value
    if isinstance(value, decimal.Decimal):
        return value
    if isinstance(value, int):
        return decimal.Decimal(value)
    if isinstance(value, float):
        return decimal.Decimal(str(value))
    return value


def _normalize_row(row, columns):
    normalized = {}
    for column in columns:
        normalized[column] = _normalized_value(row[column])
    return normalized


def _row_key(row, key):
    if key is None:
        return tuple(sorted(
            (column, _sortable(value))
            for column, value in row.items()))
    if callable(key):
        return key(row)
    if isinstance(key, (list, tuple)):
        return tuple(row[column] for column in key)
    return (row[key],)


def _sortable(value):
    if isinstance(value, tuple):
        return tuple(_sortable(item) for item in value)
    if isinstance(value, list):
        return ['list'] + [_sortable(item) for item in value]
    if isinstance(value, dict):
        return ('dict', tuple(sorted(
            (column, _sortable(item))
            for column, item in value.items())))
    return (type(value).__name__, str(value))


def _keyed_rows(rows, columns, key):
    keyed = {}
    normalized_rows = []
    for row in rows:
        normalized = _normalize_row(row, columns)
        normalized_rows.append(normalized)
        row_key = _row_key(normalized, key)
        if row_key in keyed:
            raise ValueError('dual-read key is not unique: %r' % (row_key,))
        keyed[row_key] = normalized
    return keyed, normalized_rows


def _compare_columns(old_rows, new_rows):
    differences = []
    old_columns = set()
    new_columns = set()
    if old_rows:
        old_columns.update(old_rows[0])
    if new_rows:
        new_columns.update(new_rows[0])
    for column in sorted(old_columns - new_columns):
        differences.append(DualReadDifference('column', None, column,
                                              'present', 'missing'))
    for column in sorted(new_columns - old_columns):
        differences.append(DualReadDifference('column', None, column,
                                              'missing', 'present'))
    return differences


def _compare_keyed_rows(old_keyed, new_keyed, columns):
    differences = []
    old_keys = set(old_keyed)
    new_keys = set(new_keyed)
    for row_key in sorted(old_keys - new_keys, key=_sortable):
        differences.append(DualReadDifference('row', row_key, None,
                                              'present', 'missing'))
    for row_key in sorted(new_keys - old_keys, key=_sortable):
        differences.append(DualReadDifference('row', row_key, None,
                                              'missing', 'present'))
    for row_key in sorted(old_keys & new_keys, key=_sortable):
        old_row = old_keyed[row_key]
        new_row = new_keyed[row_key]
        for column in columns:
            if old_row[column] != new_row[column]:
                differences.append(DualReadDifference(
                    'value', row_key, column,
                    old_row[column], new_row[column]))
    return differences


def _compare_unnamed_rows(old_rows, new_rows, columns):
    differences = []
    sort_key = lambda row: tuple(
        (column, _sortable(row[column])) for column in sorted(columns))
    old_sorted = sorted(old_rows, key=sort_key)
    new_sorted = sorted(new_rows, key=sort_key)
    if len(old_sorted) != len(new_sorted):
        differences.append(DualReadDifference(
            'row_count', None, None, len(old_sorted), len(new_sorted)))
        return differences
    for index, (old_row, new_row) in enumerate(zip(old_sorted, new_sorted)):
        for column in columns:
            if old_row[column] != new_row[column]:
                differences.append(DualReadDifference(
                    'value', index, column,
                    old_row[column], new_row[column]))
    return differences


def execute_dual_read(database, old_query, new_query, key=None):
    """Read two query models inside one SQLite visibility boundary."""
    if not isinstance(database, SqliteDatabase):
        raise ValueError('execute_dual_read requires a SQLite database')

    with database.atomic():
        old_raw_rows = _execute(old_query)
        new_raw_rows = _execute(new_query)

    old_columns = set(old_raw_rows[0]) if old_raw_rows else set()
    new_columns = set(new_raw_rows[0]) if new_raw_rows else set()
    if old_columns != new_columns:
        differences = _compare_columns(old_raw_rows, new_raw_rows)
        return DualReadResult(False, differences, old_raw_rows,
                              new_raw_rows)
    columns = sorted(old_columns)
    differences = []

    old_keyed, old_rows = _keyed_rows(old_raw_rows, columns, key)
    new_keyed, new_rows = _keyed_rows(new_raw_rows, columns, key)
    if key is None:
        differences.extend(_compare_unnamed_rows(old_rows, new_rows,
                                                 columns))
    else:
        differences.extend(_compare_keyed_rows(old_keyed, new_keyed,
                                               columns))
    return DualReadResult(not differences, differences,
                          old_rows, new_rows)
