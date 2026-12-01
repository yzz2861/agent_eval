"""Explicit, multi-table transactions for :class:`~tinydb.database.TinyDB`.

The transaction keeps a private snapshot. Table operations inside the
transaction read and write that snapshot only. ``commit`` merges the snapshot
into the latest stored state with a single storage write, so a crash can never
leave only half of the tables updated.
"""

import copy
from collections.abc import Iterator, Mapping
from typing import Any, Optional

from .storages import Storage

__all__ = ('Transaction', 'StorageTransaction')


class _TransactionStorage(Storage):
    """Storage facade that routes table I/O to a transaction snapshot."""

    def __init__(self, transaction: 'Transaction'):
        self._transaction = transaction
        self._revision = 0

    def read(self) -> Optional[dict[str, dict[str, Any]]]:
        return self._transaction._data

    def write(self, data: dict[str, dict[str, Any]]) -> None:
        self._transaction._data = data
        self._revision += 1

    def revision(self) -> Any:
        return self._revision


class Transaction:
    """
    An explicit tree of changes spanning multiple tables.

    Transactions are created through :meth:`TinyDB.transaction` or
    :meth:`TinyDB.begin`. Use them as a context manager::

        with db.transaction() as tx:
            params = tx.table('machine_params')
            parts = tx.table('assembly')
            part_id = params.insert({'name': 'spindle'})
            parts.insert({'part': part_id, 'parent': None})

    Leaving the block without an exception commits. Leaving it with an
    exception rolls the whole transaction back. A failed commit keeps the
    transaction alive so it can be retried; the retry is merged into the
    latest storage contents instead of overwriting them with the stale
    starting snapshot.
    """

    def __init__(self, database):
        self._database = database
        self._storage: Storage = database.storage

        snapshot = self._storage.read()
        self._base = copy.deepcopy(snapshot) if snapshot is not None else {}
        self._data = copy.deepcopy(self._base)
        self._staged_storage = _TransactionStorage(self)
        self._tables: dict[str, Any] = {}
        self._active = True

    def __enter__(self) -> 'Transaction':
        return self

    def __exit__(self, exc_type, exc_value, traceback) -> None:
        if exc_type is None:
            self.commit()
        else:
            self.rollback()

    def __repr__(self) -> str:
        return '<Transaction tables={!r}>'.format(list(self.tables()))

    @property
    def active(self) -> bool:
        """Whether this transaction still accepts operations."""

        return self._active

    def table(self, name: str, **kwargs):
        """Return a table bound to this transaction's private snapshot."""

        self._ensure_active()
        if name in self._tables:
            return self._tables[name]

        table = self._database.table_class(
            self._staged_storage, name, **kwargs
        )
        table._database = self._database
        self._tables[name] = table
        return table

    def tables(self) -> set[str]:
        """Return the table names visible inside this transaction."""

        self._ensure_active()
        return set(self._data)

    def drop_table(self, name: str) -> None:
        """Drop a table inside this transaction."""

        self._ensure_active()
        self._tables.pop(name, None)
        if name in self._data:
            del self._data[name]

    def drop_tables(self) -> None:
        """Drop all tables inside this transaction."""

        self._ensure_active()
        self._tables.clear()
        self._data.clear()

    def commit(self) -> None:
        """
        Merge the staged snapshot into the latest state and write it once.

        If the storage changed while the transaction was open, the staged
        changes are rebased onto that new state. Documents added by other
        instances are kept and colliding auto-assigned document IDs are
        reallocated. If the write fails, the transaction remains active and
        can be committed again.
        """

        self._ensure_active()

        with self._storage.exclusive():
            latest = self._storage.read()
            latest = copy.deepcopy(latest) if latest is not None else {}

            merged, remapped = _merge_snapshot(
                self._base, self._data, latest
            )
            if remapped:
                merged = _apply_id_remapping(
                    self._base, self._data, merged, remapped
                )

            self._storage.write(merged)

        self._data = merged
        self._base = copy.deepcopy(merged)
        self._finish()

    def rollback(self) -> None:
        """Discard every staged change."""

        if not self._active:
            return

        self._finish()

    def _finish(self) -> None:
        self._active = False
        self._tables.clear()

        try:
            self._database._finish_transaction(self)
        finally:
            if getattr(self._storage, '_active_transaction', None) is self:
                delattr(self._storage, '_active_transaction')
            if getattr(self._storage, '_active_transaction_storage', None) \
                    is self._staged_storage:
                delattr(self._storage, '_active_transaction_storage')

    def _ensure_active(self) -> None:
        if not self._active:
            raise RuntimeError('Transaction is no longer active')

    def __getattr__(self, name):
        """Forward unknown operations to the default table."""

        if name.startswith('_'):
            raise AttributeError(name)
        return getattr(self.table(self._database.default_table_name), name)

    def __len__(self) -> int:
        return len(self.table(self._database.default_table_name))

    def __iter__(self) -> Iterator:
        return iter(self.table(self._database.default_table_name))


class StorageTransaction:
    """
    A standalone transaction over a :class:`Storage` instance.

    This is used when no TinyDB instance owns the storage. It offers the same
    staged-snapshot and rebase-on-retry behavior as :class:`Transaction`, but
    operates directly on the storage's table mapping.
    """

    def __init__(self, storage: Storage):
        if getattr(storage, '_active_transaction', None) is not None:
            raise RuntimeError('A transaction is already active')

        self._storage = storage
        snapshot = storage.read()
        self._base = copy.deepcopy(snapshot) if snapshot is not None else {}
        self._data = copy.deepcopy(self._base)
        self._staged_storage = _TransactionStorage(self)
        self._active = True

        setattr(storage, '_active_transaction', self)
        setattr(storage, '_active_transaction_storage', self._staged_storage)

    def __enter__(self) -> 'StorageTransaction':
        return self

    def __exit__(self, exc_type, exc_value, traceback) -> None:
        if exc_type is None:
            self.commit()
        else:
            self.rollback()

    @property
    def active(self) -> bool:
        return self._active

    def read(self) -> Optional[dict[str, dict[str, Any]]]:
        self._ensure_active()
        return self._data

    def write(self, data: dict[str, dict[str, Any]]) -> None:
        self._ensure_active()
        self._staged_storage.write(data)

    def revision(self) -> Any:
        return self._staged_storage.revision()

    def commit(self) -> None:
        """Commit the staged snapshot, rebasing it onto the latest data."""

        self._ensure_active()

        with self._storage.exclusive():
            latest = self._storage.read()
            latest = copy.deepcopy(latest) if latest is not None else {}

            merged, remapped = _merge_snapshot(
                self._base, self._data, latest
            )
            if remapped:
                merged = _apply_id_remapping(
                    self._base, self._data, merged, remapped
                )

            self._storage.write(merged)

        self._data = merged
        self._base = copy.deepcopy(merged)
        self._finish()

    def rollback(self) -> None:
        """Discard every staged change."""

        if not self._active:
            return
        self._finish()

    def _finish(self) -> None:
        self._active = False
        if getattr(self._storage, '_active_transaction', None) is self:
            delattr(self._storage, '_active_transaction')
        if getattr(self._storage, '_active_transaction_storage', None) \
                is self._staged_storage:
            delattr(self._storage, '_active_transaction_storage')

    def _ensure_active(self) -> None:
        if not self._active:
            raise RuntimeError('Transaction is no longer active')


def _merge_snapshot(
    base: dict[str, dict[str, Any]],
    staged: dict[str, dict[str, Any]],
    latest: dict[str, dict[str, Any]],
) -> tuple[dict[str, dict[str, Any]], dict[str, str]]:
    """Three-way merge of table snapshots, returning merged data and IDs."""

    result = copy.deepcopy(latest)
    remapped: dict[str, str] = {}

    for name in set(base) | set(staged):
        staged_table = staged.get(name)
        if staged_table is None:
            # The table was dropped inside the transaction.
            result.pop(name, None)
            continue

        base_table = base.get(name)
        base_table = base_table if isinstance(base_table, dict) else {}
        latest_table = result.get(name)
        latest_table = latest_table if isinstance(latest_table, dict) else {}

        merged_table = _merge_table(
            base_table, staged_table, latest_table, remapped
        )
        result[name] = merged_table

    return result, remapped


def _merge_table(
    base: Mapping,
    staged: Mapping,
    latest: Mapping,
    remapped: dict[str, str],
) -> dict[str, Any]:
    """Three-way merge for one table, preserving concurrent insertions."""

    result = copy.deepcopy(dict(latest))

    # Apply deletions made inside the transaction. Documents only added by
    # another instance are not present in ``base`` and therefore stay.
    for doc_id in base:
        if doc_id not in staged:
            result.pop(doc_id, None)

    additions = [
        doc_id for doc_id in staged if doc_id not in base
    ]
    additions.sort(key=_sortable_doc_id)

    for doc_id in additions:
        staged_doc = staged[doc_id]
        target_id = doc_id

        if target_id in result and result[target_id] != staged_doc:
            target_id = _next_free_id(result)
            remapped[doc_id] = target_id

        result[target_id] = copy.deepcopy(staged_doc)

    for doc_id, staged_doc in staged.items():
        if doc_id not in base:
            continue

        base_doc = base[doc_id]
        if staged_doc == base_doc:
            continue

        if doc_id not in result:
            # The document was removed concurrently. Do not resurrect it.
            continue

        if isinstance(base_doc, Mapping) and \
                isinstance(staged_doc, Mapping) and \
                isinstance(result[doc_id], Mapping):
            result[doc_id] = _merge_document(
                base_doc, staged_doc, result[doc_id]
            )
        else:
            result[doc_id] = copy.deepcopy(staged_doc)

    return result


def _merge_document(
    base: Mapping, staged: Mapping, latest: Mapping
) -> dict[str, Any]:
    """Apply only field changes made by the transaction to the latest doc."""

    result = copy.deepcopy(dict(latest))

    for key in base:
        if key not in staged:
            result.pop(key, None)

    for key, staged_value in staged.items():
        if key not in base:
            result[key] = copy.deepcopy(staged_value)
        elif staged_value != base[key]:
            if key in result and isinstance(base[key], Mapping) and \
                    isinstance(staged_value, Mapping) and \
                    isinstance(result[key], Mapping):
                result[key] = _merge_document(
                    base[key], staged_value, result[key]
                )
            else:
                result[key] = copy.deepcopy(staged_value)

    return result


def _apply_id_remapping(
    base: dict[str, dict[str, Any]],
    staged: dict[str, dict[str, Any]],
    merged: dict[str, dict[str, Any]],
    remapped: dict[str, str],
) -> dict[str, dict[str, Any]]:
    """Update references in transaction-written documents after ID moves."""

    id_map = {}
    for old_id, new_id in remapped.items():
        id_map.setdefault(old_id, new_id)

    for name, staged_table in staged.items():
        base_table = base.get(name, {})
        merged_table = merged.get(name, {})

        for doc_id, staged_doc in staged_table.items():
            if doc_id in base_table and staged_doc == base_table[doc_id]:
                continue

            target_id = remapped.get(doc_id, doc_id)
            if target_id in merged_table:
                merged_table[target_id] = _remap_references(
                    merged_table[target_id], id_map
                )

    return merged


def _remap_references(value: Any, id_map: dict[str, str]) -> Any:
    """Recursively replace document-ID references with reallocated IDs."""

    if isinstance(value, dict):
        return {
            key: _remap_references(item, id_map)
            for key, item in value.items()
        }
    if isinstance(value, list):
        return [_remap_references(item, id_map) for item in value]
    if isinstance(value, tuple):
        return tuple(_remap_references(item, id_map) for item in value)

    for old_id, new_id in id_map.items():
        try:
            if value == int(old_id):
                return int(new_id)
        except (TypeError, ValueError):
            break

    return value


def _next_free_id(table: Mapping) -> str:
    """Return the next unused document ID as the string used by storages."""

    numeric_ids = []
    for doc_id in table:
        try:
            numeric_ids.append(int(doc_id))
        except (TypeError, ValueError):
            continue

    return str(max(numeric_ids) + 1 if numeric_ids else 1)


def _sortable_doc_id(doc_id: Any) -> tuple[int, str]:
    """Sort numeric document IDs numerically and others last."""

    try:
        return (int(doc_id), str(doc_id))
    except (TypeError, ValueError):
        return (1 << 62, str(doc_id))
