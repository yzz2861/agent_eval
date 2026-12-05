# Copyright Amethyst Reese
# Licensed under the MIT license

"""
Versioned, connection-pinned collation registration for aiosqlite.

Place-name services often ship corrected sort tables that change how a few
characters compare (polyphonic place names, variant characters, ...).  A
collation callback registered on a live aiosqlite connection must keep the
rules that were active when that connection started serving reads: installing
a new table must never overwrite a callback that active cursors are using.

This module provides:

- CollationRegistry, a thread-safe catalog of immutable versioned
  CollationVersion rules.
- Connection.register_collation, which pins one version of a logical
  collation name to a connection and validates the candidate before it
  becomes visible.
- Index declarations with IndexReport verification and explicit rebuild
  support (REINDEX).
- CollationDiff / diff_versions to explain exactly which character relations
  changed between two rule versions.

Typical usage::

    registry = CollationRegistry()
    registry.register("place_sort", "v1", place_compare_v1)

    async with aiosqlite.connect(path, collation_registry=registry) as db:
        handle = await db.register_collation(
            "place_sort", version="v1", indexes=["idx_places_name"]
        )

    registry.register("place_sort", "v2", place_compare_v2)

    async with aiosqlite.connect(path, collation_registry=registry) as db2:
        handle2 = await db2.register_collation(
            "place_sort", version="v2", indexes=["idx_places_name"]
        )
        await handle2.verify()
        await handle2.rebuild()
        print(handle2.diff(handle, samples=["已县", "巳县"]).explain())

:meta private:
"""

from __future__ import annotations

import logging
import sqlite3
import threading
from dataclasses import dataclass, field
from typing import Any, Callable, Iterable, Optional, Sequence, Union

LOG = logging.getLogger("aiosqlite.collation")

CollationCompare = Callable[[str, str], int]

#: Maximum number of concrete inversion pairs kept in an IndexIssue.
MAX_REPORTED_PAIRS = 20

#: Maximum number of distinct characters probed when diffing rule versions.
MAX_DIFF_CHARACTERS = 256


__all__ = [
    "CollationChange",
    "CollationDiff",
    "CollationError",
    "CollationHandle",
    "CollationManager",
    "CollationInstallError",
    "CollationRegistry",
    "CollationVersion",
    "CollationRule",
    "CollationEntry",
    "VersionedCollation",
    "CollationVersionConflict",
    "IndexIssue",
    "IndexReport",
    "IndexSpec",
    "default_registry",
    "diff_versions",
    "normalize_index_specs",
    "rebuild_indexes_sync",
    "register_collation",
    "verify_indexes_sync",
]


class CollationError(Exception):
    """Base class for versioned collation registration errors."""


class CollationVersionConflict(CollationError):
    """A connection already pins a different version under the same name.

    Versioned registration never overwrites a collation callback installed on
    a live connection in place.  Use a new connection for another version or
    install the candidate under a distinct collation_name.
    """


class CollationInstallError(CollationError):
    """A candidate collation failed validation or installation.

    The failed candidate is rolled back (its probe registration removed) and
    any previously installed collation on the connection remains usable.
    """


def normalize_relation(value: Any) -> int:
    """Normalize a comparator result to -1, 0 or 1."""
    if value is None:
        return 0
    try:
        number = int(value)
    except (TypeError, ValueError):
        return 0
    if number < 0:
        return -1
    if number > 0:
        return 1
    return 0


def _relation_word(relation: int) -> str:
    if relation < 0:
        return "left < right"
    if relation > 0:
        return "left > right"
    return "left == right (equivalent)"


def quote_identifier(name: str) -> str:
    """Quote a SQL identifier, doubling embedded double quotes."""
    return '"' + str(name).replace('"', '""') + '"'


def _collation_names_equal(left: Any, right: str) -> bool:
    return isinstance(left, str) and left.lower() == right.lower()


@dataclass(frozen=True)
class CollationChange:
    """A single character-pair relation that differs between two versions."""

    #: Machine-readable kind: equivalence_split, equivalence_added
    #: or order_reversed.
    kind: str
    #: First probed character.
    left: str
    #: Second probed character.
    right: str
    #: Normalized relation under the old version (-1/0/1).
    old_relation: int
    #: Normalized relation under the new version (-1/0/1).
    new_relation: int

    @property
    def is_equivalence_change(self) -> bool:
        """Whether the pair crossed the equivalent/non-equivalent boundary."""
        return (self.old_relation == 0) != (self.new_relation == 0)

    def explain(self) -> str:
        """Return a human-readable description of this change."""
        return (
            f"{self.kind}: {self.left!r} and {self.right!r} changed from "
            f"{_relation_word(self.old_relation)} to {_relation_word(self.new_relation)}"
        )


@dataclass(frozen=True)
class CollationVersion:
    """An immutable, versioned collation rule.

    Instances are value objects: once registered they are not mutated or
    replaced, so every connection that pins (name, version) observes the
    exact same comparison behavior.
    """

    #: Logical collation name used by callers and SQL COLLATE clauses.
    name: str
    #: Version identifier (e.g. "v1", "2026.12-table2").
    version: str
    #: Comparator with the SQLite convention: negative/zero/positive.
    compare: CollationCompare
    #: Optional human-readable description of the rule table.
    description: str = ""
    #: Optional structured list of known character changes for documentation.
    changes: tuple[CollationChange, ...] = field(default_factory=tuple)

    def __call__(self, left: str, right: str) -> int:
        """Compare two strings, always returning a normalized sign."""
        return normalize_relation(self.compare(left, right))

    def relation(self, left: str, right: str) -> int:
        """Return the normalized relation (-1/0/1) of two strings."""
        return self(left, right)

    @property
    def key(self) -> tuple[str, str]:
        """The stable identity of this version within a registry."""
        return (self.name, str(self.version))

    def __str__(self) -> str:
        return f"CollationVersion({self.name!r}, version={self.version!r})"


#: Alias for callers that prefer the "rule" vocabulary.
CollationRule = CollationVersion
#: Alias for callers that prefer the "entry" vocabulary.
CollationEntry = CollationVersion
#: Alias for callers that prefer the "versioned collation" vocabulary.
VersionedCollation = CollationVersion


@dataclass(frozen=True)
class CollationDiff:
    """The explainable difference between two collation versions."""

    name: str
    old_version: str
    new_version: str
    changes: tuple[CollationChange, ...] = field(default_factory=tuple)

    @property
    def changed_pairs(self) -> tuple[tuple[str, str], ...]:
        """All (left, right) character pairs whose relation changed."""
        return tuple((change.left, change.right) for change in self.changes)

    @property
    def has_changes(self) -> bool:
        """Whether any probed character relation changed."""
        return bool(self.changes)

    def explain(self) -> str:
        """Return a multi-line, human-readable explanation of the differences."""
        if not self.changes:
            return (
                f"Collation {self.name!r}: {self.old_version} and {self.new_version} "
                "agree on every probed character pair."
            )
        lines = [
            f"Collation {self.name!r} changed {self.old_version} -> {self.new_version}: "
            f"{len(self.changes)} character relation(s) differ."
        ]
        lines.extend(f"  - {change.explain()}" for change in self.changes)
        return "\n".join(lines)


@dataclass(frozen=True)
class IndexSpec:
    """A caller-declared index that must be verified and possibly rebuilt."""

    #: Index name as it appears in sqlite_master.
    index: str
    #: Optional table name; resolved from sqlite_master when omitted.
    table: Optional[str] = None


IndexSpecLike = Union[str, IndexSpec, Sequence[Any]]


def normalize_index_specs(
    indexes: Optional[Iterable[IndexSpecLike]],
) -> list[IndexSpec]:
    """Normalize index declarations into a list of IndexSpec.

    Accepted forms:

    - a plain index name string: "idx_place_name"
    - an IndexSpec
    - a (index_name,) or (index_name, table_name) sequence
    """
    if indexes is None:
        return []
    specs: list[IndexSpec] = []
    for item in indexes:
        if isinstance(item, IndexSpec):
            specs.append(item)
        elif isinstance(item, str):
            specs.append(IndexSpec(index=item))
        elif isinstance(item, Sequence):
            if not item:
                raise CollationError("index declaration sequence must not be empty")
            index_name = str(item[0])
            table_name = str(item[1]) if len(item) > 1 and item[1] is not None else None
            specs.append(IndexSpec(index=index_name, table=table_name))
        else:
            raise CollationError(f"unsupported index declaration: {item!r}")
    return specs


@dataclass(frozen=True)
class IndexIssue:
    """A single problem found while verifying a declared index."""

    #: missing, collation_mismatch, stale_order, unverifiable or error.
    kind: str
    detail: str
    #: Concrete (previous_value, next_value, relation) inversions.
    pairs: tuple[tuple[str, str, int], ...] = ()


@dataclass
class IndexReport:
    """Verification result for one declared index under a pinned version."""

    index: str
    version: str
    table: Optional[str] = None
    #: Collation sequence name recorded by the index.
    collation: Optional[str] = None
    #: One of ok, stale, mismatch, missing, error.
    status: str = "ok"
    checked_rows: int = 0
    issues: list[IndexIssue] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        """Whether the index exists, uses the pinned collation and is ordered."""
        return self.status == "ok"

    @property
    def stale(self) -> bool:
        """Whether the index order contradicts the pinned collation version."""
        return self.status == "stale"

    @property
    def needs_rebuild(self) -> bool:
        """Whether rebuilding the index with the pinned rule is advised."""
        return self.status in ("stale", "mismatch")

    def explain(self) -> str:
        """Return a human-readable explanation of the index state."""
        if self.status == "ok":
            return (
                f"index {self.index!r} on {self.table!r} is ordered by "
                f"{self.collation!r}@{self.version} ({self.checked_rows} rows checked)."
            )
        lines = [
            f"index {self.index!r} (table={self.table!r}) status={self.status} "
            f"for {self.collation!r}@{self.version}:"
        ]
        lines.extend(f"  - [{issue.kind}] {issue.detail}" for issue in self.issues)
        return "\n".join(lines)


def _collect_diff_pairs(
    samples: Iterable[str],
    pairs: Iterable[tuple[str, str]],
) -> list[tuple[str, str]]:
    characters: list[str] = []
    seen: set[str] = set()
    for sample in samples:
        for char in sample:
            if char not in seen:
                seen.add(char)
                characters.append(char)
    if len(characters) > MAX_DIFF_CHARACTERS:
        characters = characters[:MAX_DIFF_CHARACTERS]

    probed: list[tuple[str, str]] = []
    probed_set: set[tuple[str, str]] = set()
    for pair in pairs:
        left, right = pair[0], pair[1]
        key = (left, right)
        if key not in probed_set:
            probed_set.add(key)
            probed.append((left, right))
    for i, left in enumerate(characters):
        for right in characters[i + 1 :]:
            key = (left, right)
            if key not in probed_set:
                probed_set.add(key)
                probed.append((left, right))
    return probed


def diff_versions(
    old: CollationVersion,
    new: CollationVersion,
    samples: Iterable[str] = (),
    pairs: Iterable[tuple[str, str]] = (),
) -> CollationDiff:
    """Compare two rule versions over character pairs.

    Every distinct character found in samples is paired with every other
    character, so an equivalence fix between two variant characters is
    detected even when sample words never place them side by side.  Additional
    explicit pairs are always probed.
    """
    changes: list[CollationChange] = []
    for left, right in _collect_diff_pairs(samples, pairs):
        old_relation = old.relation(left, right)
        new_relation = new.relation(left, right)
        if old_relation == new_relation:
            continue
        if old_relation == 0:
            kind = "equivalence_split"
        elif new_relation == 0:
            kind = "equivalence_added"
        else:
            kind = "order_reversed"
        changes.append(
            CollationChange(
                kind=kind,
                left=left,
                right=right,
                old_relation=old_relation,
                new_relation=new_relation,
            )
        )
    return CollationDiff(
        name=old.name,
        old_version=str(old.version),
        new_version=str(new.version),
        changes=tuple(changes),
    )


class CollationRegistry:
    """Thread-safe catalog of versioned collation rules.

    A registry is independent of any particular database connection, so the
    same version can be installed on the original long-lived connection and
    again on every reopened connection.  Version entries are immutable and
    duplicate registration of the same (name, version) is idempotent.
    """

    def __init__(self) -> None:
        self._versions: dict[tuple[str, str], CollationVersion] = {}
        self._latest: dict[str, str] = {}
        self._lock = threading.RLock()

    def register(
        self,
        name: str,
        version: str,
        compare: CollationCompare,
        *,
        description: str = "",
        changes: Sequence[CollationChange] = (),
    ) -> CollationVersion:
        """Register an immutable (name, version) rule.

        Re-registering the same version with the same comparator returns the
        existing entry.  Registering the same version with a different
        comparator raises CollationVersionConflict to protect the meaning of
        a released version.
        """
        version_id = str(version)
        key = (name, version_id)
        with self._lock:
            existing = self._versions.get(key)
            if existing is not None:
                if existing.compare is not compare and not _same_comparator(
                    existing.compare, compare
                ):
                    raise CollationVersionConflict(
                        f"collation {name!r} version {version_id!r} is already "
                        "registered with a different comparator; versions are immutable"
                    )
                return existing

            spec = CollationVersion(
                name=name,
                version=version_id,
                compare=compare,
                description=description,
                changes=tuple(changes),
            )
            self._versions[key] = spec
            self._latest[name] = version_id
            LOG.debug("registered collation %s@%s", name, version_id)
            return spec

    def get(self, name: str, version: Optional[str] = None) -> CollationVersion:
        """Return a registered version, or the latest registered for name."""
        with self._lock:
            version_id = str(version) if version is not None else self._latest.get(name)
            if version_id is None:
                raise CollationError(f"no collation versions registered for {name!r}")
            spec = self._versions.get((name, version_id))
            if spec is None:
                available = ", ".join(self.versions(name)) or "<none>"
                raise CollationError(
                    f"collation {name!r} version {version_id!r} is not registered; "
                    f"available versions: {available}"
                )
            return spec

    def versions(self, name: str) -> tuple[str, ...]:
        """Return registered version ids for name in registration order."""
        with self._lock:
            return tuple(
                version
                for (registered_name, version) in self._versions
                if registered_name == name
            )

    def names(self) -> tuple[str, ...]:
        """Return all logical collation names in the registry."""
        with self._lock:
            return tuple(dict.fromkeys(name for name, _ in self._versions))

    def diff(
        self,
        name: str,
        old_version: str,
        new_version: str,
        samples: Iterable[str] = (),
        pairs: Iterable[tuple[str, str]] = (),
    ) -> CollationDiff:
        """Explain character-relation changes between registered versions."""
        old = self.get(name, old_version)
        new = self.get(name, new_version)
        return diff_versions(old, new, samples=samples, pairs=pairs)

    async def install(
        self,
        connection: Any,
        name: str,
        version: Optional[str] = None,
        *,
        indexes: Optional[Iterable[IndexSpecLike]] = None,
        verify: bool = True,
        rebuild: Union[bool, Iterable[str]] = False,
        rebuild_indexes: Optional[Iterable[IndexSpecLike]] = None,
        collation_name: Optional[str] = None,
    ) -> CollationHandle:
        """Install a registered version onto an aiosqlite Connection.

        Convenience wrapper around Connection.register_collation.
        """
        spec = self.get(name, version)
        return await connection.register_collation(
            spec,
            indexes=indexes,
            verify=verify,
            rebuild=rebuild,
            rebuild_indexes=rebuild_indexes,
            collation_name=collation_name,
            registry=self,
        )

    # Alternate name for the install method.
    apply = install


#: Alias for callers that prefer the "manager" vocabulary.
CollationManager = CollationRegistry


def _same_comparator(left: CollationCompare, right: CollationCompare) -> bool:
    """Best-effort identity/equality check for re-registered comparators."""
    if left is right:
        return True
    if getattr(left, "__code__", None) is not None and getattr(
        right, "__code__", None
    ) is getattr(left, "__code__", None):
        return True
    return False


#: Process-wide default registry; callers may also own a private instance.
default_registry = CollationRegistry()


def _collation_is_registered(db: sqlite3.Connection, collation_name: str) -> bool:
    try:
        rows = db.execute("PRAGMA collation_list").fetchall()
    except sqlite3.Error:
        return False
    return any(_collation_names_equal(row[1], collation_name) for row in rows)


def _remove_collation(db: sqlite3.Connection, collation_name: str) -> None:
    try:
        db.create_collation(collation_name, None)
    except Exception:  # noqa: BLE001 - best-effort rollback
        LOG.debug("failed to remove probe collation %r", collation_name, exc_info=True)


def _probe_collation_call(db: sqlite3.Connection, collation_name: str) -> None:
    """Force the candidate callback to run on a trivial two-row ordering."""
    sql = (
        "SELECT x FROM (SELECT 'a' AS x UNION ALL SELECT 'b') "
        f"ORDER BY x COLLATE {quote_identifier(collation_name)}"
    )
    cursor = db.execute(sql)
    try:
        cursor.fetchall()
    finally:
        cursor.close()


def _probe_index_columns(
    db: sqlite3.Connection,
    specs: Sequence[IndexSpec],
    collation_name: str,
) -> list[tuple[str, str]]:
    """Resolve (table, leading_column) probes for declared indexes."""
    probes: list[tuple[str, str]] = []
    for spec in specs:
        master = db.execute(
            "SELECT tbl_name FROM sqlite_master WHERE type='index' AND name=?",
            (spec.index,),
        ).fetchone()
        if master is None:
            continue
        table = spec.table or str(master[0])
        xinfo = db.execute(
            "SELECT name, coll, key FROM pragma_index_xinfo(?)", (spec.index,)
        ).fetchall()
        leading = next((row for row in xinfo if row[2]), None)
        if leading is None or not _collation_names_equal(leading[1], collation_name):
            continue
        column = leading[0]
        if isinstance(column, str) and column:
            probes.append((table, column))
    return probes


def _probe_table_order(
    db: sqlite3.Connection,
    table: str,
    column: str,
    collation_name: str,
) -> None:
    """Sort real table values through the candidate without using an index."""
    sql = (
        f"SELECT {quote_identifier(column)} FROM {quote_identifier(table)} "
        f"NOT INDEXED ORDER BY {quote_identifier(column)} "
        f"COLLATE {quote_identifier(collation_name)}"
    )
    cursor = db.execute(sql)
    try:
        cursor.fetchall()
    finally:
        cursor.close()


def install_collation_sync(
    db: sqlite3.Connection,
    collation_name: str,
    version: CollationVersion,
    specs: Sequence[IndexSpec] = (),
) -> None:
    """Install and probe a candidate collation on the worker thread.

    Raises CollationInstallError (with the original error chained) if
    registration or any probe fails; the candidate callback is removed again
    so a failed install cannot leave a broken rule behind.
    """
    if _collation_is_registered(db, collation_name):
        raise CollationVersionConflict(
            f"collation {collation_name!r} is already registered on this connection; "
            "versioned registration never overwrites it in place"
        )
    try:
        db.create_collation(collation_name, version)
        _probe_collation_call(db, collation_name)
        for table, column in _probe_index_columns(db, specs, collation_name):
            _probe_table_order(db, table, column, collation_name)
    except CollationInstallError:
        _remove_collation(db, collation_name)
        raise
    except Exception as exc:
        _remove_collation(db, collation_name)
        raise CollationInstallError(
            f"candidate collation {collation_name!r} version {version.version!r} "
            f"failed installation: {type(exc).__name__}: {exc}"
        ) from exc


def _compare_index_value(
    version: CollationVersion,
    previous: Any,
    current: Any,
) -> Optional[int]:
    """Compare adjacent index values; None means not text-comparable."""
    if previous is None or current is None:
        if previous is None and current is not None:
            return -1
        if current is None and previous is not None:
            return 1
        return 0
    if not isinstance(previous, str) or not isinstance(current, str):
        return None
    return version.relation(previous, current)


def verify_indexes_sync(
    db: sqlite3.Connection,
    version: CollationVersion,
    collation_name: str,
    specs: Sequence[IndexSpec],
) -> list[IndexReport]:
    """Verify declared indexes against the pinned collation version.

    Each report is independent: a problem with one index (or with the verifier
    itself) is recorded on that report instead of aborting registration.
    """
    reports: list[IndexReport] = []
    for spec in specs:
        report = IndexReport(index=spec.index, version=version.version)
        try:
            master = db.execute(
                "SELECT tbl_name FROM sqlite_master WHERE type='index' AND name=?",
                (spec.index,),
            ).fetchone()
            if master is None:
                report.status = "missing"
                report.issues.append(
                    IndexIssue(
                        kind="missing",
                        detail=f"no index named {spec.index!r} exists in sqlite_master",
                    )
                )
                reports.append(report)
                continue

            table = spec.table or str(master[0])
            report.table = table
            xinfo = db.execute(
                "SELECT seqno, cid, name, desc, coll, key FROM pragma_index_xinfo(?)",
                (spec.index,),
            ).fetchall()
            key_rows = [row for row in xinfo if row[5]]
            # Column order from pragma_index_xinfo:
            # seqno(0), cid(1), name(2), desc(3), coll(4), key(5).
            report.collation = key_rows[0][4] if key_rows else None

            if not key_rows:
                report.status = "error"
                report.issues.append(
                    IndexIssue(kind="unverifiable", detail="index has no key columns")
                )
                reports.append(report)
                continue

            leading = key_rows[0]
            leading_collation = leading[4]
            if not _collation_names_equal(leading_collation, collation_name):
                report.status = "mismatch"
                report.issues.append(
                    IndexIssue(
                        kind="collation_mismatch",
                        detail=(
                            f"leading key uses collation {leading_collation!r} but the "
                            f"connection pinned {collation_name!r}@{version.version}; "
                            "the index was not built for this rule"
                        ),
                    )
                )
                reports.append(report)
                continue

            column = leading[2]
            if not isinstance(column, str) or not column:
                report.status = "error"
                report.issues.append(
                    IndexIssue(
                        kind="unverifiable",
                        detail="leading index key is an expression; automatic ordering "
                        "verification supports column indexes",
                    )
                )
                reports.append(report)
                continue

            ordered_rows = db.execute(
                f"SELECT {quote_identifier(column)} FROM "
                f"{quote_identifier(table)} INDEXED BY {quote_identifier(spec.index)}"
            ).fetchall()
            values = [row[0] for row in ordered_rows]
            report.checked_rows = len(values)

            inversions: list[tuple[str, str, int]] = []
            for previous, current in zip(values, values[1:]):
                relation = _compare_index_value(version, previous, current)
                if relation is not None and relation > 0:
                    inversions.append((previous, current, relation))

            if inversions:
                report.status = "stale"
                report.issues.append(
                    IndexIssue(
                        kind="stale_order",
                        detail=(
                            f"index order violates {collation_name!r}@{version.version}: "
                            f"{len(inversions)} adjacent inversion(s); rebuild the index "
                            "with the pinned rule (handle.rebuild())"
                        ),
                        pairs=tuple(inversions[:MAX_REPORTED_PAIRS]),
                    )
                )
            else:
                report.status = "ok"
        except Exception as exc:  # noqa: BLE001 - report per-index failure
            report.status = "error"
            report.issues.append(
                IndexIssue(kind="error", detail=f"{type(exc).__name__}: {exc}")
            )
            LOG.debug("index verification failed for %s", spec.index, exc_info=True)
        reports.append(report)
    return reports


def rebuild_indexes_sync(db: sqlite3.Connection, names: Sequence[str]) -> list[str]:
    """Rebuild the given indexes with the collation currently registered."""
    rebuilt: list[str] = []
    for index_name in names:
        db.execute(f"REINDEX {quote_identifier(index_name)}")
        rebuilt.append(index_name)
    db.commit()
    return rebuilt


async def verify_indexes(
    connection: Any,
    version: CollationVersion,
    collation_name: str,
    specs: Sequence[IndexSpec],
) -> list[IndexReport]:
    """Run verify_indexes_sync on the connection worker thread."""
    return await connection._execute(
        verify_indexes_sync,
        connection._conn,
        version,
        collation_name,
        specs,
    )


async def rebuild_indexes(connection: Any, names: Sequence[str]) -> list[str]:
    """Run rebuild_indexes_sync on the connection worker thread."""
    return await connection._execute(
        rebuild_indexes_sync,
        connection._conn,
        list(names),
    )


class CollationHandle:
    """A connection's pinned binding to one immutable CollationVersion."""

    def __init__(
        self,
        *,
        connection: Any,
        registry: CollationRegistry,
        version: CollationVersion,
        name: str,
        collation_name: str,
        indexes: Sequence[IndexSpec],
        reports: Sequence[IndexReport] = (),
    ) -> None:
        self._connection = connection
        self.registry = registry
        self.version = version
        #: Logical collation name.
        self.name = name
        #: Concrete SQLite collation sequence name installed on the connection.
        self.collation_name = collation_name
        #: Declared index specifications.
        self.indexes: tuple[IndexSpec, ...] = tuple(indexes)
        #: Latest verification reports for the declared indexes.
        self.reports: list[IndexReport] = list(reports)

    @property
    def compare(self) -> CollationCompare:
        """The immutable comparator of the pinned version."""
        return self.version.compare

    @property
    def all_ok(self) -> bool:
        """True when every declared index verified as healthy."""
        return all(report.ok for report in self.reports)

    @property
    def stale_indexes(self) -> list[IndexReport]:
        """Reports for declared indexes that need rebuilding."""
        return [report for report in self.reports if report.needs_rebuild]

    async def verify(
        self,
        indexes: Optional[Iterable[IndexSpecLike]] = None,
    ) -> list[IndexReport]:
        """Re-run verification for the declared (or given) indexes."""
        specs = normalize_index_specs(indexes if indexes is not None else self.indexes)
        reports = await verify_indexes(
            self._connection, self.version, self.collation_name, specs
        )
        self.reports = reports
        return reports

    async def rebuild(
        self,
        indexes: Optional[Iterable[IndexSpecLike]] = None,
    ) -> list[IndexReport]:
        """Rebuild the declared (or given) indexes, then verify them again."""
        specs = normalize_index_specs(indexes if indexes is not None else self.indexes)
        await rebuild_indexes(self._connection, [spec.index for spec in specs])
        reports = await self.verify(specs)
        return reports

    def diff(
        self,
        other: Union["CollationHandle", CollationVersion],
        samples: Iterable[str] = (),
        pairs: Iterable[tuple[str, str]] = (),
    ) -> CollationDiff:
        """Explain relation differences versus another handle or version."""
        other_version = other.version if isinstance(other, CollationHandle) else other
        if not isinstance(other_version, CollationVersion):
            raise CollationError("diff() expects a CollationHandle or CollationVersion")
        return diff_versions(self.version, other_version, samples=samples, pairs=pairs)

    def explain(self) -> str:
        """Summarize the pinned version and the declared index state."""
        lines = [
            f"Pinned collation {self.name!r}@{self.version.version} "
            f"(SQLite name {self.collation_name!r})."
        ]
        if self.version.description:
            lines.append(f"Rule table: {self.version.description}")
        if not self.reports:
            lines.append("No indexes declared or verified.")
        for report in self.reports:
            lines.append(report.explain())
        return "\n".join(lines)

    def __repr__(self) -> str:
        return (
            "CollationHandle("
            f"name={self.name!r}, version={self.version.version!r}, "
            f"collation_name={self.collation_name!r}, indexes={len(self.indexes)})"
        )


async def register_collation(
    connection: Any,
    name: Union[str, CollationVersion],
    compare: Optional[CollationCompare] = None,
    version: Optional[str] = None,
    *,
    registry: Optional[CollationRegistry] = None,
    collation_name: Optional[str] = None,
    indexes: Optional[Iterable[IndexSpecLike]] = None,
    verify: bool = True,
    rebuild: Union[bool, Iterable[str]] = False,
    rebuild_indexes: Optional[Iterable[IndexSpecLike]] = None,
    description: str = "",
    changes: Sequence[CollationChange] = (),
) -> CollationHandle:
    """Module-level facade for Connection.register_collation."""
    return await connection.register_collation(
        name,
        compare,
        version,
        registry=registry,
        collation_name=collation_name,
        indexes=indexes,
        verify=verify,
        rebuild=rebuild,
        rebuild_indexes=rebuild_indexes,
        description=description,
        changes=changes,
    )
