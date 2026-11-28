from __future__ import annotations

from dataclasses import dataclass, field
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from dissect.database.ese.record import Record
    from dissect.database.ese.util import RecordValue


@dataclass
class RecordPosition:
    """A position of a node within an ESE B+Tree.

    Args:
        page_num: The logical page number the node is on.
        node_num: The node number within the page.
    """

    page_num: int
    node_num: int

    def __str__(self) -> str:
        return f"page {self.page_num} node {self.node_num}"


@dataclass
class CursorView:
    """A snapshot of the read view of a cursor at a specific point in time.

    Args:
        page_num: The logical page number the cursor is on.
        node_num: The node number within the page the cursor is on.
    """

    page_num: int
    node_num: int

    def __str__(self) -> str:
        return f"page {self.page_num} node {self.node_num}"


@dataclass
class IndexRoute:
    """Describes how a forensic query was routed through the indexes of a table.

    Args:
        table_name: The name of the table that was queried.
        index_name: The name of the index that was searched.
        index_root_page: The root page number of the index that was searched.
        is_primary: Whether the searched index is the primary index.
        table_root_page: The root page number of the table data tree that secondary
                         index entries are resolved through, or ``None`` for the primary index.
    """

    table_name: str
    index_name: str
    index_root_page: int
    is_primary: bool
    table_root_page: int | None = None

    def describe(self) -> str:
        """Return a human readable description of the index route."""
        if self.is_primary:
            return f"primary index {self.index_name!r} (root page {self.index_root_page}) of table {self.table_name!r}"
        return (
            f"secondary index {self.index_name!r} (root page {self.index_root_page}) of table {self.table_name!r}, "
            f"records resolved through the table data tree (root page {self.table_root_page})"
        )


@dataclass
class RecordEvidence:
    """A confirmed record of a forensic query, with the evidence of where it was found.

    Args:
        record: The confirmed record.
        key: The index key of the record, as stored in the searched index.
        index_position: The position of the entry in the searched index.
        record_position: The position of the record in the table data tree.
                         Equal to ``index_position`` for the primary index.
    """

    record: Record = field(repr=False)
    key: bytes
    index_position: RecordPosition
    record_position: RecordPosition


@dataclass
class UnresolvedCandidate:
    """A remaining candidate of a forensic query that can neither be confirmed nor excluded.

    Args:
        page_num: The logical page number that could not be read, or ``None`` if unknown.
        reason: The error that was encountered while reading.
        description: A human readable description of what cannot be excluded.
    """

    page_num: int | None
    reason: str
    description: str


@dataclass
class EvidenceReport:
    """The result of a forensic multi-result evidence query.

    Contains all records that could be confirmed, as well as the remaining candidates
    that cannot be excluded because parts of the index were unreadable (for example
    a missing page in an archived copy of the database).

    Args:
        query: The columns and values that were searched for.
        key: The index key that was searched for.
        route: The index route the query was routed through.
        view_before: The read view of the cursor before the query.
        view_after: The read view of the cursor after the query.
        records: The confirmed records, in the order they were found.
        unresolved: The remaining candidates that cannot be excluded.
    """

    query: dict[str, RecordValue]
    key: bytes
    route: IndexRoute
    view_before: CursorView
    view_after: CursorView | None = None
    records: list[RecordEvidence] = field(default_factory=list)
    unresolved: list[UnresolvedCandidate] = field(default_factory=list)

    @property
    def complete(self) -> bool:
        """Return whether the query was fully resolved, i.e. no remaining candidates exist."""
        return not self.unresolved

    def explain(self) -> str:
        """Return a human readable explanation of what was confirmed and what cannot be excluded."""
        lines = [
            f"Evidence report for query {self.query} on table {self.route.table_name!r}",
            f"Index route: {self.route.describe()}",
            f"Read view: cursor at {self.view_before} before the query",
        ]
        if self.view_after is not None:
            lines.append(f"Read view: cursor at {self.view_after} after the query")

        if self.records:
            lines.append(f"Confirmed {len(self.records)} record(s):")
            lines.extend(
                f"  - key {evidence.key.hex()} at index {evidence.index_position}, record at {evidence.record_position}"
                for evidence in self.records
            )
        else:
            lines.append("Confirmed 0 records")

        if self.unresolved:
            lines.append(f"Traversal incomplete, {len(self.unresolved)} candidate(s) cannot be excluded:")
            for candidate in self.unresolved:
                page = f"page {candidate.page_num}" if candidate.page_num is not None else "unknown page"
                lines.append(f"  - {page}: {candidate.description} ({candidate.reason})")
        else:
            lines.append("Traversal complete, no remaining candidates")

        return "\n".join(lines)
