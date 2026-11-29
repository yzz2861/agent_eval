"""Long value (LV) reference verification for ESE databases.

Bytes remaining in a long value tree do not, by themselves, prove that a deleted record once owned them.
This module cross-references three independent sources of evidence:

1. Long value tree metadata: the root chunk header of every long value, holding the declared
   reference count and the declared total size.
2. Long value tree chunks: the actual data fragments of every long value.
3. Currently visible record references: separated tagged fields in records that are still reachable
   through the table B+Tree.

Every long value association is classified as one of:

- ACTIVE: a visible record references the long value, the column identity is resolved and the
  declared reference count matches the number of observed references. These associations are proven.
- ORPHANED: long value data is present in the tree, but no visible record references it.
  These are residual bytes, not proof of prior ownership.
- INDETERMINATE: the evidence is incomplete or contradictory (dangling references, reference
  count mismatches, missing chunks, unresolved column identity). These are leads for further
  investigation, not conclusions.

When the catalog or column interpretation is incomplete (e.g. a column was dropped or rebuilt and the
tagged field identifier no longer resolves, or resolves to an incompatible column), no content
attribution is guessed: the reference is recorded with its raw column identifier only and the
association is demoted to a lead.

The source database is only ever read; nothing is written back. All associations carry the table and
column identity they were observed under.
"""

from __future__ import annotations

import enum
import struct
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

from dissect.database.ese.c_ese import TAGFLD_HEADER, JET_coltyp

if TYPE_CHECKING:
    from dissect.database.ese.ese import ESE
    from dissect.database.ese.record import RecordData
    from dissect.database.ese.table import Table

# Separated instance flag in the value offset array of a multi-value tagged field
F_SEPARATED_INSTANCE = 0x8000

# Column types that may legitimately own a separated long value
LV_COLUMN_TYPES = (JET_coltyp.LongText, JET_coltyp.LongBinary, JET_coltyp.SLV)


class LVReferenceStatus(enum.Enum):
    """Verification status of a single long value association."""

    ACTIVE = "active"
    ORPHANED = "orphaned"
    INDETERMINATE = "indeterminate"


@dataclass
class LongValueChunk:
    """A single data fragment of a long value, as stored in the long value tree."""

    offset: int
    size: int


@dataclass
class LongValueMetadata:
    """Metadata of a single long value, read from the long value tree of a table.

    Args:
        lid: The long value key as stored in referencing records.
        declared_refs: The reference count declared in the root chunk header, if readable.
        declared_size: The total value size declared in the root chunk header, if readable.
        chunks: The data fragments found in the tree.
        issues: Integrity problems observed while reading the tree.
    """

    lid: bytes
    declared_refs: int | None = None
    declared_size: int | None = None
    chunks: list[LongValueChunk] = field(default_factory=list)
    issues: list[str] = field(default_factory=list)

    @property
    def chunk_count(self) -> int:
        return len(self.chunks)


@dataclass
class LongValueReference:
    """A reference to a long value from a currently visible record.

    Always carries the table and column identity it was observed under. If the column identifier
    cannot be resolved through the catalog, column_name is None and column_known is False;
    no content attribution is made in that case.
    """

    table: str
    column_id: int
    column_name: str | None
    record_key: bytes
    lid: bytes
    column_known: bool
    column_consistent: bool
    multivalue: bool = False


@dataclass
class LVAssociation:
    """The verified join of long value tree data and visible record references for one key."""

    lid: bytes
    status: LVReferenceStatus
    references: list[LongValueReference] = field(default_factory=list)
    metadata: LongValueMetadata | None = None
    reasons: list[str] = field(default_factory=list)


@dataclass
class LVVerificationReport:
    """Result of verifying all long value associations of one or more tables."""

    associations: list[LVAssociation] = field(default_factory=list)

    @property
    def verified(self) -> list[LVAssociation]:
        """Associations that are proven: visible record, resolved column, consistent counts."""
        return [a for a in self.associations if a.status is LVReferenceStatus.ACTIVE]

    @property
    def orphaned(self) -> list[LVAssociation]:
        """Residual long value data with no visible record reference."""
        return [a for a in self.associations if a.status is LVReferenceStatus.ORPHANED]

    @property
    def leads(self) -> list[LVAssociation]:
        """Associations with insufficient evidence; leads for further investigation."""
        return [a for a in self.associations if a.status is LVReferenceStatus.INDETERMINATE]

    def render(self) -> str:
        """Render a human-readable report, separating proven associations from mere leads."""
        lines = ["Long value reference verification report", "=" * 44, ""]

        lines.append(f"Verified associations ({len(self.verified)}):")
        for assoc in self.verified:
            lines.extend(_render_association(assoc))
        lines.append("")

        lines.append(f"Orphaned long value remnants ({len(self.orphaned)}):")
        for assoc in self.orphaned:
            lines.extend(_render_association(assoc))
        lines.append("")

        lines.append(f"Leads requiring further investigation ({len(self.leads)}):")
        for assoc in self.leads:
            lines.extend(_render_association(assoc))
        lines.append("")

        return "\n".join(lines)


def _render_association(assoc: LVAssociation) -> list[str]:
    lines = [f"  - lid={assoc.lid.hex()} status={assoc.status.value}"]
    meta = assoc.metadata
    if meta is not None:
        lines.append(
            f"    tree: declared_refs={meta.declared_refs} declared_size={meta.declared_size} chunks={meta.chunk_count}"
        )
    for ref in assoc.references:
        column = f"{ref.column_name} (id {ref.column_id})" if ref.column_known else f"unresolved (id {ref.column_id})"
        lines.append(f"    ref: table={ref.table} column={column} record={ref.record_key.hex()}")
    lines.extend(f"    reason: {reason}" for reason in assoc.reasons)
    return lines


def read_lv_tree(table: Table) -> dict[bytes, LongValueMetadata]:
    """Read all long value metadata and chunks from the long value tree of a table.

    Args:
        table: The table to read the long value tree of.

    Returns:
        A mapping of long value keys (as stored in referencing records) to their metadata.
    """
    try:
        root_page = table.lv_page
    except TypeError:
        return {}

    nodes = [(bytes(node.key), bytes(node.data)) for node in root_page.iter_leaf_nodes()]
    key_set = {key for key, _ in nodes}

    # A node is a chunk node if its key is exactly a root key plus a big-endian uint32 offset.
    # What remains are root nodes, holding the declared reference count and total size.
    roots: dict[bytes, bytes] = {}
    chunks: dict[bytes, list[tuple[int, bytes]]] = {}
    for key, data in nodes:
        prefix = key[:-4]
        if len(key) > 4 and prefix in key_set:
            offset = struct.unpack(">I", key[-4:])[0]
            chunks.setdefault(prefix, []).append((offset, data))
        else:
            roots[key] = data

    result = {}
    for rkey, data in roots.items():
        lid = rkey[::-1]
        meta = LongValueMetadata(lid=lid)

        if len(data) >= 8:
            meta.declared_refs, meta.declared_size = struct.unpack("<2I", data[:8])
        else:
            meta.issues.append(f"root chunk header truncated: {len(data)} of 8 bytes readable")

        seen_offsets = set()
        for offset, chunk_data in sorted(chunks.get(rkey, [])):
            if offset in seen_offsets:
                meta.issues.append(f"duplicate chunk at offset {offset}")
            seen_offsets.add(offset)
            meta.chunks.append(LongValueChunk(offset=offset, size=len(chunk_data)))

        if meta.chunks and meta.chunks[0].offset != 0:
            meta.issues.append(f"first chunk missing: chunks start at offset {meta.chunks[0].offset}")

        if meta.declared_size is not None and meta.chunks and meta.chunks[-1].offset >= meta.declared_size:
            meta.issues.append(f"chunk offset {meta.chunks[-1].offset} at or beyond declared size {meta.declared_size}")

        result[lid] = meta

    return result


def collect_references(table: Table) -> list[LongValueReference]:
    """Collect all long value references from the currently visible records of a table.

    Both fully separated tagged values and separated instances of multi-value tagged fields are
    collected. Every reference carries the table and column identity it was observed under.

    Args:
        table: The table to collect visible long value references from.
    """
    references = []
    for record in table.records():
        data = record._data
        if data.header is None:
            continue

        record_key = bytes(record._node.key)
        for idx in range(data._tagged_data_count):
            tag_field = data._get_tag_field(idx)
            value = _tag_field_value(data, idx)
            if value is None:
                continue

            multivalue = False
            if tag_field.flags & TAGFLD_HEADER.Separated:
                lids = [bytes(value)]
            elif tag_field.flags & TAGFLD_HEADER.MultiValues:
                lids = _separated_instance_keys(bytes(value))
                multivalue = True
            else:
                continue

            column = table._column_id_map.get(tag_field.identifier)
            column_known = column is not None
            column_consistent = column_known and column.is_tagged and column.type in LV_COLUMN_TYPES

            references.extend(
                LongValueReference(
                    table=table.name,
                    column_id=tag_field.identifier,
                    column_name=column.name if column_known else None,
                    record_key=record_key,
                    lid=lid,
                    column_known=column_known,
                    column_consistent=column_consistent,
                    multivalue=multivalue,
                )
                for lid in lids
            )

    return references


def verify_long_values(db: ESE, tables: list[Table] | None = None) -> LVVerificationReport:
    """Verify long value references against the long value trees of the given tables.

    The database is only read, never written.

    Args:
        db: An instance of ESE.
        tables: The tables to verify. Defaults to all tables in the catalog.
    """
    report = LVVerificationReport()

    for table in tables if tables is not None else db.tables():
        tree = read_lv_tree(table)
        references = collect_references(table)

        references_by_lid: dict[bytes, list[LongValueReference]] = {}
        for ref in references:
            references_by_lid.setdefault(ref.lid, []).append(ref)

        for lid in sorted(set(tree) | set(references_by_lid)):
            report.associations.append(_classify(lid, tree.get(lid), references_by_lid.get(lid, [])))

    return report


def _classify(lid: bytes, meta: LongValueMetadata | None, references: list[LongValueReference]) -> LVAssociation:
    """Classify a single long value association from its tree metadata and visible references."""
    reasons = []

    if meta is None:
        reasons.append(f"referenced by {len(references)} visible record(s) but no long value tree entry exists")
        return LVAssociation(lid=lid, status=LVReferenceStatus.INDETERMINATE, references=references, reasons=reasons)

    if not references:
        reasons.append("long value data present in tree but no visible record references it")
        return LVAssociation(lid=lid, status=LVReferenceStatus.ORPHANED, metadata=meta, reasons=reasons)

    unresolved = {ref.column_id for ref in references if not ref.column_known}
    if unresolved:
        ids = ", ".join(str(i) for i in sorted(unresolved))
        reasons.append(f"column identity unresolved (id(s): {ids}); content attribution withheld")

    inconsistent = {ref.column_id for ref in references if ref.column_known and not ref.column_consistent}
    if inconsistent:
        ids = ", ".join(str(i) for i in sorted(inconsistent))
        reasons.append(f"column id(s) {ids} resolve to incompatible columns; catalog or column may have been rebuilt")

    if meta.declared_refs is not None and meta.declared_refs != len(references):
        reasons.append(
            f"reference count mismatch: tree declares {meta.declared_refs}, "
            f"but {len(references)} visible reference(s) observed"
        )

    reasons.extend(meta.issues)

    status = LVReferenceStatus.INDETERMINATE if reasons else LVReferenceStatus.ACTIVE
    return LVAssociation(lid=lid, status=status, references=references, metadata=meta, reasons=reasons)


def _tag_field_value(data: RecordData, idx: int) -> bytes | None:
    """Return the raw value bytes of the tagged field at the given index, or None if it is null."""
    tag_field = data._get_tag_field(idx)
    if tag_field.is_null:
        return None

    data_start = tag_field.offset
    if tag_field.has_extended_info:
        data_start += 1

    data_end = data._get_tag_field(idx + 1).offset if idx + 1 < data._tagged_data_count else len(data.data)

    offset = data._tagged_data_start
    return data.data[offset + data_start : offset + data_end]


def _separated_instance_keys(value: bytes) -> list[bytes]:
    """Extract the long value keys of separated instances from a multi-value tagged field value."""
    if len(value) < 2:
        return []

    first_value_offset = struct.unpack("<H", value[0:2])[0] & 0x7FFF
    num_values = first_value_offset // 2
    if len(value) < num_values * 2:
        return []

    value_offsets = (*struct.unpack(f"<{num_values}H", value[:first_value_offset]), len(value))

    keys = []
    for i in range(num_values):
        offset = value_offsets[i]
        if offset & F_SEPARATED_INSTANCE:
            keys.append(value[offset & 0x7FFF : value_offsets[i + 1] & 0x7FFF])

    return keys
