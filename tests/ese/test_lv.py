from __future__ import annotations

import struct
from types import SimpleNamespace
from typing import TYPE_CHECKING
from unittest.mock import MagicMock

from dissect.database.ese.c_ese import FIELDFLAG, PAGE_FLAG, TAGFLD_HEADER, JET_coltyp
from dissect.database.ese.lv import (
    LVReferenceStatus,
    collect_references,
    read_lv_tree,
    verify_long_values,
)
from dissect.database.ese.record import Record
from dissect.database.ese.table import Column, Table

if TYPE_CHECKING:
    from collections.abc import Iterator

LID = b"\x04\x03\x02\x01"
OTHER_LID = b"\x08\x07\x06\x05"

SEPARATED = int(TAGFLD_HEADER.LongValue | TAGFLD_HEADER.Separated)
MULTIVALUE = int(TAGFLD_HEADER.LongValue | TAGFLD_HEADER.MultiValues)


def make_db() -> MagicMock:
    db = MagicMock()
    db.has_small_pages = True
    db.impacket_compat = False
    return db


def make_table(columns: list[Column] | None = None, name: str = "test") -> Table:
    return Table(make_db(), name, 4, columns=columns or [])


def lv_column() -> Column:
    return Column(256, "Data", JET_coltyp.LongText, FIELDFLAG(0))


class LVPageStandIn:
    """Small stand-in for a long value tree root page."""

    def __init__(self, nodes: list[tuple[bytes, bytes]]):
        self._nodes = nodes

    def iter_leaf_nodes(self) -> Iterator[SimpleNamespace]:
        for key, data in self._nodes:
            yield SimpleNamespace(key=key, data=data)


def lv_tree_nodes(*entries: tuple[bytes, int, int, list[tuple[int, bytes]]]) -> list[tuple[bytes, bytes]]:
    """Build short long value tree node data: (lid, declared_refs, declared_size, chunks)."""
    nodes = []
    for lid, declared_refs, declared_size, chunks in entries:
        rkey = lid[::-1]
        nodes.append((rkey, struct.pack("<2I", declared_refs, declared_size)))
        for offset, chunk_data in chunks:
            nodes.append((rkey + struct.pack(">I", offset), chunk_data))
    return nodes


def set_lv_tree(table: Table, nodes: list[tuple[bytes, bytes]]) -> None:
    table._long_value_record = MagicMock()
    table.__dict__["lv_page"] = LVPageStandIn(nodes)


def make_record_data(tag_fields: list[tuple[int, int, bytes]]) -> bytes:
    """Build short record data (new record format, small page) with the given tagged fields.

    Every tagged field is encoded with extended info as (column_id, flags, value).
    """
    header = struct.pack("<BBH", 0, 127, 4)
    offset = 4 * len(tag_fields)
    tags = []
    payload = b""
    for column_id, flags, value in tag_fields:
        tags.append(column_id | ((offset | 0x4000) << 16))
        payload += bytes([flags]) + value
        offset += 1 + len(value)
    return header + b"".join(struct.pack("<I", tag) for tag in tags) + payload


def make_record(table: Table, key: bytes, tag_fields: list[tuple[int, int, bytes]]) -> Record:
    page = SimpleNamespace(flags=PAGE_FLAG.NewRecordFormat)
    node = SimpleNamespace(key=key, data=make_record_data(tag_fields), tag=SimpleNamespace(page=page))
    return Record(table, node)


def set_records(table: Table, records: list[Record]) -> None:
    table.records = lambda: iter(records)


def test_read_lv_tree_metadata_and_chunks() -> None:
    table = make_table()
    set_lv_tree(table, lv_tree_nodes((LID, 2, 9, [(0, b"hello"), (5, b"world")])))

    tree = read_lv_tree(table)

    assert set(tree) == {LID}
    meta = tree[LID]
    assert meta.declared_refs == 2
    assert meta.declared_size == 9
    assert meta.chunk_count == 2
    assert [(c.offset, c.size) for c in meta.chunks] == [(0, 5), (5, 5)]
    assert meta.issues == []


def test_read_lv_tree_missing_first_chunk() -> None:
    table = make_table()
    set_lv_tree(table, lv_tree_nodes((LID, 1, 9, [(5, b"world")])))

    meta = read_lv_tree(table)[LID]
    assert any("first chunk missing" in issue for issue in meta.issues)


def test_read_lv_tree_no_long_values() -> None:
    table = make_table()
    assert read_lv_tree(table) == {}


def test_collect_references_carries_table_and_column_identity() -> None:
    table = make_table(columns=[lv_column()])
    set_records(
        table,
        [
            make_record(table, b"rk1", [(256, SEPARATED, LID)]),
            make_record(table, b"rk2", [(256, SEPARATED, LID)]),
        ],
    )

    references = collect_references(table)

    assert len(references) == 2
    for ref, record_key in zip(references, [b"rk1", b"rk2"], strict=True):
        assert ref.table == "test"
        assert ref.column_id == 256
        assert ref.column_name == "Data"
        assert ref.record_key == record_key
        assert ref.lid == LID
        assert ref.column_known
        assert ref.column_consistent


def test_collect_references_multivalue_separated_instance() -> None:
    inline = b"inline"
    value = struct.pack("<HH", 4, (4 + len(inline)) | 0x8000) + inline + LID
    table = make_table(columns=[lv_column()])
    set_records(table, [make_record(table, b"rk1", [(256, MULTIVALUE, value)])])

    references = collect_references(table)

    assert len(references) == 1
    assert references[0].lid == LID
    assert references[0].multivalue


def test_same_value_multiple_references_verified() -> None:
    """Two visible records referencing the same long value, matching the declared count."""
    table = make_table(columns=[lv_column()])
    set_lv_tree(table, lv_tree_nodes((LID, 2, 5, [(0, b"hello")])))
    set_records(
        table,
        [
            make_record(table, b"rk1", [(256, SEPARATED, LID)]),
            make_record(table, b"rk2", [(256, SEPARATED, LID)]),
        ],
    )

    report = verify_long_values(table.db, tables=[table])

    assert len(report.associations) == 1
    assoc = report.verified[0]
    assert assoc.status is LVReferenceStatus.ACTIVE
    assert assoc.lid == LID
    assert len(assoc.references) == 2
    assert {ref.record_key for ref in assoc.references} == {b"rk1", b"rk2"}
    assert all(ref.table == "test" and ref.column_name == "Data" for ref in assoc.references)
    assert assoc.metadata.declared_refs == 2
    assert report.orphaned == []
    assert report.leads == []


def test_orphaned_remnant_is_not_attributed() -> None:
    """Long value bytes without a visible owner are residual, not proof of a deleted record."""
    table = make_table(columns=[lv_column()])
    set_lv_tree(table, lv_tree_nodes((LID, 1, 5, [(0, b"hello")])))
    set_records(table, [])

    report = verify_long_values(table.db, tables=[table])

    assert report.verified == []
    assert len(report.orphaned) == 1
    assoc = report.orphaned[0]
    assert assoc.status is LVReferenceStatus.ORPHANED
    assert assoc.references == []
    assert any("no visible record" in reason for reason in assoc.reasons)


def test_reference_count_mismatch_is_a_lead() -> None:
    """The tree declares more references than are visible: a lead, not a verified association."""
    table = make_table(columns=[lv_column()])
    set_lv_tree(table, lv_tree_nodes((LID, 3, 5, [(0, b"hello")])))
    set_records(table, [make_record(table, b"rk1", [(256, SEPARATED, LID)])])

    report = verify_long_values(table.db, tables=[table])

    assert report.verified == []
    assert len(report.leads) == 1
    assoc = report.leads[0]
    assert assoc.status is LVReferenceStatus.INDETERMINATE
    assert any("reference count mismatch" in reason for reason in assoc.reasons)


def test_dangling_reference_is_a_lead() -> None:
    """A visible record referencing a long value that is not in the tree."""
    table = make_table(columns=[lv_column()])
    set_lv_tree(table, lv_tree_nodes((OTHER_LID, 1, 5, [(0, b"hello")])))
    set_records(table, [make_record(table, b"rk1", [(256, SEPARATED, LID)])])

    report = verify_long_values(table.db, tables=[table])

    dangling = [a for a in report.leads if a.lid == LID]
    assert len(dangling) == 1
    assert dangling[0].metadata is None
    assert any("no long value tree entry" in reason for reason in dangling[0].reasons)
    assert [a.lid for a in report.orphaned] == [OTHER_LID]


def test_unknown_column_identity_withheld() -> None:
    """A tagged field whose column id is not in the catalog: no content attribution is guessed."""
    table = make_table(columns=[lv_column()])
    set_lv_tree(table, lv_tree_nodes((LID, 1, 5, [(0, b"hello")])))
    set_records(table, [make_record(table, b"rk1", [(999, SEPARATED, LID)])])

    report = verify_long_values(table.db, tables=[table])

    assert report.verified == []
    assert len(report.leads) == 1
    assoc = report.leads[0]
    ref = assoc.references[0]
    assert ref.column_id == 999
    assert ref.column_name is None
    assert not ref.column_known
    assert any("content attribution withheld" in reason for reason in assoc.reasons)


def test_rebuilt_column_is_a_lead() -> None:
    """A column id that was rebuilt with an incompatible type cannot own a long value."""
    rebuilt = Column(256, "Data", JET_coltyp.Long, FIELDFLAG(0))
    table = make_table(columns=[rebuilt])
    set_lv_tree(table, lv_tree_nodes((LID, 1, 5, [(0, b"hello")])))
    set_records(table, [make_record(table, b"rk1", [(256, SEPARATED, LID)])])

    report = verify_long_values(table.db, tables=[table])

    assert report.verified == []
    assert len(report.leads) == 1
    assoc = report.leads[0]
    assert assoc.references[0].column_known
    assert not assoc.references[0].column_consistent
    assert any("rebuilt" in reason for reason in assoc.reasons)


def test_incomplete_chunks_are_a_lead() -> None:
    """A matching reference and count, but the tree data itself is incomplete."""
    table = make_table(columns=[lv_column()])
    set_lv_tree(table, lv_tree_nodes((LID, 1, 9, [(5, b"world")])))
    set_records(table, [make_record(table, b"rk1", [(256, SEPARATED, LID)])])

    report = verify_long_values(table.db, tables=[table])

    assert report.verified == []
    assert len(report.leads) == 1
    assert any("first chunk missing" in reason for reason in report.leads[0].reasons)


def test_report_render_separates_proven_from_leads() -> None:
    table = make_table(columns=[lv_column()])
    set_lv_tree(
        table,
        lv_tree_nodes(
            (LID, 1, 5, [(0, b"hello")]),
            (OTHER_LID, 1, 5, [(0, b"world")]),
        ),
    )
    set_records(table, [make_record(table, b"rk1", [(256, SEPARATED, LID)])])

    report = verify_long_values(table.db, tables=[table])
    rendered = report.render()

    assert "Verified associations (1):" in rendered
    assert "Orphaned long value remnants (1):" in rendered
    assert "Leads requiring further investigation (0):" in rendered
    assert f"lid={LID.hex()} status=active" in rendered
    assert f"lid={OTHER_LID.hex()} status=orphaned" in rendered
    assert "table=test column=Data (id 256)" in rendered


def test_verify_is_read_only() -> None:
    table = make_table(columns=[lv_column()])
    set_lv_tree(table, lv_tree_nodes((LID, 1, 5, [(0, b"hello")])))
    set_records(table, [make_record(table, b"rk1", [(256, SEPARATED, LID)])])

    db = table.db
    db.tables.return_value = [table]
    report = verify_long_values(db)

    assert len(report.verified) == 1
    db.fh.write.assert_not_called()
