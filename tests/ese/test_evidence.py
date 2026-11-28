from __future__ import annotations

import struct
from typing import TYPE_CHECKING, BinaryIO

import pytest

from dissect.database.ese.c_ese import FIELDFLAG, IDBFLAG, JET_coltyp
from dissect.database.ese.cursor import _record_matches
from dissect.database.ese.ese import ESE
from dissect.database.ese.index import Index
from dissect.database.ese.table import Column, Table

if TYPE_CHECKING:
    from dissect.database.ese.evidence import EvidenceReport

UAL_QUERY = {
    "AuthenticatedUserName": "blackclover\\administrator",
    "RoleGuid": "ad495fc3-0eaa-413d-ba7d-8b13fa7ec598",
    "TenantId": "2417e4c3-5467-40c5-809b-12b59a86c102",
}


class FakeTag:
    def __init__(self) -> None:
        self.page = None


class FakeNode:
    def __init__(self, key: bytes, data: bytes | memoryview = b"", child: int = 0) -> None:
        self.tag = FakeTag()
        self.num = 0
        self.key = key
        self.data = data
        self.child = child


class FakePage:
    def __init__(self, num: int, nodes: list[FakeNode], leaf: bool = True) -> None:
        self.num = num
        self._nodes = nodes
        self.is_leaf = leaf
        self.is_branch = not leaf
        self.flags = 0
        self.next_page = 0
        self.previous_page = 0
        for i, node in enumerate(nodes):
            node.num = i
            node.tag.page = self

    @property
    def node_count(self) -> int:
        return len(self._nodes)

    def node(self, num: int) -> FakeNode:
        return self._nodes[num]


class FakeDB:
    has_small_pages = True
    impacket_compat = False

    def __init__(self) -> None:
        self._pages = {}

    def add_page(self, page: FakePage) -> None:
        self._pages[page.num] = page

    def remove_page(self, num: int) -> None:
        del self._pages[num]

    def page(self, num: int) -> FakePage:
        if num not in self._pages:
            raise IndexError(f"page number exceeds file size: {num}")
        return self._pages[num]


class FakeCatalogRecord:
    def __init__(self, **values) -> None:
        self._values = values

    def get(self, key: str) -> object:
        return self._values.get(key)


def make_table_and_index(db: FakeDB, primary: bool = True) -> tuple[Table, Index]:
    column = Column(1, "Id", JET_coltyp.Long, FIELDFLAG.NotNull)
    table = Table(db, "test", 100, columns=[column])
    record = FakeCatalogRecord(
        Name="IxId",
        Flags=int(IDBFLAG.Primary) if primary else 0,
        ColtypOrPgnoFDP=1,
        KeyFldIDs=struct.pack("<HH", 0, 1),
    )
    index = Index(table, record)
    table._add_index(index)
    return table, index


def build_index_tree(db: FakeDB, index: Index, record_data: list[bytes | memoryview] | None = None) -> None:
    """Build an index tree with three duplicate key entries spread over two leaf pages.

    The tree looks as follows, with K1 holding three duplicate entries on pages 3 and 4:

    page 1 (branch): K1 -> page 2, K2 -> page 3, K3 -> page 4
    page 2 (leaf):   K0
    page 3 (leaf):   K1, K1
    page 4 (leaf):   K1, K2
    """
    keys = {value: index.make_key([value]) for value in (0, 1, 2, 3)}
    data = record_data or [b""] * 4

    db.add_page(FakePage(2, [FakeNode(keys[0])]))
    db.add_page(FakePage(3, [FakeNode(keys[1], data=data[0]), FakeNode(keys[1], data=data[1])]))
    db.add_page(FakePage(4, [FakeNode(keys[1], data=data[2]), FakeNode(keys[2], data=data[3])]))
    db.add_page(
        FakePage(
            1,
            [FakeNode(keys[1], child=2), FakeNode(keys[2], child=3), FakeNode(keys[3], child=4)],
            leaf=False,
        )
    )


def positions(report: EvidenceReport) -> list[tuple[int, int]]:
    return [(e.index_position.page_num, e.index_position.node_num) for e in report.records]


def record_positions(report: EvidenceReport) -> list[tuple[int, int]]:
    return [(e.record_position.page_num, e.record_position.node_num) for e in report.records]


def test_find_all_evidence_primary() -> None:
    db = FakeDB()
    _, index = make_table_and_index(db, primary=True)
    build_index_tree(db, index)

    report = index.find_all_evidence(Id=1)

    assert report.complete
    assert report.unresolved == []

    # All three duplicate key records are confirmed, including the one on the other page
    assert positions(report) == [(3, 0), (3, 1), (4, 0)]
    # For a primary index the record position equals the index position
    assert record_positions(report) == [(3, 0), (3, 1), (4, 0)]

    assert report.route.is_primary
    assert report.route.table_name == "test"
    assert report.route.index_name == "IxId"
    assert report.route.index_root_page == 1
    assert report.route.table_root_page is None

    assert report.query == {"Id": 1}
    assert report.key == index.make_key([1])
    assert (report.view_before.page_num, report.view_before.node_num) == (1, 0)
    assert (report.view_after.page_num, report.view_after.node_num) == (4, 1)

    explanation = report.explain()
    assert "Confirmed 3 record(s)" in explanation
    assert "primary index 'IxId' (root page 1)" in explanation
    assert "Traversal complete" in explanation


def test_find_all_evidence_missing_index_page() -> None:
    db = FakeDB()
    _, index = make_table_and_index(db, primary=True)
    build_index_tree(db, index)
    # Simulate an archived copy of the database with a missing index page
    db.remove_page(4)

    report = index.find_all_evidence(Id=1)

    assert not report.complete

    # The two records on page 3 are confirmed ...
    assert positions(report) == [(3, 0), (3, 1)]

    # ... but the missing page 4 cannot be excluded from holding more duplicate key records
    assert len(report.unresolved) == 1
    assert report.unresolved[0].page_num == 4

    explanation = report.explain()
    assert "Confirmed 2 record(s)" in explanation
    assert "page 4" in explanation
    assert "cannot be excluded" in explanation


def test_find_all_evidence_secondary() -> None:
    db = FakeDB()
    _, index = make_table_and_index(db, primary=False)
    build_index_tree(
        db,
        index,
        record_data=[memoryview(b"rec1"), memoryview(b"rec2"), memoryview(b"rec3"), memoryview(b"rec4")],
    )
    db.add_page(FakePage(100, [FakeNode(b"rec1"), FakeNode(b"rec2"), FakeNode(b"rec3"), FakeNode(b"rec4")]))

    report = index.find_all_evidence(Id=1)

    assert report.complete
    assert positions(report) == [(3, 0), (3, 1), (4, 0)]
    # Secondary index entries are resolved through the table data tree
    assert record_positions(report) == [(100, 0), (100, 1), (100, 2)]

    assert not report.route.is_primary
    assert report.route.table_root_page == 100
    assert "secondary index 'IxId' (root page 1)" in report.explain()


def test_find_all_evidence_missing_record_page() -> None:
    db = FakeDB()
    _, index = make_table_and_index(db, primary=False)
    build_index_tree(
        db,
        index,
        record_data=[memoryview(b"rec1"), memoryview(b"rec2"), memoryview(b"rec3"), memoryview(b"rec4")],
    )
    db.add_page(FakePage(100, [FakeNode(b"rec3", child=101), FakeNode(b"rec9", child=102)], leaf=False))
    db.add_page(FakePage(101, [FakeNode(b"rec1"), FakeNode(b"rec2")]))
    # Page 102, holding rec3, is missing from this archived copy

    report = index.find_all_evidence(Id=1)

    assert not report.complete

    # rec1 and rec2 are confirmed through the table data tree ...
    assert record_positions(report) == [(101, 0), (101, 1)]

    # ... but the index entry for rec3 matches the query key and cannot be resolved or excluded
    assert len(report.unresolved) == 1
    assert report.unresolved[0].page_num == 102

    explanation = report.explain()
    assert "page 102" in explanation
    assert "could not be resolved" in explanation


def test_find_all_evidence_no_match() -> None:
    db = FakeDB()
    _, index = make_table_and_index(db, primary=True)
    build_index_tree(db, index)

    report = index.find_all_evidence(Id=9)

    # The index was fully readable, so we can positively state that no record matches
    assert report.complete
    assert report.records == []
    assert report.unresolved == []
    assert "Confirmed 0 records" in report.explain()


def test_cursor_conventions_unchanged() -> None:
    db = FakeDB()
    _, index = make_table_and_index(db, primary=True)
    build_index_tree(db, index)

    # The regular cursor still returns the first found record, like the old report did
    cursor = index.cursor()
    record = cursor.find(Id=1)
    assert record._node.tag.page.num == 3
    assert record._node.num == 0

    cursor.reset()
    assert len(list(cursor.find_all(Id=1))) == 3

    # An evidence query reports the current read view and repositions the cursor, like any other search
    report = cursor.find_all_evidence(Id=1)
    assert (report.view_before.page_num, report.view_before.node_num) == (4, 1)
    assert len(report.records) == 3


class FakeRecord:
    def __init__(self, values: dict) -> None:
        self._values = values

    def get(self, key: str) -> object:
        return self._values.get(key)


@pytest.mark.parametrize(
    ("record_values", "filters", "expected"),
    [
        ({"A": 1}, {"A": 1}, True),
        ({"A": 1}, {"A": 2}, False),
        ({"A": None}, {"A": 1}, False),
        ({"A": [1, 2]}, {"A": [1, 2]}, True),
        ({"A": [1, 2]}, {"A": [2, 1]}, False),
        ({"A": [1, 2]}, {"A": 2}, True),
        ({"A": [1, 2]}, {"A": 3}, False),
        ({"A": 1, "B": "x"}, {"A": 1, "B": "x"}, True),
        ({"A": 1, "B": "x"}, {"A": 1, "B": "y"}, False),
    ],
)
def test_record_matches(record_values: dict, filters: dict, expected: bool) -> None:
    assert _record_matches(FakeRecord(record_values), filters) is expected


def test_find_all_evidence_ual(ual_db: BinaryIO) -> None:
    db = ESE(ual_db)
    table = db.table("CLIENTS")
    idx = table.index("Username_RoleGuid_TenantId_index")

    report = idx.find_all_evidence(**UAL_QUERY)

    assert report.complete
    assert report.unresolved == []
    assert len(report.records) == 5

    # The confirmed records are the same records, in the same order, as the regular cursor convention
    cursor = idx.cursor()
    expected = [record._node.key for record in cursor.find_all(**UAL_QUERY)]
    assert [evidence.record._node.key for evidence in report.records] == expected

    for evidence in report.records:
        assert evidence.index_position.page_num >= 1
        assert evidence.record_position.page_num >= 1

    assert report.route.table_name == "CLIENTS"
    assert report.route.index_name == idx.name
    assert "Confirmed 5 record(s)" in report.explain()

    # Filtering on non-indexed columns works like find_all
    report = idx.find_all_evidence(**UAL_QUERY, Day204=4)
    assert report.complete
    assert len(report.records) == 1


def test_find_all_evidence_ual_missing_page(ual_db: BinaryIO, monkeypatch: pytest.MonkeyPatch) -> None:
    db = ESE(ual_db)
    table = db.table("CLIENTS")
    idx = table.index("Username_RoleGuid_TenantId_index")

    baseline = idx.find_all_evidence(**UAL_QUERY)
    assert baseline.complete
    assert len(baseline.records) == 5

    # Simulate an archived copy of the database where the page holding the last duplicate is missing
    missing_page = baseline.records[-1].index_position.page_num
    if missing_page == baseline.route.index_root_page:
        pytest.skip("duplicate keys are stored on the index root page")

    expected = [e for e in baseline.records if e.index_position.page_num != missing_page]

    original_page = ESE.page

    def patched_page(self: ESE, num: int) -> object:
        if num == missing_page:
            raise IndexError(f"page {num} is missing from this archived copy")
        return original_page(self, num)

    monkeypatch.setattr(ESE, "page", patched_page)

    db = ESE(ual_db)
    idx = db.table("CLIENTS").index("Username_RoleGuid_TenantId_index")
    report = idx.find_all_evidence(**UAL_QUERY)

    assert not report.complete
    assert len(report.records) == len(expected)
    assert len(report.unresolved) == 1
    assert report.unresolved[0].page_num == missing_page

    explanation = report.explain()
    assert f"page {missing_page}" in explanation
    assert "cannot be excluded" in explanation
