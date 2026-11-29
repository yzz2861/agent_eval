from __future__ import annotations

import shutil
from contextlib import contextmanager
from typing import TYPE_CHECKING

import pytest

from dissect.database.sqlite3 import SQLite3
from tests._tools.sqlite3.payload_fixture import append_tail_page, create_payload_fixture, patch_loop

if TYPE_CHECKING:
    from collections.abc import Iterator
    from pathlib import Path


@pytest.fixture
def payload_db(tmp_path: Path) -> Path:
    return create_payload_fixture(tmp_path / "payload.db")


@contextmanager
def _rows(path: Path) -> Iterator[dict[int, object]]:
    with SQLite3(path) as db:
        yield {row.id: row for row in db.table("payload").rows()}


def test_valid_long_payload_records_source_pages_and_edges(payload_db: Path) -> None:
    with _rows(payload_db) as rows:
        proof = rows[3].payload_proof

    assert proof.trusted
    assert proof.complete
    assert proof.chain_complete
    assert proof.declared_length == len(proof.prefix) > 1200
    assert len(proof.overflow) == 2
    assert proof.source_pages == (proof.local.source_page, *(segment.source_page for segment in proof.overflow))
    assert proof.edges[0].source_page == proof.local.source_page
    assert proof.edges[0].target_page == proof.overflow[0].source_page
    assert proof.terminators[-1].target_page == 0
    assert not proof.issues


def test_shared_overflow_page_is_not_a_trusted_value(payload_db: Path) -> None:
    with _rows(payload_db) as rows:
        first = rows[1].payload_proof
        second = rows[2].payload_proof

    shared_page = first.overflow[0].source_page
    assert second.overflow[0].source_page == shared_page
    assert shared_page in first.duplicate_pages
    assert shared_page in second.duplicate_pages
    assert "duplicate_ownership" in first.issues
    assert "duplicate_ownership" in second.issues
    assert first.complete
    assert second.complete
    assert not first.trusted
    assert not second.trusted
    assert first.value is not None
    assert second.value is not None


def test_table_audit_shares_ownership_map(payload_db: Path) -> None:
    with SQLite3(payload_db) as db:
        proofs = db.table("payload").payload_proofs()

    assert len(proofs) == 4
    assert sum(bool(proof.duplicate_pages) for proof in proofs) == 2


def test_missing_middle_page_delivers_only_proven_prefix(payload_db: Path) -> None:
    with _rows(payload_db) as rows:
        row = rows[4]
        proof = row.payload_proof
        row_prefix = row.payload_prefix
        row_error = row.error

    assert proof.declared_length > len(proof.prefix)
    assert proof.prefix
    assert proof.prefix == b"".join(segment.data for segment in proof.segments)
    assert proof.missing_pages
    assert "missing_page" in proof.issues
    assert not proof.complete
    assert not proof.chain_complete
    assert not proof.trusted
    assert proof.value is not None
    assert row_prefix == proof.prefix
    assert row_error is not None


def test_overflow_cycle_is_preserved_as_competing_interpretation(payload_db: Path, tmp_path: Path) -> None:
    path = tmp_path / "loop.db"
    shutil.copyfile(payload_db, path)
    first, last = patch_loop(path)

    with _rows(path) as rows:
        proof = rows[3].payload_proof

    assert proof.cycle_pages == (first,)
    assert proof.overlong_pages == (first,)
    assert "cycle" in proof.issues
    assert "overlong_tail" in proof.issues
    assert not proof.chain_complete
    assert not proof.trusted
    assert {candidate.label for candidate in proof.candidates} >= {"declared_length", "cycle_prefix"}
    assert proof.edges[-1].target_page == first
    assert last in proof.source_pages


def test_overlong_tail_keeps_both_interpretations(payload_db: Path, tmp_path: Path) -> None:
    path = tmp_path / "tail.db"
    shutil.copyfile(payload_db, path)
    last, tail_page, _ = append_tail_page(path)

    with _rows(path) as rows:
        proof = rows[3].payload_proof

    assert proof.complete
    assert not proof.chain_complete
    assert not proof.trusted
    assert proof.overlong_pages == (tail_page,)
    assert proof.tail[0].source_page == tail_page
    assert last in proof.source_pages
    assert {candidate.label for candidate in proof.candidates} >= {"declared_length", "overflow_chain"}
    assert len(proof.candidates[1].data) > proof.declared_length


def test_traversal_limit_stops_without_assembling(payload_db: Path, tmp_path: Path) -> None:
    path = tmp_path / "limited.db"
    shutil.copyfile(payload_db, path)
    patch_loop(path)

    with SQLite3(path) as db:
        cell = next(row._cell for row in db.table("payload").rows() if row.id == 3)
        proof = db.payload_proof(cell, max_overflow_pages=1)

    assert "traversal_limit" in proof.issues
    assert proof.declared_length > len(proof.prefix)
    assert not proof.trusted
