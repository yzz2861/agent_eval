# coding=utf-8
from __future__ import with_statement

import pytest

from whoosh import fields, index, query
from whoosh.reading import SegmentReader
from whoosh.searching import Searcher


SCHEMA = fields.Schema(
    id=fields.ID(stored=True),
    content=fields.TEXT(stored=True),
)


def _build_128_document_index(path):
    ix = index.create_in(str(path), SCHEMA)
    writer = ix.writer()
    for docnum in range(128):
        prefix = u"alpha " if docnum < 125 else u"beta "
        body = prefix + (u"gamma " * ((docnum % 3) + 1))
        writer.add_document(id=str(docnum), content=body)
    writer.commit()
    return ix


def _score_by_id(ix, term):
    with ix.searcher() as searcher:
        results = searcher.search(term, limit=None)
        return {hit["id"]: hit.score for hit in results}


def test_deletion_stats_use_live_documents_and_match_optimize(tmp_path):
    ix = _build_128_document_index(tmp_path)
    term = query.Term("content", u"alpha")

    old_reader = ix.reader()
    old_searcher = Searcher(old_reader, fromindex=ix)
    before_scores = {
        hit["id"]: hit.score for hit in old_searcher.search(term, limit=None)
    }
    assert (old_reader.doc_count(), old_reader.frequency("content", u"alpha"),
            old_reader.doc_frequency("content", u"alpha"),
            old_reader.field_length("content")) == (128, 125.0, 125, 383)

    with ix.writer() as writer:
        for doc_id in range(128):
            if doc_id not in (122, 123, 124):
                writer.delete_by_term("id", str(doc_id))

    with ix.reader() as reader:
        assert reader.doc_count_all() == 128
        assert reader.doc_count() == 3
        assert reader.frequency("content", u"alpha") == 3.0
        assert reader.doc_frequency("content", u"alpha") == 3
        assert reader.field_length("content") == 9
        term_info = reader.term_info("content", u"alpha")
        assert term_info.doc_frequency() == 3
        assert term_info.weight() == 3.0
        assert term_info.min_length() == 2
        assert term_info.max_length() == 4
        assert [(text, info.doc_frequency(), info.weight())
                for text, info in reader.iter_field("content", prefix=u"alpha")
                if text == b"alpha"] == [(b"alpha", 3, 3.0)]

    after_scores = _score_by_id(ix, term)
    assert set(after_scores) == {"122", "123", "124"}

    old_after_stats = (
        old_reader.doc_count(),
        old_reader.frequency("content", u"alpha"),
        old_reader.doc_frequency("content", u"alpha"),
        old_reader.field_length("content"),
    )
    old_after_scores = {
        hit["id"]: hit.score for hit in old_searcher.search(term, limit=None)
    }
    assert old_after_stats == (128, 125.0, 125, 383)
    assert old_after_scores == before_scores
    old_searcher.close()

    ix.optimize()
    optimized_scores = _score_by_id(ix, term)
    assert set(optimized_scores) == {"122", "123", "124"}
    for doc_id in after_scores:
        assert after_scores[doc_id] == pytest.approx(optimized_scores[doc_id], abs=1e-12)

    with ix.reader() as reader:
        assert reader.doc_count_all() == 3
        assert reader.frequency("content", u"alpha") == 3.0
        assert reader.doc_frequency("content", u"alpha") == 3
        assert reader.field_length("content") == 9
    ix.close()


def test_eight_segments_deleting_part_of_one_segment_stays_consistent(tmp_path):
    schema = fields.Schema(id=fields.ID(stored=True), content=fields.TEXT)
    ix = index.create_in(str(tmp_path), schema)
    segments = 8
    docs_per_segment = 25
    delete_count = int(docs_per_segment * 0.9)
    target_segment = 3
    term = query.Term("content", u"needle")

    for segment in range(segments):
        writer = ix.writer()
        for docnum in range(docs_per_segment):
            doc_id = u"%d-%d" % (segment, docnum)
            body = u"needle alpha %d" % ((segment + docnum) % 5)
            writer.add_document(id=doc_id, content=body)
        writer.commit(merge=False)

    assert len(ix._segments()) == segments

    writer = ix.writer()
    offset = target_segment * docs_per_segment
    for local_docnum in range(delete_count):
        writer.delete_document(offset + local_docnum)
    writer.commit(merge=False)

    live_count = segments * docs_per_segment - delete_count
    deleted_ids = {
        u"%d-%d" % (target_segment, local)
        for local in range(delete_count)
    }

    with ix.reader() as reader:
        assert reader.is_atomic() is False
        assert len(reader.readers) == segments
        assert reader.doc_count_all() == segments * docs_per_segment
        assert reader.doc_count() == live_count
        assert reader.doc_frequency("content", u"needle") == live_count
        assert reader.frequency("content", u"needle") == float(live_count)

    before_scores = _score_by_id(ix, term)
    assert len(before_scores) == live_count
    assert set(before_scores) & deleted_ids == set()

    ix.optimize()
    after_scores = _score_by_id(ix, term)
    assert set(after_scores) == set(before_scores)
    for doc_id in before_scores:
        assert before_scores[doc_id] == pytest.approx(after_scores[doc_id], abs=1e-10)

    assert len(ix._segments()) == 1
    assert ix.doc_count_all() == live_count
    assert ix.doc_count() == live_count
    ix.close()


def test_interrupted_merge_restart_uses_confirmed_deletions(tmp_path):
    ix = index.create_in(str(tmp_path), SCHEMA)
    writer = ix.writer()
    for docnum in range(6):
        writer.add_document(id=str(docnum), content=u"alpha document %d" % docnum)
    writer.commit(merge=False)

    writer = ix.writer()
    writer.delete_document(1)
    writer.delete_document(4)
    writer.commit(merge=False)
    generation = ix.latest_generation()
    path = str(tmp_path)

    def interrupted_policy(merge_writer, segments):
        segment_reader = SegmentReader(
            merge_writer.storage, merge_writer.schema, segments[0]
        )
        merge_writer.add_reader(segment_reader)
        segment_reader.close()
        raise RuntimeError("simulated merge interruption")

    writer = ix.writer()
    with pytest.raises(RuntimeError, match="simulated merge interruption"):
        writer.commit(mergetype=interrupted_policy)
    writer.cancel()

    restarted = index.open_dir(path)
    try:
        assert restarted.latest_generation() == generation
        assert restarted.doc_count_all() == 6
        assert restarted.doc_count() == 4

        with restarted.searcher() as searcher:
            result = searcher.search(query.Every("id"), limit=None)
            assert {hit["id"] for hit in result} == {"0", "2", "3", "5"}

        with restarted.reader() as reader:
            assert reader.doc_frequency("content", u"alpha") == 4

        restarted.optimize()
        assert restarted.doc_count_all() == 4
        assert restarted.doc_count() == 4
        with restarted.searcher() as searcher:
            result = searcher.search(query.Every("id"), limit=None)
            assert {hit["id"] for hit in result} == {"0", "2", "3", "5"}
    finally:
        restarted.close()
    ix.close()


def test_refresh_after_deletion_reconciles_same_segment(tmp_path):
    ix = index.create_in(str(tmp_path), SCHEMA)
    writer = ix.writer()
    for docnum in range(6):
        writer.add_document(id=str(docnum), content=u"alpha body %d" % docnum)
    writer.commit()

    searcher = ix.searcher()
    with ix.writer() as writer:
        for docnum in range(5):
            writer.delete_by_term("id", str(docnum))

    refreshed = searcher.refresh()
    try:
        assert refreshed.reader().generation() == 2
        assert refreshed.doc_count_all() == 6
        assert refreshed.doc_count() == 1
        assert refreshed.doc_frequency("content", u"alpha") == 1
        results = refreshed.search(query.Term("content", u"alpha"), limit=None)
        assert {hit["id"] for hit in results} == {"5"}
    finally:
        refreshed.close()
    ix.close()

