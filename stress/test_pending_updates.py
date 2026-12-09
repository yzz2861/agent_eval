"""Stress test for repeated ``update_document`` calls within one commit.

The scenario mirrors a batch of address revisions where each address is
changed several times before the batch is committed:

* 1,000 unique keys, each revised 3 times in a single writer session
* 4 concurrent query processes reading from the same on-disk index
* exactly one new persistent generation is published
* no intermediate revision is ever visible to a reader of the new generation
* read latency (P95) on the new generation stays within 2x of a same-machine
  baseline measured on an index with the same live/deleted document shape
"""

from __future__ import with_statement

import multiprocessing
import os
import shutil
import tempfile
import time

from whoosh import fields, index, query
from whoosh.compat import text_type, u, xrange


KEYCOUNT = 1000
REVISIONS = 3
QUERY_PROCS = 4
# Number of timed full validation views a worker runs against each generation
# it observes. Each view issues one query per key; a warm-up view is excluded
# from timings.
TIMED_VIEWS = 3
P95_FACTOR = 2.0


def _make_schema():
    return fields.Schema(addr=fields.ID(unique=True, stored=True),
                         label=fields.TEXT(stored=True))


def _percentile(values, pct):
    ordered = sorted(values)
    rank = int(round((pct / 100.0) * (len(ordered) - 1)))
    return ordered[rank]


def _allowed_labels(key):
    labels = [u("baseline"), u("final-") + key]
    labels.extend(u("draft%d-") % revision + key
                  for revision in xrange(REVISIONS - 1))
    return labels


def _check_view(ix):
    # Validates one index view: exactly one live document per key, whose
    # stored label is a genuine revision (never a value from a different key).
    # Returns the wall-clock duration of the full read workload.
    start = time.perf_counter()
    with ix.searcher() as s:
        for keynum in xrange(KEYCOUNT):
            key = text_type(keynum)
            doc = s.document(addr=key)
            if doc is None:
                return ("missing", key), None
            if doc["label"] not in _allowed_labels(key):
                return ("stale", (key, doc["label"])), None
            hits = s.search(query.Term("addr", key))
            if hits.scored_length() != 1:
                return ("duplicate", (key, hits.scored_length())), None
    return None, time.perf_counter() - start


def _polling_worker(indexdir, indexname, expected_generation, committed, queue,
                    ready):
    # Runs in a separate process while the batch commit is in flight. It keeps
    # reopening the latest generation and verifies that no intermediate draft
    # ever becomes visible. It stops polling once the commit completes, then
    # reports the generations it observed. Timing is measured separately on the
    # settled generation to avoid mixing in commit I/O.
    try:
        seen_generations = set()
        ready.put(os.getpid())

        while not committed.is_set():
            ix = index.open_dir(indexdir, indexname=indexname)
            generation = ix.latest_generation()
            seen_generations.add(generation)
            if generation == expected_generation:
                break
            if generation > expected_generation:
                queue.put(("error", ("unexpected-generation", generation),
                           None, None, 0, set()))
                return
            # Lightweight consistency check while the commit is still in
            # flight, then yield so the writer process is not starved.
            with ix.searcher() as s:
                for keynum in xrange(0, KEYCOUNT, 25):
                    doc = s.document(addr=text_type(keynum))
                    if doc is None or doc["label"] != u("baseline"):
                        queue.put(("error", ("stale", doc), None, None,
                                   0, set()))
                        return
            time.sleep(0.05)

        # The commit has landed; fully validate the new generation once.
        committed.wait(timeout=60)
        seen_generations.add(expected_generation)
        ix = index.open_dir(indexdir, indexname=indexname)
        assert ix.latest_generation() == expected_generation
        problem, _elapsed = _check_view(ix)
        if problem is not None:
            queue.put(("error", problem, None, None, 0, set()))
            return
        queue.put(("ok", 0.0, 0.0, 0.0, 0, seen_generations))
    except Exception as ex:  # pragma: no cover - reported back to the parent
        queue.put(("error", text_type(ex), None, None, 0, set()))


def _baseline_worker(indexdir, indexname, generation, views, queue, ready):
    # Same-machine baseline: 4 concurrent reader processes on a settled
    # generation with no writer active, matching the read-side concurrency of
    # the measurement phase.
    try:
        ready.put(os.getpid())
        timings = []
        for viewnum in xrange(views + 1):
            ix = index.open_dir(indexdir, indexname=indexname)
            assert ix.latest_generation() == generation
            problem, elapsed = _check_view(ix)
            if problem is not None:
                queue.put(("error", problem, None, None, 0, set()))
                return
            if viewnum > 0:
                timings.append(elapsed)
        queue.put(("ok",
                   _percentile(timings, 50),
                   _percentile(timings, 95),
                   max(timings),
                   len(timings),
                   {generation}))
    except Exception as ex:  # pragma: no cover
        queue.put(("error", text_type(ex), None, None, 0, set()))


def _run_reader_phase(target, args):
    result_queue = multiprocessing.Queue()
    ready_queue = multiprocessing.Queue()
    procs = []
    for _ in xrange(QUERY_PROCS):
        proc = multiprocessing.Process(target=target, args=args +
                                       (result_queue, ready_queue))
        proc.start()
        procs.append(proc)
    for _ in xrange(QUERY_PROCS):
        ready_queue.get(timeout=30)

    results = []
    for _ in xrange(QUERY_PROCS):
        results.append(result_queue.get(timeout=120))
    for proc in procs:
        proc.join()
    return results


def _summarize(results):
    errors = [result for result in results if result[0] != "ok"]
    assert not errors, errors
    p95_values = [result[2] for result in results]
    sample_count = sum(result[4] for result in results)
    seen_generations = set()
    for result in results:
        seen_generations |= result[5]
    return p95_values, sample_count, seen_generations


def test_batch_revisions_with_concurrent_readers():
    try:
        multiprocessing.Queue()
    except OSError:  # pragma: no cover - sandboxes without semaphores
        import pytest
        pytest.skip("multiprocessing is not available")

    indexdir = tempfile.mkdtemp(prefix="whoosh-pending-updates-")
    indexname = "MAIN"
    try:
        ix = index.create_in(indexdir, _make_schema(), indexname=indexname)
        with ix.writer() as w:
            for keynum in xrange(KEYCOUNT):
                w.add_document(addr=text_type(keynum), label=u("baseline"))

        ix = index.open_dir(indexdir, indexname=indexname)
        before_generation = ix.latest_generation()
        expected_generation = before_generation + 1

        # Same-machine baseline on a settled reference index with the same
        # shape as the post-commit generation: the same number of live and
        # deleted documents, so read latency is compared under an equivalent
        # workload rather than against the much smaller initial index.
        refdir = tempfile.mkdtemp(prefix="whoosh-pending-ref-")
        ref_indexname = "MAIN"
        ref_ix = index.create_in(refdir, _make_schema(),
                                 indexname=ref_indexname)
        with ref_ix.writer() as w:
            for keynum in xrange(KEYCOUNT):
                w.add_document(addr=text_type(keynum), label=u("baseline"))
        with ref_ix.writer() as w:
            for revision in xrange(REVISIONS):
                for keynum in xrange(KEYCOUNT):
                    key = text_type(keynum)
                    if revision == REVISIONS - 1:
                        label = u("final-") + key
                    else:
                        label = u("ref-draft%d-") % revision + key
                    w.update_document(addr=key, label=label)
        ref_generation = ref_ix.latest_generation()
        baseline_results = _run_reader_phase(
            _baseline_worker,
            (refdir, ref_indexname, ref_generation, TIMED_VIEWS))
        baseline_p95_values, _, _ = _summarize(baseline_results)
        baseline_p95 = _percentile(baseline_p95_values, 95)

        result_queue = multiprocessing.Queue()
        ready_queue = multiprocessing.Queue()
        committed = multiprocessing.Event()
        procs = []
        for _ in xrange(QUERY_PROCS):
            proc = multiprocessing.Process(
                target=_polling_worker,
                args=(indexdir, indexname, expected_generation,
                      committed, result_queue, ready_queue))
            proc.start()
            procs.append(proc)
        for _ in xrange(QUERY_PROCS):
            ready_queue.get(timeout=30)

        # One writer session, three revisions per key. The readers reopen the
        # index concurrently and must never observe an intermediate draft.
        with ix.writer() as w:
            for revision in xrange(REVISIONS):
                for keynum in xrange(KEYCOUNT):
                    key = text_type(keynum)
                    if revision == REVISIONS - 1:
                        label = u("final-") + key
                    else:
                        label = u("draft%d-") % revision + key
                    w.update_document(addr=key, label=label)
        committed.set()

        # Drain results before joining to avoid pipe-fill deadlocks.
        results = []
        for _ in xrange(QUERY_PROCS):
            results.append(result_queue.get(timeout=120))
        for proc in procs:
            proc.join()
        _, _, seen_generations = _summarize(results)

        # Readers may see the old generation, the new one, or both, but never
        # an intermediate generation, and every reader must reach the new one.
        assert seen_generations <= {before_generation,
                                    expected_generation}, seen_generations
        assert expected_generation in seen_generations, seen_generations

        # Steady-state measurement on the settled new generation with the same
        # 4-process read workload as the baseline (no writer still active).
        time.sleep(0.2)
        observed_results = _run_reader_phase(
            _baseline_worker,
            (indexdir, indexname, expected_generation, TIMED_VIEWS))
        observed_p95_values, sample_count, observed_gens = _summarize(
            observed_results)
        assert sample_count == QUERY_PROCS * TIMED_VIEWS
        assert observed_gens == {expected_generation}
        observed_p95 = _percentile(observed_p95_values, 95)

        reopened = index.open_dir(indexdir, indexname=indexname)
        assert reopened.latest_generation() == expected_generation

        with reopened.searcher() as s:
            assert s.doc_count() == KEYCOUNT
            assert s.doc_count_all() == KEYCOUNT + KEYCOUNT * REVISIONS
            for keynum in xrange(KEYCOUNT):
                key = text_type(keynum)
                assert s.document(addr=key) == {"addr": key,
                                                "label": u("final-") + key}
                assert s.search(query.Term("addr", key)).scored_length() == 1
                for revision in xrange(REVISIONS - 1):
                    draft = u("draft%d-") % revision + key
                    assert not s.search(query.Term("label", draft))

        # Optimizing removes the deleted drafts physically and keeps exactly
        # one live document per key.
        reopened.optimize()
        optimized = index.open_dir(indexdir, indexname=indexname)
        assert optimized.latest_generation() == expected_generation + 1
        with optimized.searcher() as s:
            assert s.doc_count_all() == KEYCOUNT
            assert s.doc_count() == KEYCOUNT

        # P95 of the per-process P95 values: every reader process must stay
        # within the latency envelope on the settled new generation.
        assert observed_p95 <= baseline_p95 * P95_FACTOR, (
            "observed P95 %.6fs exceeds %.1fx baseline %.6fs"
            % (observed_p95, P95_FACTOR, baseline_p95))
    finally:
        shutil.rmtree(indexdir, ignore_errors=True)
        refdir_path = locals().get("refdir")
        if refdir_path:
            shutil.rmtree(refdir_path, ignore_errors=True)


if __name__ == "__main__":  # pragma: no cover
    test_batch_revisions_with_concurrent_readers()
    print("pending update stress test passed")
