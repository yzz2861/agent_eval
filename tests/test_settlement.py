"""Acceptance coverage for the readable job-settlement closing aspect.

The scenario mirrors the local scanner service from the task:

* N materials are processed by a real Dramatiq ``Worker`` driving the
  ``StubBroker``'s real consumer/worker threads (no direct hook calls);
* the ``Results`` middleware writes each output to a ``StubBackend``;
* ``SettlementMiddleware`` keeps a readable ``SettlementLedger`` and a
  ``BackendResultQuerier`` confirms the outputs at shutdown;
* ``LateCleanupMiddleware`` is registered so its cleanup runs *after* the
  result write and the settlement record, and then blocks on a gate --
  proving that while cleanup is still lagging at shutdown the materials that
  already produced outputs are individually queryable.

The canonical scenario is ``run_scanner_acceptance``; the ``test_*`` functions
wrap it and the ledger unit checks.  The file is also runnable directly with
``python tests/test_settlement.py`` (no pytest required).
"""

from __future__ import annotations

import sys
import threading
import time
from pathlib import Path
from typing import Any

# Allow ``python tests/test_settlement.py`` from a clean checkout.
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import dramatiq
from dramatiq import Worker
from dramatiq.brokers.stub import StubBroker
from dramatiq.broker import MessageProxy
from dramatiq.message import Message
from dramatiq.middleware import Middleware
from dramatiq.middleware.settlement import (
    BackendResultQuerier,
    Confirmation,
    SettlementLedger,
    SettlementMiddleware,
    default_material_id,
)
from dramatiq.results import Results
from dramatiq.results.backends import StubBackend


class LateCleanupMiddleware(Middleware):
    """Test double that deliberately makes cleanup lag the result write.

    In the ``after_process_message`` chain (which runs in reverse middleware
    order) this middleware is registered *before* ``SettlementMiddleware``
    and ``Results`` in the list, so its hook executes last: after the result
    backend write and after the ledger settlement record.  It then signals
    cleanup-pending and blocks on a gate until the shutdown-time report has
    been observed.
    """

    def __init__(self, ledger: SettlementLedger, gate: threading.Event) -> None:
        self.ledger = ledger
        self.gate = gate
        self.started: list[str] = []
        self.finished: list[str] = []
        self._lock = threading.Lock()

    def after_process_message(self, broker, message, *, result=None, exception=None) -> None:
        material_id = default_material_id(message)
        with self._lock:
            self.started.append(material_id)

        self.ledger.mark_cleanup_pending(material_id)
        # Deliberate delay: hold the cleanup callback until the test releases
        # the gate while ``Worker.stop`` is in its shutdown phase.
        self.gate.wait(timeout=10.0)
        self.ledger.mark_cleaned_up(material_id)
        with self._lock:
            self.finished.append(material_id)


class _GateQuerier:
    """Result querier whose confirmation is controlled by an external event."""

    def __init__(self, release: threading.Event) -> None:
        self.release = release
        self.calls = 0

    def confirm(self, ledger: SettlementLedger, *, timeout: float | None = None) -> Confirmation:
        self.calls += 1
        started = time.monotonic()
        material_ids = [record.material_id for record in ledger.produced_records()]
        if self.release.wait(timeout=timeout):
            return Confirmation(
                confirmed=True,
                checked=len(material_ids),
                confirmed_material_ids=material_ids,
                waited_seconds=time.monotonic() - started,
            )
        return Confirmation(
            confirmed=False,
            checked=0,
            missing_material_ids=material_ids,
            waited_seconds=time.monotonic() - started,
            timed_out=True,
        )


def run_scanner_acceptance(*, n_materials: int = 6) -> dict[str, Any]:
    """Drive the full scanner shutdown scenario and assert every acceptance point."""
    StubBackend.results.clear()

    broker = StubBroker()
    backend = StubBackend()
    ledger = SettlementLedger(name="local-scanner")
    querier = BackendResultQuerier(backend, poll_interval=0.01)
    settlement = SettlementMiddleware(
        ledger,
        result_querier=querier,
        close_timeout=5.0,
        name="local-scanner",
    )
    cleanup_gate = threading.Event()
    cleanup = LateCleanupMiddleware(ledger, cleanup_gate)

    # List order [LateCleanup, Settlement, Results] makes reverse emission
    # run Results (write result) -> Settlement (record closing) ->
    # LateCleanup (delayed cleanup).
    broker.add_middleware(Results(backend=backend, store_results=True))
    broker.add_middleware(settlement, before=Results)
    broker.add_middleware(cleanup, before=SettlementMiddleware)

    material_ids = [f"MAT-{index:03d}" for index in range(1, n_materials + 1)]

    @dramatiq.actor(
        broker=broker,
        actor_name="scan_material",
        queue_name="scanner_materials",
        store_results=True,
        max_retries=0,
    )
    def scan_material(material_id: str, page_count: int = 3) -> dict[str, Any]:
        # Simulate scanning one material and producing a result artifact.
        time.sleep(0.01)
        return {"material_id": material_id, "pages": page_count, "status": "scanned"}

    worker = Worker(broker, worker_timeout=100, worker_threads=n_materials)
    worker.start()

    messages = [scan_material.send(material_id, 4) for material_id in material_ids]
    stop_thread: threading.Thread | None = None

    try:
        all_settled = ledger.wait_for(
            lambda book: book.produced_count >= n_materials and book.cleanup_pending_count >= n_materials,
            timeout=15.0,
        )
        assert all_settled, "timed out waiting for materials to settle:\n" + ledger.render_report()

        # Stop the worker from another thread so we can inspect the ledger
        # while ``Worker.stop`` is inside its shutdown phase and the cleanup
        # callbacks are still blocked on the gate.
        stop_thread = threading.Thread(target=worker.stop, kwargs={"timeout": 8000}, name="scanner-stop")
        stop_thread.start()

        assert ledger.wait_closed(timeout=5.0), "ledger was not closed by the shutdown aspect"
        shutdown_report = ledger.close_report
        assert shutdown_report is not None

        # Core acceptance: at shutdown the already-produced materials are
        # separately queryable, independent of thread exit and of cleanup.
        assert shutdown_report.closed is True
        assert shutdown_report.produced == n_materials
        assert shutdown_report.settled == n_materials
        assert shutdown_report.cleanup_pending == n_materials
        assert shutdown_report.cleaned_up == 0
        shutdown_ids = {
            material["material_id"] for material in shutdown_report.materials if material["outcome"] == "succeeded"
        }
        assert shutdown_ids == set(material_ids)
        assert shutdown_report.confirmation is not None
        assert shutdown_report.confirmation["confirmed"] is True
        assert set(shutdown_report.confirmation["confirmed_material_ids"]) == set(material_ids)

        for material_id, message in zip(material_ids, messages):
            record = ledger.get(material_id)
            assert record is not None, f"material {material_id} not queryable at shutdown"
            assert record.is_produced
            assert record.result == {"material_id": material_id, "pages": 4, "status": "scanned"}
            assert record.cleanup_state == "pending"
            assert record.confirmed is True
            # The output is genuinely readable from the result backend that
            # the result querier confirmed.
            backend_result = message.get_result(backend=backend, block=False)
            assert backend_result["material_id"] == material_id
            snapshot = ledger.snapshot(material_id)
            assert snapshot is not None
            assert snapshot["message_id"] == message.message_id

        report_text = ledger.render_report()
        for material_id in material_ids:
            assert material_id in report_text
        assert "produced with results     : %d" % n_materials in report_text

        # Release the deliberately late cleanup and let the drain finish.
        cleanup_gate.set()
        stop_thread.join(timeout=15.0)
        assert not stop_thread.is_alive(), "Worker.stop did not return after cleanup was released"

        final_report = ledger.report()
        assert final_report.produced == n_materials
        assert final_report.cleaned_up == n_materials
        assert final_report.cleanup_pending == 0
        assert sorted(cleanup.started) == sorted(material_ids)
        assert sorted(cleanup.finished) == sorted(material_ids)

        return {
            "n_materials": n_materials,
            "report_text": report_text,
            "final_report": final_report.render(),
            "shutdown_report": shutdown_report.to_dict(),
        }
    finally:
        cleanup_gate.set()
        if stop_thread is not None and stop_thread.is_alive():
            stop_thread.join(timeout=10.0)
        try:
            worker.stop(timeout=2000)
        except Exception:  # pragma: no cover - teardown best effort
            pass
        broker.flush_all()
        broker.close()
        StubBackend.results.clear()


def test_scanner_shutdown_reports_settled_materials_through_real_stub_consumer() -> None:
    observations = run_scanner_acceptance()
    assert observations["n_materials"] == 6


def test_ledger_report_counts_and_individual_queries() -> None:
    ledger = SettlementLedger(name="scanner-unit")
    ledger.mark_started("MAT-1")
    ledger.record_settlement("MAT-1", message_id="m1", actor_name="scan_material", queue_name="q", result={"pages": 2})
    ledger.mark_cleanup_pending("MAT-1")
    ledger.mark_cleaned_up("MAT-1")
    ledger.record_settlement(
        "MAT-2",
        message_id="m2",
        actor_name="scan_material",
        queue_name="q",
        exception=RuntimeError("scan failed"),
    )

    report = ledger.report()
    assert report.tracked == 2
    assert report.in_flight == 0
    assert report.settled == 2
    assert report.produced == 1
    assert report.failed == 1
    assert report.cleaned_up == 1
    assert report.cleanup_pending == 0
    assert ledger.get("MAT-1").result == {"pages": 2}
    assert ledger.snapshot("MAT-2")["error_type"] == "RuntimeError"
    assert "MAT-1" in report.render()
    assert report.to_dict()["name"] == "scanner-unit"


def test_close_waits_for_querier_with_caller_deadline_then_reconfirms() -> None:
    ledger = SettlementLedger()
    ledger.record_settlement("M-1", message_id="mid", actor_name="a", queue_name="q", result="ok")
    release = threading.Event()
    querier = _GateQuerier(release)

    started = time.monotonic()
    report = ledger.close(querier=querier, timeout=0.15)
    elapsed = time.monotonic() - started

    # The caller's observation deadline bounds the wait instead of hanging.
    assert 0.12 <= elapsed < 2.0
    assert report.closed is True
    assert report.confirmation is not None
    assert report.confirmation["timed_out"] is True
    assert report.confirmation["confirmed"] is False
    assert ledger.confirmation is not None and ledger.confirmation.timed_out is True
    assert ledger.wait_closed(timeout=0.1) is True

    # The orchestrator may run the querier again with its own budget once the
    # external result query service has caught up.
    release.set()
    confirmation = ledger.confirm(querier, timeout=1.0)
    assert confirmation.confirmed is True
    assert confirmation.confirmed_material_ids == ["M-1"]
    assert ledger.get("M-1").confirmed is True

    cached = ledger.close()
    assert cached is ledger.close_report


def test_close_accepts_plain_callable_querier() -> None:
    ledger = SettlementLedger()
    ledger.record_settlement("M-1", message_id="m", actor_name="a", queue_name="q", result={"ok": True})

    report = ledger.close(querier=lambda book: book.produced_count == 1)

    assert report.confirmation is not None
    assert report.confirmation["confirmed"] is True
    assert report.confirmation["confirmed_material_ids"] == ["M-1"]
    assert ledger.get("M-1").confirmed is True


def test_middleware_hooks_record_and_extract_material_id() -> None:
    ledger = SettlementLedger()
    middleware = SettlementMiddleware(ledger, close_on_worker_shutdown=False)

    message = Message(
        queue_name="scanner_materials",
        actor_name="scan_material",
        args=("MAT-9",),
        kwargs={},
        options={},
    )
    proxy = MessageProxy(message)
    middleware.before_process_message(None, proxy)
    middleware.after_process_message(None, proxy, result={"pages": 1})
    assert ledger.get("MAT-9") is not None
    assert ledger.produced_count == 1

    opted_message = Message(
        queue_name="scanner_materials",
        actor_name="scan_material",
        args=("ARG-SHOULD-NOT-WIN",),
        kwargs={},
        options={"material_id": "OPT-1"},
    )
    middleware.after_process_message(None, MessageProxy(opted_message), result=None)
    assert ledger.get("OPT-1") is not None
    assert ledger.get("ARG-SHOULD-NOT-WIN") is None
    assert ledger.produced_count == 2

    kw_message = Message(
        queue_name="scanner_materials",
        actor_name="scan_material",
        args=(),
        kwargs={"material_id": "KW-1"},
        options={},
    )
    middleware.after_process_message(None, MessageProxy(kw_message), result="done")
    assert ledger.get("KW-1") is not None


if __name__ == "__main__":
    observations = run_scanner_acceptance()
    print(observations["report_text"])
    print()
    print(observations["final_report"])
    print(
        "\nACCEPTANCE OK: %d materials produced results and were queryable "
        "at shutdown; the result querier confirmed close; late cleanup drained." % observations["n_materials"]
    )
