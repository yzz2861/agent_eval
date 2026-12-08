#
# This file is part of gunicorn released under the MIT license.
# See the NOTICE for more information.

"""Tests for the worker readiness panel and cross-process marker."""

import os
import time
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest

from gunicorn.config import Config
from gunicorn.ctl.cli import format_response, format_workers
from gunicorn.ctl.handlers import CommandHandlers
from gunicorn.ctl.status import (
    STATE_READY,
    STATE_STARTING,
    STATE_UNKNOWN,
    build_worker_status,
    summarize_states,
)
from gunicorn.workers.base import Worker
from gunicorn.workers.workertmp import WorkerTmp


class FakeTmp:
    def __init__(self, last_update=None, ready=False, error=None):
        self._last_update = time.monotonic() if last_update is None else last_update
        self._ready = ready
        self._error = error

    def last_update(self):
        if self._error is not None:
            raise self._error
        return self._last_update

    def is_ready(self):
        return self._ready


def make_worker(age=1, pid=1001, tmp=None, booted=False):
    return SimpleNamespace(
        age=age,
        pid=pid,
        booted=booted,
        aborted=False,
        tmp=tmp if tmp is not None else FakeTmp(),
    )


class FakeArbiter:
    def __init__(self, workers=None, timeout=30):
        self.cfg = SimpleNamespace(timeout=timeout)
        self.WORKERS = workers or {}
        self.dirty_arbiter_pid = 0
        self.dirty_arbiter = None
        self.pid = 12345


class TestWorkerTmpReadinessMarker:
    def test_initial_heartbeat_uses_monotonic_clock(self):
        tmp = WorkerTmp(Config())
        try:
            assert time.monotonic() - tmp.last_update() < 1.0
            assert tmp.is_ready() is False
        finally:
            tmp.close()

    def test_mark_ready_is_visible(self):
        tmp = WorkerTmp(Config())
        try:
            tmp.mark_ready()
            assert tmp.is_ready() is True
            assert time.monotonic() - tmp.last_update() < 1.0
        finally:
            tmp.close()

    def test_marker_is_visible_after_fork(self):
        worker = Worker(
            age=1,
            ppid=os.getpid(),
            sockets=[],
            app=object(),
            timeout=1,
            cfg=Config(),
            log=MagicMock(),
        )
        try:
            pid = os.fork()
            if pid == 0:
                try:
                    worker.notify()
                except BaseException:  # pragma: no cover
                    os._exit(1)
                os._exit(0)

            _, status = os.waitpid(pid, 0)
            assert os.waitstatus_to_exitcode(status) == 0
            assert worker.tmp.is_ready() is True
            assert worker.ready is False
        finally:
            worker.tmp.close()


class TestWorkerStatusClassification:
    def test_real_marker_transitions_starting_to_ready(self):
        tmp = WorkerTmp(Config())
        worker = make_worker(tmp=tmp, booted=False)
        try:
            starting = build_worker_status(worker)
            assert starting["state"] == STATE_STARTING
            assert starting["status"] == STATE_STARTING
            assert starting["readiness"] == STATE_STARTING
            assert starting["ready"] is False
            assert starting["last_heartbeat"] >= 0

            tmp.mark_ready()
            ready = build_worker_status(worker)
            assert ready["state"] == STATE_READY
            assert ready["ready"] is True
            assert ready["booted"] is True
            assert ready["state_reason"] == "serving"
        finally:
            tmp.close()

    def test_stale_ready_heartbeat_is_unconfirmed(self):
        worker = make_worker(
            tmp=FakeTmp(last_update=time.monotonic() - 31, ready=True)
        )
        status = build_worker_status(worker, timeout=30)
        assert status["state"] == STATE_UNKNOWN
        assert status["state_reason"] == "heartbeat_stale"
        assert status["last_heartbeat"] == 31.0

    def test_zero_timeout_disables_stale_classification(self):
        worker = make_worker(
            tmp=FakeTmp(last_update=time.monotonic() - 100, ready=True)
        )
        status = build_worker_status(worker, timeout=0)
        assert status["state"] == STATE_READY

    def test_unreadable_heartbeat_is_unconfirmed(self):
        worker = make_worker(tmp=FakeTmp(error=OSError("gone")))
        status = build_worker_status(worker)
        assert status["state"] == STATE_UNKNOWN
        assert status["state_reason"] == "heartbeat_unavailable"
        assert status["last_heartbeat"] is None
        assert status["heartbeat_error"] == "OSError"

    def test_negative_clock_delta_is_not_reported(self):
        worker = make_worker(
            tmp=FakeTmp(last_update=time.monotonic() + 10_000, ready=False)
        )
        status = build_worker_status(worker)
        assert status["last_heartbeat"] == 0.0
        assert status["heartbeat_age"] == 0.0
        assert status["state"] == STATE_STARTING

    def test_summary_counts_three_states(self):
        workers = [
            {"state": STATE_READY},
            {"state": STATE_READY},
            {"state": STATE_STARTING},
            {"state": STATE_UNKNOWN},
        ]
        assert summarize_states(workers) == {
            STATE_READY: 2,
            STATE_STARTING: 1,
            STATE_UNKNOWN: 1,
            "total": 4,
            "overall": STATE_UNKNOWN,
        }

    def test_summary_overall_starting_when_any_starting(self):
        summary = summarize_states([
            {"state": STATE_READY},
            {"state": STATE_STARTING},
        ])
        assert summary["overall"] == STATE_STARTING


class TestReadinessPanelHandler:
    def test_four_workers_become_ready_in_batches_and_converge(self):
        cfg = Config()
        workers = []
        tmp_files = []
        try:
            for age in range(1, 5):
                tmp = WorkerTmp(cfg)
                tmp_files.append(tmp)
                workers.append(SimpleNamespace(
                    age=age,
                    pid=2000 + age,
                    booted=False,
                    aborted=False,
                    tmp=tmp,
                ))

            arbiter = FakeArbiter(
                workers={worker.pid: worker for worker in workers}
            )
            handlers = CommandHandlers(arbiter)

            initial = handlers.show_workers()
            assert initial["count"] == 4
            assert [w["state"] for w in initial["workers"]] == [
                STATE_STARTING,
                STATE_STARTING,
                STATE_STARTING,
                STATE_STARTING,
            ]
            assert initial["summary"][STATE_STARTING] == 4

            for worker in workers[:2]:
                worker.tmp.mark_ready()
            first_batch = handlers.show_workers()
            assert [w["state"] for w in first_batch["workers"]] == [
                STATE_READY,
                STATE_READY,
                STATE_STARTING,
                STATE_STARTING,
            ]
            assert first_batch["summary"]["overall"] == STATE_STARTING

            for worker in workers[2:]:
                worker.tmp.mark_ready()

            first_refresh = handlers.show_workers()
            second_refresh = handlers.show_workers()
            expected = [STATE_READY] * 4
            assert [w["state"] for w in first_refresh["workers"]] == expected
            assert [w["state"] for w in second_refresh["workers"]] == expected
            assert first_refresh["summary"] == second_refresh["summary"]
            assert first_refresh["summary"]["overall"] == STATE_READY
            assert all(worker.booted is True for worker in workers)
        finally:
            for tmp in tmp_files:
                tmp.close()

    def test_panel_aliases_use_same_panel(self):
        arbiter = FakeArbiter(workers={
            1001: make_worker(pid=1001, age=1, tmp=FakeTmp(ready=True))
        })
        handlers = CommandHandlers(arbiter)
        assert handlers.show_workers()["workers"][0]["state"] == STATE_READY

        from gunicorn.ctl.server import ControlSocketServer

        server = ControlSocketServer.__new__(ControlSocketServer)
        server.handlers = handlers
        assert server._execute_command(["show", "panel"])["count"] == 1
        assert server._execute_command(["show", "readiness"])["count"] == 1
        assert server._execute_command(["show", "status"])["count"] == 1
        assert server._execute_command(["status"])["count"] == 1


class TestReadinessFormatting:
    def test_workers_format_shows_states_and_non_negative_age(self):
        data = {
            "count": 3,
            "workers": [
                {"pid": 1, "age": 1, "state": STATE_STARTING,
                 "booted": False, "last_heartbeat": 0.2},
                {"pid": 2, "age": 2, "state": STATE_READY,
                 "booted": True, "last_heartbeat": 0.1},
                {"pid": 3, "age": 3, "state": STATE_UNKNOWN,
                 "booted": False, "last_heartbeat": None},
            ],
            "summary": {
                STATE_STARTING: 1,
                STATE_READY: 1,
                STATE_UNKNOWN: 1,
                "total": 3,
                "overall": STATE_UNKNOWN,
            },
        }
        output = format_workers(data)
        assert "STARTING" in output
        assert "READY" in output
        assert "UNKNOWN" in output
        assert "States: 1 ready, 1 starting, 1 unknown" in output

        negative = dict(data)
        negative["workers"] = [dict(data["workers"][0], last_heartbeat=-2.5)]
        output = format_workers(negative)
        assert "-2.5" not in output
        assert "0.00s ago" in output

    def test_panel_command_routes_to_worker_formatter(self):
        assert format_response("show panel", {"workers": [], "count": 0}) == (
            "No workers running"
        )
        assert format_response("status", {"workers": [], "count": 0}) == (
            "No workers running"
        )
        output = format_response("show readiness", {
            "workers": [{
                "pid": 1,
                "age": 1,
                "state": STATE_READY,
                "booted": True,
                "last_heartbeat": 0.1,
            }],
            "count": 1,
        })
        assert "READY" in output


def test_ready_marker_is_short_and_newline_terminated():
    from gunicorn.workers.workertmp import READY_MARKER

    assert READY_MARKER.endswith(b"\n")
    assert len(READY_MARKER) <= 64


if __name__ == "__main__":  # pragma: no cover
    pytest.main([__file__, "-v"])
