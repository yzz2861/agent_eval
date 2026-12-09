#
# This file is part of gunicorn released under the MIT license.
# See the NOTICE for more information.

"""Tests for idempotent, queryable control operations."""

import asyncio
import threading
from unittest.mock import MagicMock

from gunicorn.ctl.handlers import CommandHandlers
from gunicorn.ctl.protocol import make_request
from gunicorn.ctl.server import ControlSocketServer


class MockArbiter:
    """Minimal arbiter state used by the command handlers."""

    def __init__(self, workers=4):
        self.pid = 12345
        self.WORKERS = {}
        self.LISTENERS = []
        self.dirty_arbiter_pid = 0
        self.dirty_arbiter = None
        self.num_workers = workers
        self._stats = {}
        self.log = MagicMock()
        self.wakeups = 0

    def wakeup(self):
        self.wakeups += 1


class TestWorkerAddIdentity:
    """One operation identity changes the worker target once."""

    def test_replay_after_lost_response_adds_once(self):
        arbiter = MockArbiter()
        handlers = CommandHandlers(arbiter)

        first = handlers.worker_add(1, operation_id="scale-1")
        replay = handlers.worker_add(1, operation_id="scale-1")

        assert first["state"] == "applied"
        assert first["added"] == 1
        assert replay["state"] == "applied"
        assert replay["replayed"] is True
        assert replay["changed"] == 0
        assert arbiter.num_workers == 5
        assert arbiter.wakeups == 1

    def test_distinct_identities_are_not_merged(self):
        arbiter = MockArbiter()
        handlers = CommandHandlers(arbiter)

        handlers.worker_add(1, operation_id="manager-a")
        handlers.worker_add(1, operation_id="manager-b")

        assert arbiter.num_workers == 6
        assert arbiter.wakeups == 2

    def test_same_identity_with_different_work_conflicts(self):
        arbiter = MockArbiter()
        handlers = CommandHandlers(arbiter)

        handlers.worker_add(1, operation_id="scale-1")
        conflict = handlers.worker_add(2, operation_id="scale-1")

        assert conflict["state"] == "failed"
        assert conflict["conflict"] is True
        assert conflict["added"] == 0
        assert arbiter.num_workers == 5

    def test_replay_waits_for_in_flight_operation(self):
        arbiter = MockArbiter()
        started = threading.Event()
        release = threading.Event()

        def blocking_wakeup():
            started.set()
            release.wait(2.0)

        arbiter.wakeup = blocking_wakeup
        handlers = CommandHandlers(arbiter)

        first = threading.Thread(
            target=lambda: handlers.worker_add(1, operation_id="slow"))
        first.start()
        assert started.wait(1.0)

        # The operation is accepted but not applied yet, and a separate
        # session can see that.
        assert handlers.show_operation("slow")["state"] == "accepted"

        release.set()
        first.join(2.0)
        assert handlers.show_operation("slow")["state"] == "applied"
        assert arbiter.num_workers == 5

    def test_concurrent_distinct_operations_both_apply(self):
        arbiter = MockArbiter()
        handlers = CommandHandlers(arbiter)

        def add(index):
            handlers.worker_add(1, operation_id="op-%d" % index)

        threads = [threading.Thread(target=add, args=(i,)) for i in range(8)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(2.0)

        assert arbiter.num_workers == 12

    def test_concurrent_replays_apply_once(self):
        arbiter = MockArbiter()
        handlers = CommandHandlers(arbiter)

        def add():
            handlers.worker_add(1, operation_id="same")

        threads = [threading.Thread(target=add) for _ in range(8)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(2.0)

        assert arbiter.num_workers == 5
        assert arbiter.wakeups == 1


class TestOperationStatus:
    """New sessions can query an operation after any response loss."""

    def test_applied_operation_is_queryable(self):
        handlers = CommandHandlers(MockArbiter())
        handlers.worker_add(2, operation_id="scale-1")

        result = handlers.show_operation("scale-1")
        assert result["found"] is True
        assert result["state"] == "applied"
        assert result["accepted"] is True
        assert result["applied"] is True
        assert result["failed"] is False
        assert result["added"] == 2

    def test_unknown_operation_is_explicit(self):
        handlers = CommandHandlers(MockArbiter())

        result = handlers.show_operation("missing")
        assert result["found"] is False
        assert result["state"] == "unknown"
        assert result["applied"] is False

    def test_failure_is_recorded_and_queryable(self):
        arbiter = MockArbiter()
        arbiter.wakeup = MagicMock(side_effect=RuntimeError("wakeup failed"))
        handlers = CommandHandlers(arbiter)

        result = handlers.worker_add(1, operation_id="broken")
        assert result["state"] == "failed"
        assert result["failed"] is True
        assert result["error"] == "wakeup failed"
        assert arbiter.num_workers == 4

        queried = handlers.show_operation("broken")
        assert queried["state"] == "failed"
        assert queried["error"] == "wakeup failed"


class TestServerDispatch:
    """The wire protocol and command text both carry operation identity."""

    def dispatch(self, server, message):
        return asyncio.run(server._dispatch(message))

    def test_operation_id_message_field(self):
        arbiter = MockArbiter()
        server = ControlSocketServer(arbiter, "/tmp/unused-test.sock")
        response = self.dispatch(server, {
            "id": 1,
            "command": "worker add",
            "args": [1],
            "operation_id": "field-op",
        })

        assert response["status"] == "ok"
        assert response["data"]["operation_id"] == "field-op"
        assert response["data"]["state"] == "applied"
        assert arbiter.num_workers == 5

    def test_operation_id_command_flag(self):
        arbiter = MockArbiter()
        server = ControlSocketServer(arbiter, "/tmp/unused-test.sock")
        response = self.dispatch(server, {
            "id": 1,
            "command": "worker add 1 --op-id flag-op",
        })

        assert response["data"]["operation_id"] == "flag-op"
        assert arbiter.num_workers == 5

    def test_status_query_accepts_several_spellings(self):
        arbiter = MockArbiter()
        server = ControlSocketServer(arbiter, "/tmp/unused-test.sock")
        self.dispatch(server, {
            "id": 1,
            "command": "worker add 1 --op-id status-op",
        })

        for command in ("show operation status-op",
                        "operation status status-op",
                        "worker status status-op"):
            response = self.dispatch(server, {
                "id": 2,
                "command": command,
            })
            assert response["data"]["state"] == "applied"


class TestProtocolIdentity:
    """Identity fields are optional extensions of the request format."""

    def test_make_request_with_operation_id(self):
        request = make_request(7, "worker add", [1], operation_id="scale-7")
        assert request["operation_id"] == "scale-7"

    def test_make_request_without_identity_is_unchanged(self):
        request = make_request(7, "show workers")
        assert "operation_id" not in request
        assert "authorization" not in request
