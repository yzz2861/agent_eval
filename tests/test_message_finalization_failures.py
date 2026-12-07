from __future__ import annotations

from unittest.mock import patch

import dramatiq
from dramatiq import StageStatus
from dramatiq.results import Results
from dramatiq.results.backends import StubBackend


def test_persistence_and_after_hook_failures_skip_ack_without_hiding_exceptions(stub_broker, stub_worker):
    backend = StubBackend()
    results = Results(backend=backend)
    stub_broker.add_middleware(results)

    class AfterHookError(RuntimeError):
        pass

    class BrokenAfterHook(dramatiq.Middleware):
        def after_process_message(self, broker, message, *, result=None, exception=None):
            raise AfterHookError("after hook failed")

    stub_broker.add_middleware(BrokenAfterHook())

    @dramatiq.actor(store_results=True)
    def do_work():
        return "transcoded-segment"

    message = do_work.send()
    persistence_error = RuntimeError("persistence failed")
    with (patch.object(backend, "store_result", side_effect=persistence_error),):
        stub_broker.join(do_work.queue_name, fail_fast=False)
        stub_worker.join()

    diagnostic = stub_broker.get_message_diagnostic(message.message_id)

    assert diagnostic.result == "transcoded-segment"
    assert diagnostic.stage_status("result_persistence") == StageStatus.FAILED
    assert diagnostic.stage_status("middleware_finalization") == StageStatus.FAILED
    assert diagnostic.stage_status("broker_acknowledgement") == StageStatus.SKIPPED
    assert diagnostic.stage_reason_type("result_persistence") is RuntimeError
    assert diagnostic.stage_reason("result_persistence") == "persistence failed"
    assert diagnostic.stage_reason_type("middleware_finalization") is AfterHookError
    assert diagnostic.stage_reason("broker_acknowledgement") == str(diagnostic.final_exception)
    assert [type(exception) for exception in diagnostic.final_exception.exceptions] == [
        AfterHookError,
        RuntimeError,
    ]
    assert [str(exception) for exception in diagnostic.final_exception.exceptions] == [
        "after hook failed",
        "persistence failed",
    ]
    assert type(diagnostic.final_exception.__cause__) is AfterHookError
    assert len(stub_broker.dead_letters) == 1
