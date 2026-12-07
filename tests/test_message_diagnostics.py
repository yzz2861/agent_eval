from __future__ import annotations

from unittest.mock import patch

import dramatiq
from dramatiq import MessageFinalizationError, StageStatus
from dramatiq.diagnostics import MessageDiagnostic
from dramatiq.results import Results
from dramatiq.results.backends import StubBackend


def test_message_diagnostic_keeps_previous_stage_reason_for_repeated_queries():
    diagnostic = MessageDiagnostic(message_id="message-1", actor_name="do_work", queue_name="default")
    first_error = RuntimeError("first failure")
    second_error = RuntimeError("second failure")

    diagnostic.begin_attempt()
    diagnostic.record_stage("broker_acknowledgement", StageStatus.FAILED, reason=first_error)
    diagnostic.begin_attempt()
    diagnostic.record_stage("broker_acknowledgement", StageStatus.FAILED, reason=second_error)

    reasons = [event.reason_message for event in diagnostic.stages["broker_acknowledgement"]]

    assert diagnostic.attempts == 2
    assert reasons == ["first failure", "second failure"]
    assert diagnostic.stage_reason("broker_acknowledgement") == "second failure"


def test_stub_broker_records_successful_message_diagnostics(stub_broker, stub_worker):
    backend = StubBackend()
    stub_broker.add_middleware(Results(backend=backend))

    @dramatiq.actor(store_results=True)
    def do_work():
        return "transcoded-segment"

    message = do_work.send()
    stub_broker.join(do_work.queue_name)
    stub_worker.join()

    diagnostic = stub_broker.get_message_diagnostic(message.message_id)

    assert diagnostic.result == "transcoded-segment"
    assert diagnostic.stage_status("actor_result") == StageStatus.SUCCEEDED
    assert diagnostic.stage_status("result_persistence") == StageStatus.SUCCEEDED
    assert diagnostic.stage_status("middleware_finalization") == StageStatus.SUCCEEDED
    assert diagnostic.stage_status("broker_acknowledgement") == StageStatus.SUCCEEDED
    assert diagnostic.acknowledged is True
    assert diagnostic.failed_stage is None
    assert backend.get_result(message) == "transcoded-segment"


def test_stub_broker_diagnostic_shows_where_result_loses_final_confirmation(stub_broker, stub_worker):
    backend = StubBackend()
    results = Results(backend=backend)
    stub_broker.add_middleware(results)

    class FinalizationMiddleware(dramatiq.Middleware):
        def after_process_message(self, broker, message, *, result=None, exception=None):
            raise RuntimeError("after hook failed")

    stub_broker.add_middleware(FinalizationMiddleware())

    @dramatiq.actor(store_results=True)
    def do_work():
        return "transcoded-segment"

    message = do_work.send()
    stub_broker.join(do_work.queue_name, fail_fast=False)
    stub_worker.join()

    diagnostic = stub_broker.get_message_diagnostic(message.message_id)
    rediagnostic = stub_broker.get_message_diagnostic(message.message_id)

    assert diagnostic.result == "transcoded-segment"
    assert backend.get_result(message) == "transcoded-segment"
    assert diagnostic.stage_status("actor_result") == StageStatus.SUCCEEDED
    assert diagnostic.stage_status("result_persistence") == StageStatus.SUCCEEDED
    assert diagnostic.stage_status("middleware_finalization") == StageStatus.FAILED
    assert diagnostic.stage_status("broker_acknowledgement") == StageStatus.SKIPPED
    assert diagnostic.failed_stage == "middleware_finalization"
    assert diagnostic.acknowledged is False
    assert diagnostic.stage_reason_type("middleware_finalization") is RuntimeError
    assert diagnostic.stage_reason("middleware_finalization") == "after hook failed"
    assert isinstance(diagnostic.final_exception, MessageFinalizationError)
    assert isinstance(diagnostic.final_exception.__cause__, RuntimeError)
    assert rediagnostic.stage_reason("middleware_finalization") is diagnostic.stage_reason("middleware_finalization")
    assert len(stub_broker.dead_letters) == 1


def test_stub_broker_diagnostic_separates_persistence_from_other_after_hooks(stub_broker, stub_worker):
    backend = StubBackend()
    results = Results(backend=backend)
    stub_broker.add_middleware(results)

    class LaterHook(dramatiq.Middleware):
        def after_process_message(self, broker, message, *, result=None, exception=None):
            seen_results.append(message.message_id)

    seen_results = []
    stub_broker.add_middleware(LaterHook())

    @dramatiq.actor(store_results=True)
    def do_work():
        return "transcoded-segment"

    message = do_work.send()
    with patch.object(backend, "store_result", side_effect=RuntimeError("persistence failed")):
        stub_broker.join(do_work.queue_name, fail_fast=False)
        stub_worker.join()

    diagnostic = stub_broker.get_message_diagnostic(message.message_id)

    assert diagnostic.result == "transcoded-segment"
    assert diagnostic.stage_status("actor_result") == StageStatus.SUCCEEDED
    assert diagnostic.stage_status("result_persistence") == StageStatus.FAILED
    assert diagnostic.stage_status("middleware_finalization") == StageStatus.SUCCEEDED
    assert diagnostic.stage_status("broker_acknowledgement") == StageStatus.SKIPPED
    assert diagnostic.failed_stage == "result_persistence"
    assert diagnostic.stage_reason_type("result_persistence") is RuntimeError
    assert diagnostic.stage_reason("result_persistence") == "persistence failed"
    assert isinstance(diagnostic.final_exception.__cause__, RuntimeError)
    assert seen_results == [message.message_id]
    assert len(stub_broker.dead_letters) == 1


def test_stub_broker_diagnostic_records_ack_failure_without_losing_actor_result(stub_broker, stub_worker):
    backend = StubBackend()
    stub_broker.add_middleware(Results(backend=backend))

    @dramatiq.actor(store_results=True)
    def do_work():
        return "transcoded-segment"

    message = do_work.send()
    ack_error = RuntimeError("ack failed")
    with patch("dramatiq.brokers.stub._StubConsumer.ack", side_effect=ack_error):
        stub_broker.join(do_work.queue_name, fail_fast=False)
        stub_worker.join()

    diagnostic = stub_broker.get_message_diagnostic(message.message_id)

    assert diagnostic.result == "transcoded-segment"
    assert backend.get_result(message) == "transcoded-segment"
    assert diagnostic.stage_status("actor_result") == StageStatus.SUCCEEDED
    assert diagnostic.stage_status("result_persistence") == StageStatus.SUCCEEDED
    assert diagnostic.stage_status("middleware_finalization") == StageStatus.SUCCEEDED
    assert diagnostic.stage_status("broker_acknowledgement") == StageStatus.FAILED
    assert diagnostic.failed_stage == "broker_acknowledgement"
    assert diagnostic.acknowledged is False
    assert diagnostic.stage_reason("broker_acknowledgement") == "ack failed"
    assert diagnostic.stage_reason_type("broker_acknowledgement") is RuntimeError
    assert diagnostic.final_exception is None


def test_stub_broker_diagnostic_explains_middleware_order(stub_broker, stub_worker):
    class First(dramatiq.Middleware):
        def after_process_message(self, broker, message, *, result=None, exception=None):
            pass

    class Second(dramatiq.Middleware):
        def after_process_message(self, broker, message, *, result=None, exception=None):
            pass

    first = First()
    second = Second()
    stub_broker.add_middleware(first)
    stub_broker.add_middleware(second)

    @dramatiq.actor(actor_name="diagnostic-order-actor")
    def diagnostic_order_actor():
        return None

    message = diagnostic_order_actor.send()
    stub_broker.join(diagnostic_order_actor.queue_name)
    stub_worker.join()

    diagnostic = stub_broker.get_message_diagnostic(message.message_id)

    assert diagnostic.middleware_order == [type(m).__name__ for m in stub_broker.middleware]
    after_hooks = [event for event in diagnostic.middleware_hooks if event.attempt == diagnostic.attempts]
    expected_hooks = ["Second", "First", "Retries", "Pipelines", "Callbacks", "ShutdownNotifications", "TimeLimit"]
    assert [event.middleware for event in after_hooks if event.status == StageStatus.RUNNING] == expected_hooks
    assert all(event.status == StageStatus.SUCCEEDED for event in after_hooks if event.status != StageStatus.RUNNING)


def test_stub_broker_diagnostic_keeps_actor_exception_for_failed_messages(stub_broker, stub_worker):
    class ActorError(RuntimeError):
        pass

    stub_broker.add_middleware(Results(backend=StubBackend()))

    @dramatiq.actor(store_results=True, max_retries=0)
    def do_work():
        raise ActorError("boom")

    message = do_work.send()
    stub_broker.join(do_work.queue_name, fail_fast=False)
    stub_worker.join()

    diagnostic = stub_broker.get_message_diagnostic(message.message_id)

    assert diagnostic.stage_reason_type("actor_result") is ActorError
    assert diagnostic.stage_status("actor_result") == StageStatus.FAILED
    assert diagnostic.stage_status("result_persistence") == StageStatus.DISABLED
    assert diagnostic.stage_status("middleware_finalization") == StageStatus.SUCCEEDED
    assert diagnostic.stage_status("broker_acknowledgement") == StageStatus.SUCCEEDED
    assert diagnostic.acknowledged is True
    assert len(stub_broker.dead_letters) == 1
