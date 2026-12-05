from __future__ import annotations

import time

import dramatiq
from dramatiq import Message, Worker
from dramatiq.brokers.stub import StubBroker
from dramatiq.middleware import MessageAdapter, MessageVersioning, UnsupportedMessageVersion, default_middleware


def make_broker():
    return StubBroker(middleware=[MessageVersioning()] + [middleware() for middleware in default_middleware])


def make_worker(broker):
    worker = Worker(broker, worker_timeout=10, worker_threads=1)
    worker.start()
    return worker


def move_message(_source_broker, target_broker, message):
    target_broker.declare_queue(message.queue_name)
    target_broker.enqueue(message)


def test_message_versioning_finds_multi_step_adapter_chains():
    broker = make_broker()
    broker.emit_after("process_boot")
    calls = []

    def v1_to_v2(args, kwargs):
        return (), {"value": args[0], "stage": 2}

    def v2_to_v3(args, kwargs):
        return (), {"value": kwargs["value"] + 1, "stage": 3}

    @dramatiq.actor(
        broker=broker,
        actor_name="chained-versioned-task",
        queue_name="chained",
        max_retries=0,
        message_version=3,
        message_adapters=(
            MessageAdapter(1, 2, v1_to_v2),
            MessageAdapter(2, 3, v2_to_v3),
        ),
    )
    def chained_task(*, value, stage):
        calls.append((value, stage))

    worker = make_worker(broker)
    try:
        broker.enqueue(chained_task.message_with_options(args=(10,), message_version=1))
        broker.join("chained", fail_fast=False)
        worker.join()

        assert calls == [(11, 3)]
    finally:
        worker.stop()
        broker.flush_all()
        broker.close()


def test_message_adapter_accepts_args_kwargs_tuples():
    broker = make_broker()
    broker.emit_after("process_boot")
    calls = []

    @dramatiq.actor(
        broker=broker,
        actor_name="tuple-payload-task",
        queue_name="tuple-payload",
        max_retries=0,
        message_version=2,
        message_adapters=(
            MessageAdapter(1, 2, lambda args, kwargs: ((), {"value": args[0] + 1})),
        ),
    )
    def tuple_payload_task(*, value):
        calls.append(value)

    worker = make_worker(broker)
    try:
        broker.enqueue(tuple_payload_task.message_with_options(args=(1,), message_version=1))
        broker.join("tuple-payload", fail_fast=False)
        worker.join()

        assert calls == [2]
    finally:
        worker.stop()
        broker.flush_all()
        broker.close()


def test_stub_brokers_roll_out_message_versions_between_two_worker_generations():
    old_broker = make_broker()
    old_broker.emit_after("process_boot")
    new_broker = make_broker()
    new_broker.emit_after("process_boot")

    old_calls = []
    new_calls = []
    rejection_callbacks = []

    @dramatiq.actor(broker=old_broker, actor_name="rollout-task", queue_name="rollout", max_retries=0)
    def old_worker_task(x, y):
        old_calls.append((x, y))

    def v1_to_v2(args, kwargs):
        return (), {"x": args[0], "y": args[1], "source": "v1"}

    @dramatiq.actor(
        broker=new_broker,
        actor_name="rollout-task",
        queue_name="rollout",
        max_retries=0,
        message_version=2,
        message_adapters=(MessageAdapter(1, 2, v1_to_v2),),
    )
    def new_worker_task(*, x, y, source):
        new_calls.append((x, y, source))

    @dramatiq.actor(broker=new_broker, actor_name="rollout-rejection-callback", queue_name="rollout")
    def rejection_callback(message_data, exception_data):
        rejection_callbacks.append((message_data, exception_data))

    old_worker = make_worker(old_broker)
    new_worker = make_worker(new_broker)
    try:
        old_message = old_worker_task.send(1, 2)
        new_message = new_worker_task.message_with_options(
            args=(),
            kwargs={"x": 3, "y": 4, "source": "v2"},
        )
        unsupported_message = Message(
            queue_name="rollout",
            actor_name="rollout-task",
            args=(),
            kwargs={"x": 5, "y": 6, "source": "v3"},
            options={"message_version": 3, "on_failure": "rollout-rejection-callback"},
        )

        move_message(old_broker, new_broker, old_message)
        new_broker.enqueue(new_message)
        new_broker.enqueue(unsupported_message)

        new_broker.join("rollout", fail_fast=False)
        new_worker.join()

        assert new_calls == [
            (1, 2, "v1"),
            (3, 4, "v2"),
        ]
        assert len(new_broker.dead_letters) == 1
        dead_message = new_broker.dead_letters[0]
        assert dead_message._exception.__class__ is UnsupportedMessageVersion
        assert dead_message.args == ()
        assert dead_message.kwargs == {"x": 5, "y": 6, "source": "v3"}
        assert dead_message.options["message_version"] == 3
        assert "retries" not in dead_message.options
        assert rejection_callbacks == []

        move_message(new_broker, old_broker, new_message)
        old_broker.join("rollout", fail_fast=False)
        old_worker.join()

        assert old_calls == []
        assert len(old_broker.dead_letters) == 1
        assert old_broker.dead_letters[0].message_id == new_message.message_id
    finally:
        new_worker.stop()
        old_worker.stop()
        new_broker.flush_all()
        old_broker.flush_all()
        new_broker.close()
        old_broker.close()


def test_retries_keep_original_version_and_converted_message_boundaries():
    broker = make_broker()
    broker.emit_after("process_boot")
    attempts = []
    retry_messages = []

    def v1_to_v2(args, kwargs):
        return (), {"value": args[0]}

    @dramatiq.actor(
        broker=broker,
        actor_name="retry-versioned-task",
        queue_name="versioned",
        max_retries=1,
        min_backoff=0,
        max_backoff=0,
        message_version=2,
        message_adapters=(MessageAdapter(1, 2, v1_to_v2),),
    )
    def retry_task(*, value):
        attempts.append(value)
        message = dramatiq.middleware.CurrentMessage.get_current_message()
        retry_messages.append(message.asdict())
        if len(attempts) == 1:
            raise RuntimeError("temporary failure")

    broker.add_middleware(dramatiq.middleware.CurrentMessage())
    worker = make_worker(broker)
    try:
        message = retry_task.message_with_options(args=(7,), message_version=1)
        assert message.options["message_version"] == 1
        broker.enqueue(message)
        broker.join("versioned", fail_fast=False)
        worker.join()
        time.sleep(0.01)

        assert attempts == [7, 7]
        assert len(retry_messages) == 2
        for retry_message in retry_messages:
            assert retry_message["args"] == ()
            assert retry_message["kwargs"] == {"value": 7}
            assert retry_message["options"]["message_version"] == 2
            assert retry_message["options"]["original_message"] == {
                "args": (7,),
                "kwargs": {},
                "version": 1,
            }
            assert retry_message["options"]["message_version_chain"] == [1, 2]
    finally:
        worker.stop()
        broker.flush_all()
        broker.close()


def test_failure_callbacks_see_original_version_and_converted_boundaries():
    broker = make_broker()
    broker.emit_after("process_boot")
    callback_messages = []

    def v1_to_v2(args, kwargs):
        return (), {"value": args[0]}

    @dramatiq.actor(broker=broker, actor_name="version-callback", queue_name="versioned")
    def failure_callback(message_data, exception_data):
        callback_messages.append((message_data, exception_data))

    @dramatiq.actor(
        broker=broker,
        actor_name="failing-versioned-task",
        queue_name="versioned",
        max_retries=0,
        on_failure="version-callback",
        message_version=2,
        message_adapters=(MessageAdapter(1, 2, v1_to_v2),),
    )
    def failing_task(*, value):
        raise RuntimeError("boom")

    worker = make_worker(broker)
    try:
        broker.enqueue(failing_task.message_with_options(args=(9,), message_version=1))
        broker.join("versioned", fail_fast=False)
        worker.join()

        assert len(callback_messages) == 1
        message_data, exception_data = callback_messages[0]
        assert message_data["args"] == ()
        assert message_data["kwargs"] == {"value": 9}
        assert message_data["options"]["message_version"] == 2
        assert message_data["options"]["original_message"] == {
            "args": (9,),
            "kwargs": {},
            "version": 1,
        }
        assert message_data["options"]["message_version_chain"] == [1, 2]
        assert exception_data == {"type": "RuntimeError", "message": "boom"}
    finally:
        worker.stop()
        broker.flush_all()
        broker.close()
