from __future__ import annotations

import dramatiq
from dramatiq.middleware import Defer, Deferrals


def test_notification_before_deferral_registration(stub_broker, stub_worker):
    # Given a broker with the Deferrals middleware
    deferrals = Deferrals()
    stub_broker.add_middleware(deferrals)

    # And an actor that defers its first delivery while the review
    # completes out of band
    executions = []
    review_completed = []

    @dramatiq.actor
    def transcode():
        if not review_completed:
            review_completed.append(True)
            raise Defer("awaiting review", key="grid-1")
        executions.append(1)

    # When the notification arrives before the deferral is registered
    assert deferrals.notify("grid-1")

    # And the message is then sent and processed
    transcode.send()
    stub_broker.join(transcode.queue_name)
    stub_worker.join()

    # Then the message was dispatched for execution exactly once
    assert executions == [1]

    # And the ticket shows as released
    ticket = deferrals.get("grid-1")
    assert ticket.status == "released"
    assert ticket.done

    # And nothing was dead-lettered
    assert not stub_broker.dead_letters


def test_duplicate_notifications(stub_broker, stub_worker):
    # Given a broker with the Deferrals middleware
    deferrals = Deferrals()
    stub_broker.add_middleware(deferrals)

    # And an actor that defers until its grid has been reviewed
    executions = []
    review_completed = []

    @dramatiq.actor
    def transcode():
        if not review_completed:
            raise Defer("awaiting review", key="grid-1")
        executions.append(1)

    # When a message is deferred
    transcode.send()
    stub_broker.join(transcode.queue_name)
    stub_worker.join()

    # Then its ticket is pending and inspectable
    ticket = deferrals.get("grid-1")
    assert ticket.status == "pending"
    assert ticket.reason == "awaiting review"
    assert not ticket.done
    assert executions == []

    # When the review completes and the notification is delivered twice
    review_completed.append(True)
    assert deferrals.notify("grid-1")
    assert not deferrals.notify("grid-1")
    stub_broker.join(transcode.queue_name)
    stub_worker.join()

    # Then the message was dispatched for execution exactly once
    assert executions == [1]
    assert ticket.status == "released"
    assert not stub_broker.dead_letters


def test_original_message_redelivered_while_deferred(stub_broker, stub_worker):
    # Given a broker with the Deferrals middleware
    deferrals = Deferrals()
    stub_broker.add_middleware(deferrals)

    # And an actor that defers until its grid has been reviewed
    executions = []
    review_completed = []

    @dramatiq.actor
    def transcode():
        if not review_completed:
            raise Defer("awaiting review", key="grid-1")
        executions.append(1)

    # When a message is deferred
    message = transcode.send()
    stub_broker.join(transcode.queue_name)
    stub_worker.join()
    assert deferrals.get("grid-1").status == "pending"

    # And the original message is then redelivered and defers again
    stub_broker.enqueue(message)
    stub_broker.join(transcode.queue_name)
    stub_worker.join()

    # Then there is still a single pending deferral
    assert deferrals.get("grid-1").status == "pending"
    assert executions == []

    # When the notification arrives
    review_completed.append(True)
    deferrals.notify("grid-1")
    stub_broker.join(transcode.queue_name)
    stub_worker.join()

    # Then the message was dispatched for execution exactly once
    assert executions == [1]
    assert not stub_broker.dead_letters


def test_deferral_can_be_checked_and_cancelled(stub_broker, stub_worker):
    # Given a broker with the Deferrals middleware
    deferrals = Deferrals()
    stub_broker.add_middleware(deferrals)

    # And an actor that defers until its grid has been reviewed
    executions = []
    review_completed = []

    @dramatiq.actor
    def transcode():
        if not review_completed:
            raise Defer("awaiting review", key="grid-1")
        executions.append(1)

    # When a message is deferred
    transcode.send()
    stub_broker.join(transcode.queue_name)
    stub_worker.join()

    # Then its ticket can be inspected before any notification arrives
    ticket = deferrals.get("grid-1")
    assert ticket.status == "pending"
    assert ticket.reason == "awaiting review"
    assert not ticket.done

    # When the ticket is cancelled
    assert ticket.cancel()
    assert ticket.status == "cancelled"
    assert ticket.done

    # Then a late notification is ignored
    assert not deferrals.notify("grid-1")

    # And the message is never dispatched for execution
    review_completed.append(True)
    stub_broker.join(transcode.queue_name)
    stub_worker.join()
    assert executions == []
    assert not stub_broker.dead_letters


def test_deferral_key_defaults_to_message_id(stub_broker, stub_worker):
    # Given a broker with the Deferrals middleware
    deferrals = Deferrals()
    stub_broker.add_middleware(deferrals)

    # And an actor that defers without an explicit key
    review_completed = []

    @dramatiq.actor
    def transcode():
        if not review_completed:
            raise Defer("awaiting review")

    # When a message is deferred
    message = transcode.send()
    stub_broker.join(transcode.queue_name)
    stub_worker.join()

    # Then its ticket is registered under the message id
    ticket = deferrals.get(message.message_id)
    assert ticket is not None
    assert ticket.status == "pending"

    # And the ticket can be forgotten once resolved
    assert ticket.cancel()
    assert deferrals.forget(message.message_id)
    assert deferrals.get(message.message_id) is None
