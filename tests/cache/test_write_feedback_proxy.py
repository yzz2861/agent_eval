from dogpile.cache import make_region
from dogpile.cache import register_backend
from dogpile.cache.api import NO_VALUE
from dogpile.cache.backends.memory import MemoryBackend
from dogpile.cache.exception import PreconditionAbsent
from dogpile.cache.exception import WriteRejected
from dogpile.cache.proxy import WriteFeedbackProxy
from dogpile.cache.proxy import WriteOutcome
from dogpile.testing import eq_
from dogpile.testing import is_


class SetErrorMemoryBackend(MemoryBackend):
    def set(self, key, value):
        if key == "error":
            raise RuntimeError("backend write failed")
        super().set(key, value)


class RejectingMemoryBackend(MemoryBackend):
    def set(self, key, value):
        raise WriteRejected("backend rejects writes")


class RequireExistingMemoryBackend(MemoryBackend):
    def set(self, key, value):
        if self.get(key) is NO_VALUE:
            raise PreconditionAbsent("prior value is required")
        super().set(key, value)

    def seed(self, key, value):
        super().set(key, value)


class InvalidatingMemoryBackend(MemoryBackend):
    def set(self, key, value):
        super().set(key, value)
        self.delete(key)


class ConcurrentChangeMemoryBackend(MemoryBackend):
    def set(self, key, value):
        changed = value.__class__("changed", value.metadata)
        super().set(key, changed)


def _region(backend_cls):
    cache = {}
    backend_name = "test.%s" % backend_cls.__name__
    register_backend(backend_name, __name__, backend_cls.__name__)
    return make_region().configure(
        backend_name,
        arguments={"cache_dict": cache},
        wrap=[WriteFeedbackProxy()],
    )


class WriteFeedbackProxyTest:
    def test_set_multi_records_partial_success_and_keeps_values(self):
        region = make_region().configure(
            "dogpile.cache.memory",
            wrap=[WriteFeedbackProxy()],
        )
        region.set("existing", "old")

        feedback = region.backend.set_multi_with_feedback(
            {
                "created": region._value("new"),
                "existing": region._value("updated"),
            }
        )

        is_(region.set_multi({"ignored": "value"}), None)
        eq_(feedback["created"].outcome, WriteOutcome.CREATED)
        eq_(feedback["existing"].outcome, WriteOutcome.OVERWRITTEN)
        eq_(feedback.confirmed, True)
        eq_(region.get("created"), "new")
        eq_(region.get("existing"), "updated")

    def test_backend_error_keeps_confirmation_and_retry(self):
        region = _region(SetErrorMemoryBackend)
        proxy = region.backend

        is_(
            region.set_multi(
                {
                    "ok": "one",
                    "error": "two",
                    "later": "three",
                }
            ),
            None,
        )
        feedback = proxy.last_write_feedback

        eq_(feedback["ok"].outcome, WriteOutcome.CREATED)
        eq_(feedback["error"].outcome, WriteOutcome.ERROR)
        eq_(feedback["later"].outcome, WriteOutcome.CREATED)
        eq_(feedback.partially_confirmed, True)
        eq_(feedback.failed_keys, ("error",))
        eq_(region.get("ok"), "one")
        eq_(region.get("later"), "three")
        is_(region.get("error"), NO_VALUE)
        is_(proxy.last_write_feedback, feedback)

        retry = proxy.set_with_feedback("ok", region._value("retry"))

        eq_(retry["ok"].outcome, WriteOutcome.OVERWRITTEN)
        eq_(region.get("ok"), "retry")
        is_(region.get("error"), NO_VALUE)

    def test_explicit_rejection_is_distinct_from_error_and_retryable(self):
        region = _region(RejectingMemoryBackend)
        proxy = region.backend

        is_(region.set_multi({"rejected": "value"}), None)
        feedback = proxy.last_write_feedback

        eq_(feedback["rejected"].outcome, WriteOutcome.REJECTED)
        is_(
            isinstance(feedback["rejected"].error, WriteRejected),
            True,
        )
        eq_(feedback.confirmed, False)
        is_(region.get("rejected"), NO_VALUE)

        is_(region.set("rejected", "retry"), None)
        retry = proxy.last_write_feedback

        eq_(retry["rejected"].outcome, WriteOutcome.REJECTED)
        is_(region.get("rejected"), NO_VALUE)

    def test_split_backends_report_independent_confirmation(self):
        error_region = _region(SetErrorMemoryBackend)
        rejecting_region = _region(RejectingMemoryBackend)
        mapping = {"ok": "one", "error": "two"}

        is_(error_region.set_multi(mapping), None)
        is_(rejecting_region.set_multi(mapping), None)

        error_feedback = error_region.backend.last_write_feedback
        rejecting_feedback = rejecting_region.backend.last_write_feedback

        eq_(error_feedback.confirmed_keys, ("ok",))
        eq_(error_feedback.failed_keys, ("error",))
        eq_(rejecting_feedback.confirmed_keys, ())
        eq_(rejecting_feedback.failed_keys, ("ok", "error"))
        eq_(error_region.get("ok"), "one")
        is_(error_region.get("error"), NO_VALUE)
        is_(rejecting_region.get("ok"), NO_VALUE)
        is_(rejecting_region.get("error"), NO_VALUE)

        is_(error_region.set_multi(mapping), None)
        is_(rejecting_region.set_multi(mapping), None)

        eq_(
            error_region.backend.last_write_feedback["ok"].outcome,
            WriteOutcome.OVERWRITTEN,
        )
        eq_(
            error_region.backend.last_write_feedback["error"].outcome,
            WriteOutcome.ERROR,
        )
        eq_(
            rejecting_region.backend.last_write_feedback["ok"].outcome,
            WriteOutcome.REJECTED,
        )

    def test_invalidated_and_precondition_absent_are_distinct(self):
        invalidated_region = _region(InvalidatingMemoryBackend)
        invalidated_feedback = invalidated_region.backend.set_with_feedback(
            "key", invalidated_region._value("value")
        )

        eq_(
            invalidated_feedback["key"].outcome,
            WriteOutcome.INVALIDATED,
        )
        is_(invalidated_region.get("key"), NO_VALUE)

        absent_region = _region(RequireExistingMemoryBackend)
        absent_feedback = absent_region.backend.set_with_feedback(
            "key", absent_region._value("value")
        )

        eq_(
            absent_feedback["key"].outcome,
            WriteOutcome.PRECONDITION_ABSENT,
        )
        is_(absent_region.get("key"), NO_VALUE)

        absent_region.actual_backend.seed(
            "key", absent_region._value("existing")
        )
        retry = absent_region.backend.set_with_feedback(
            "key", absent_region._value("updated")
        )

        eq_(retry["key"].outcome, WriteOutcome.OVERWRITTEN)
        eq_(absent_region.get("key"), "updated")

    def test_unconfirmed_value_is_not_reported_as_confirmed(self):
        region = _region(ConcurrentChangeMemoryBackend)
        feedback = region.backend.set_with_feedback(
            "key", region._value("value")
        )

        eq_(feedback["key"].outcome, WriteOutcome.UNCONFIRMED)
        eq_(feedback.confirmed, False)
        eq_(feedback.failed_keys, ("key",))
        eq_(region.get("key"), "changed")
