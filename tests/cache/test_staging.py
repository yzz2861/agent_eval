import threading

from dogpile.cache import make_region
from dogpile.cache import NO_VALUE
from dogpile.cache import StagedValue
from dogpile.cache.proxy import ProxyBackend
from dogpile.testing.assertions import eq_


class CountingSetProxy(ProxyBackend):
    def __init__(self):
        super().__init__()
        self.set_keys = []

    def set(self, key, value):
        self.set_keys.append(key)
        self.proxied.set(key, value)


class StagingTest:
    def _region(self, backend="dogpile.cache.memory", **configure_kw):
        region = make_region()
        region.configure(backend, **configure_kw)
        return region

    def test_stage_returns_handle(self):
        region = self._region()

        staged = region.stage("rate", "preview")

        assert isinstance(staged, StagedValue)
        eq_(staged.key, "rate")
        eq_(staged.payload, "preview")
        eq_(staged.value, "preview")
        eq_(staged.generation, 1)
        assert isinstance(staged.token, str)
        assert staged.token
        assert staged.staged_time > 0
        eq_(staged.metadata["v"], 2)

    def test_stage_does_not_touch_public_cache(self):
        region = self._region()
        region.set("rate", "official")

        region.stage("rate", "preview")

        eq_(region.get("rate"), "official")
        # the staging area is region-local and no extra backend key exists
        eq_(sorted(region.backend._cache), ["rate"])

    def test_origin_request_reads_preview(self):
        region = self._region()
        staged = region.stage("rate", "preview", token="receipt-1")

        eq_(region.get_staged("rate"), "preview")
        eq_(region.get_staged("rate", "receipt-1"), "preview")
        eq_(region.get_staged("rate", staged), "preview")
        eq_(region.get_staged("rate", "stale-token"), NO_VALUE)
        eq_(region.get_staged("missing"), NO_VALUE)

        handle = region.get_staged_value("rate", "receipt-1")
        assert isinstance(handle, StagedValue)
        eq_(handle.payload, "preview")
        eq_(region.get_staged_value("rate", "wrong"), None)
        eq_(region.get_staged_value("missing"), None)

    def test_confirm_publishes_preview(self):
        region = self._region()
        staged = region.stage("rate", "confirmed-rate", token="receipt")

        assert region.confirm("rate", "receipt") is True
        eq_(region.get("rate"), "confirmed-rate")
        eq_(region.get_staged("rate"), NO_VALUE)

        metadata = region.get_value_metadata("rate")
        eq_(metadata.payload, "confirmed-rate")
        eq_(metadata.metadata["v"], 2)

        # confirming again is a no-op
        assert region.confirm("rate", staged.token) is False

    def test_confirm_unknown_token_is_rejected(self):
        region = self._region()
        region.set("rate", "official")
        region.stage("rate", "preview", token="current")

        assert region.confirm("rate", "never-issued") is False
        eq_(region.get("rate"), "official")
        assert region.confirm("missing-key", "token") is False

    def test_two_previews_late_old_receipt_scenario(self):
        # The headline scenario: two creators stage previews in order;
        # the first creator's receipt arrives after the second preview is
        # staged and confirmed.  Only the current confirmed value is
        # ever exposed publicly.
        region = self._region()
        region.set("rate", "official-v0")

        creator_a = region.stage(
            "rate", "rate-from-creator-A", token="receipt-A"
        )
        eq_(creator_a.generation, 1)
        eq_(region.get("rate"), "official-v0")
        eq_(region.get_staged("rate", "receipt-A"), "rate-from-creator-A")

        creator_b = region.stage(
            "rate", "rate-from-creator-B", token="receipt-B"
        )
        eq_(creator_b.generation, 2)
        eq_(region.get("rate"), "official-v0")

        # the old token no longer addresses the current preview
        eq_(region.get_staged("rate", "receipt-A"), NO_VALUE)
        eq_(region.get_staged("rate", "receipt-B"), "rate-from-creator-B")

        # the old receipt arrives late and must not publish A
        assert region.confirm("rate", "receipt-A") is False
        assert region.confirm(creator_a) is False
        eq_(region.get("rate"), "official-v0")

        # the current receipt confirms B
        assert region.confirm("rate", "receipt-B") is True
        eq_(region.get("rate"), "rate-from-creator-B")

        # the old receipt is retried after B is public; still no effect
        assert region.confirm("rate", "receipt-A") is False
        assert region.confirm(creator_a.token) is False
        eq_(region.get("rate"), "rate-from-creator-B")

        # the backend's formal key holds exactly B and no staging keys
        backend_value = region.backend._cache["rate"]
        eq_(backend_value.payload, "rate-from-creator-B")
        eq_(sorted(region.backend._cache), ["rate"])

    def test_late_receipt_after_current_confirmed(self):
        region = self._region()
        first = region.stage("k", "A", token="tA")
        second = region.stage("k", "B", token="tB")

        assert region.confirm("k", second.token) is True
        eq_(region.get("k"), "B")

        assert region.confirm("k", first.token) is False
        eq_(region.get("k"), "B")

    def test_auto_tokens_and_handle_arguments(self):
        region = self._region()
        first = region.stage("k", "A")
        second = region.stage("k", "B")

        assert first.token != second.token

        # passing the handle itself as the token works
        assert region.confirm("k", first) is False
        eq_(region.get("k"), NO_VALUE)
        assert region.confirm("k", second) is True
        eq_(region.get("k"), "B")

    def test_confirm_without_token_accepts_current(self):
        region = self._region()
        region.stage("k", "A", token="old")
        region.stage("k", "B", token="new")

        assert region.confirm("k") is True
        eq_(region.get("k"), "B")

    def test_discard_staged_fences_by_token(self):
        region = self._region()
        region.set("k", "formal")
        region.stage("k", "A", token="tA")
        region.stage("k", "B", token="tB")

        # stale token cannot discard the newer preview
        assert region.discard_staged("k", "tA") is False
        eq_(region.get_staged("k", "tB"), "B")

        assert region.discard_staged("k", "tB") is True
        eq_(region.get_staged("k"), NO_VALUE)
        assert region.confirm("k", "tB") is False
        eq_(region.get("k"), "formal")

    def test_discard_missing(self):
        region = self._region()
        assert region.discard_staged("k") is False

    def test_invalidate_clears_pending_staging(self):
        region = self._region()
        region.set("k", "formal")
        staged = region.stage("k", "preview", token="t1")

        region.invalidate()

        eq_(region.get_staged("k"), NO_VALUE)
        assert region.confirm("k", "t1") is False
        assert region.confirm(staged) is False

        # a preview staged after invalidation is still accepted
        fresh = region.stage("k", "fresh", token="t2")
        assert region.confirm("k", fresh.token) is True
        eq_(region.get("k"), "fresh")

    def test_invalidation_timestamp_rejects_confirm(self):
        # Custom/external invalidation strategies may mark the timestamp
        # directly on the strategy rather than through CacheRegion.invalidate.
        region = self._region()
        region.stage("k", "preview", token="t1")

        region.region_invalidator.invalidate(hard=True)

        assert region.confirm("k", "t1") is False
        eq_(region.get_staged("k"), NO_VALUE)

    def test_delete_removes_staging(self):
        region = self._region()
        region.set("k", "formal")
        region.stage("k", "preview", token="t1")

        region.delete("k")

        eq_(region.get_staged("k"), NO_VALUE)
        assert region.confirm("k", "t1") is False
        eq_(region.backend._cache, {})

    def test_delete_multi_removes_staging(self):
        region = self._region()
        region.stage("a", "pa", token="ta")
        region.stage("b", "pb", token="tb")

        region.delete_multi(["a", "b"])

        eq_(region.get_staged("a"), NO_VALUE)
        eq_(region.get_staged("b"), NO_VALUE)
        assert region.confirm("a", "ta") is False
        assert region.confirm("b", "tb") is False

    def test_key_mangler_applies_to_staging(self):
        region = make_region(key_mangler=lambda key: "mangled:" + key)
        region.configure("dogpile.cache.memory")

        staged = region.stage("rate", "preview", token="t")
        eq_(staged.key, "rate")
        eq_(region._staged_values, {"mangled:rate": staged})

        assert region.confirm("rate", "t") is True
        eq_(region.get("rate"), "preview")
        eq_(sorted(region.backend._cache), ["mangled:rate"])

    def test_memory_pickle_backend_roundtrip(self):
        region = self._region(backend="dogpile.cache.memory_pickle")
        payload = {"rates": [1.0, 2.5], "period": "2026-12"}

        staged = region.stage("rate", payload, token="t")
        eq_(region.get_staged("rate", staged.token), payload)

        assert region.confirm("rate", staged.token) is True
        eq_(region.get("rate"), payload)

        # the published value went through serialization in the backend
        raw = region.backend.get_serialized("rate")
        assert isinstance(raw, bytes)

    def test_proxy_backend_only_sees_confirmation(self):
        proxy = CountingSetProxy()
        region = self._region(wrap=[proxy])

        region.stage("k", "preview", token="t")
        eq_(proxy.set_keys, [])

        assert region.confirm("k", "t") is True
        eq_(proxy.set_keys, ["k"])
        eq_(region.get("k"), "preview")

    def test_aliases_cover_naming_variants(self):
        region = self._region()

        handle = region.stage_value("k", "v1")
        eq_(region.get_preview("k"), "v1")
        eq_(region.read_staged("k", handle.token), "v1")
        assert region.accept("k", handle.token) is True
        eq_(region.get("k"), "v1")

        region.stage_preview("k2", "v2", token="tok")
        assert region.publish("k2", "tok") is True
        eq_(region.get("k2"), "v2")

        region.put_staged("k3", "v3", token="rej")
        assert region.reject_staged("k3", "rej") is True
        eq_(region.get_preview("k3"), NO_VALUE)

        region.add_staged("k4", "v4", token="t4")
        assert region.confirm_stage("k4", "t4") is True
        eq_(region.get("k4"), "v4")

        region.stage("k5", "v5", token="t5")
        assert region.promote("k5", "t5") is True
        eq_(region.get("k5"), "v5")

        region.stage("k6", "v6", token="t6")
        assert region.cancel("k6", "t6") is True
        eq_(region.get_staged("k6"), NO_VALUE)

    def test_threaded_two_creators_late_receipt(self):
        region = self._region()
        region.set("rate", "official")

        a_staged = threading.Event()
        allow_a_confirm = threading.Event()
        outcome = {}

        def creator_a():
            handle = region.stage("rate", "preview-A", token="receipt-A")
            outcome["handle"] = handle
            a_staged.set()
            assert allow_a_confirm.wait(5)
            outcome["confirmed"] = region.confirm("rate", "receipt-A")

        thread_a = threading.Thread(target=creator_a)
        thread_a.start()
        assert a_staged.wait(5)

        # creator B stages its preview after A
        region.stage("rate", "preview-B", token="receipt-B")

        # B's current receipt is processed first
        assert region.confirm("rate", "receipt-B") is True

        # A's old receipt is then allowed to arrive
        allow_a_confirm.set()
        thread_a.join(5)
        assert not thread_a.is_alive()

        assert outcome["confirmed"] is False
        eq_(region.get("rate"), "preview-B")

    def test_concurrent_confirm_only_current_token_wins(self):
        region = self._region()
        region.set("k", "base")
        region.stage("k", "A", token="tA")
        region.stage("k", "B", token="tB")

        barrier = threading.Barrier(2)
        results = {}

        def confirm(token, name):
            barrier.wait(5)
            results[name] = region.confirm("k", token)

        threads = [
            threading.Thread(target=confirm, args=("tA", "A")),
            threading.Thread(target=confirm, args=("tB", "B")),
        ]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(5)

        eq_(results, {"A": False, "B": True})
        eq_(region.get("k"), "B")
