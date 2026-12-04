"""Tests for the explicit two-tier :class:`CompositeRegion`.

The headline scenario mirrors the datacenter setup: two composite
instances A and B share a DBM file as the backing tier while each keeps
its own in-process memory local tier.  A fetches the old value from the
backing tier and pauses; B writes the new value; when A resumes its
versioned backfill must not make the following read regress.
"""

from __future__ import annotations

import threading
import time

import pytest

from dogpile.cache import CompositeRegion
from dogpile.cache import make_composite_region
from dogpile.cache import make_region
from dogpile.cache.api import NO_VALUE
from dogpile.cache.exception import ValidationError
from dogpile.cache.proxy import ProxyBackend


def memory_region():
    return make_region().configure("dogpile.cache.memory")


def dbm_region(filename, wrap=()):
    return make_region().configure(
        "dogpile.cache.dbm",
        arguments={"filename": str(filename)},
        wrap=wrap,
    )


class PauseAfterBackingRead(ProxyBackend):
    """Block inside the backing read after the old bytes were fetched.

    The underlying DBM read (and its read lock) has already completed
    when the event is set, so another instance can write the file while
    this proxy is paused.
    """

    def __init__(self, entered, release, key="asset"):
        self._entered = entered
        self._release = release
        self._key = key

    def get_serialized(self, key):
        value = self.proxied.get_serialized(key)
        if key == self._key and value is not NO_VALUE:
            self._entered.set()
            if not self._release.wait(15):
                raise RuntimeError("pause event was never released")
        return value


class RaisingReadProxy(ProxyBackend):
    """Simulate a backing backend that is temporarily unreadable."""

    def __init__(self, exc=None):
        self.exc = exc or OSError("backing store is not readable")
        self.broken = True

    def get(self, key):
        if self.broken:
            raise self.exc
        return self.proxied.get(key)

    def get_serialized(self, key):
        if self.broken:
            raise self.exc
        return self.proxied.get_serialized(key)


class FlakyReadProxy(ProxyBackend):
    """Delegate reads until ``broken`` is flipped on."""

    def __init__(self):
        self.broken = False

    def get(self, key):
        if self.broken:
            raise OSError("temporary backing outage")
        return self.proxied.get(key)


class CompositeConstructionTest:
    def test_requires_two_configured_regions(self):
        with pytest.raises(ValidationError):
            CompositeRegion()

        with pytest.raises(ValidationError):
            CompositeRegion(memory_region())

        unconfigured = make_region()
        with pytest.raises(ValidationError):
            CompositeRegion(unconfigured, memory_region())

        with pytest.raises(TypeError):
            CompositeRegion(
                object(), memory_region()  # type: ignore[arg-type]
            )

        with pytest.raises(ValidationError):
            CompositeRegion(layers=[memory_region()])  # type: ignore[arg-type]

    def test_keyword_aliases_and_layers_sequence(self, tmp_path):
        local = memory_region()
        backing = dbm_region(tmp_path / "a.dbm")

        comp = CompositeRegion(
            local=local,
            backing=backing,
            creation_layer="l2",
        )
        assert comp.local is local
        assert comp.backing is backing
        assert comp.l1 is local
        assert comp.l2 is backing
        assert comp.primary is local
        assert comp.secondary is backing
        assert comp.layers == (local, backing)
        assert comp.creation_layer == "backing"

        via_aliases = CompositeRegion(
            primary_region=memory_region(),
            secondary_region=dbm_region(tmp_path / "b.dbm"),
            creation_layer=0,
        )
        assert via_aliases.creation_layer == "local"

        via_layers = CompositeRegion(
            layers=[memory_region(), dbm_region(tmp_path / "c.dbm")],
            creation_layer=1,
        )
        assert via_layers.creation_layer == "backing"

    def test_invalid_layer_and_policy(self):
        with pytest.raises(ValidationError):
            CompositeRegion(
                memory_region(), memory_region(), creation_layer="nope"
            )
        with pytest.raises(ValidationError):
            CompositeRegion(memory_region(), memory_region(), creation_layer=7)
        with pytest.raises(ValidationError):
            CompositeRegion(
                memory_region(), memory_region(), stale_policy="bogus"
            )
        with pytest.raises(ValidationError):
            CompositeRegion(
                memory_region(),
                memory_region(),
                read_consistency="bogus",
            )

    def test_factory(self, tmp_path):
        comp = make_composite_region(
            backing_arguments={"filename": str(tmp_path / "factory.dbm")},
            creation_layer="backing",
        )
        assert isinstance(comp, CompositeRegion)
        assert comp.local_region.backend is not None
        comp.set("k", "v")
        assert comp.get("k") == "v"


class VersionedBackfillTest:
    def test_set_stamps_version_and_get_metadata(self):
        comp = CompositeRegion(memory_region(), memory_region())
        comp.set("k", {"value": 1}, version=7)
        metadata = comp.get_value_metadata("k")
        assert metadata is not None
        assert metadata.payload == {"value": 1}
        assert metadata.metadata["ver"] == 7

    def test_backfill_keeps_newer_destination(self):
        local = memory_region()
        backing = memory_region()
        comp = CompositeRegion(local, backing)

        newer = comp._make_cached_value("local-new", version=2)
        older = comp._make_cached_value("backing-old", version=1)
        local._set_cached_value_to_backend("k", newer)
        backing._set_cached_value_to_backend("k", older)

        result = comp.backfill("k", source="backing")
        assert result.payload == "local-new"
        assert local.get("k") == "local-new"

        fresher = comp._make_cached_value("backing-new", version=3)
        backing._set_cached_value_to_backend("k", fresher)
        result = comp.backfill("k", source="backing")
        assert result.payload == "backing-new"
        assert local.get("k") == "backing-new"

        forced_old = comp._make_cached_value("forced", version=0)
        backing._set_cached_value_to_backend("k", forced_old)
        result = comp.backfill("k", source="backing", force=True)
        assert result.payload == "forced"
        assert local.get("k") == "forced"

    def test_backfill_missing_source_returns_none(self):
        comp = CompositeRegion(memory_region(), memory_region())
        assert comp.backfill("missing") is None

    def test_version_merge_prevents_regression_after_external_write(
        self, tmp_path
    ):
        db = tmp_path / "merge.dbm"
        seeder = dbm_region(db)
        seeder.set("asset", {"version": 1, "label": "old"})

        a = CompositeRegion(memory_region(), dbm_region(db))
        b = CompositeRegion(memory_region(), dbm_region(db))

        assert a.get("asset") == {"version": 1, "label": "old"}
        # A's delayed backfill now holds the old snapshot locally.
        a_local = a.local_region.get_value_metadata(
            "asset", ignore_expiration=True
        )
        assert a_local.payload == {"version": 1, "label": "old"}

        b.set("asset", {"version": 2, "label": "new"})

        # The next read on A must resolve the newer backing version.
        assert a.get("asset") == {"version": 2, "label": "new"}
        a_local = a.local_region.get_value_metadata(
            "asset", ignore_expiration=True
        )
        assert a_local.payload == {"version": 2, "label": "new"}
        assert b.get("asset") == {"version": 2, "label": "new"}


class TwoInstanceRaceTest:
    def test_paused_stale_backfill_does_not_regress_next_read(self, tmp_path):
        db = tmp_path / "race.dbm"

        # Seed the shared backing with the old value through a third
        # region so neither instance starts with a warm local tier.
        seeder = dbm_region(db)
        old_value = {"revision": 1, "name": "old"}
        new_value = {"revision": 2, "name": "new"}
        seeder.set("asset", old_value)

        entered_backing_read = threading.Event()
        release_a = threading.Event()
        pause_proxy = PauseAfterBackingRead(
            entered_backing_read, release_a, key="asset"
        )

        instance_a = CompositeRegion(
            memory_region(),
            dbm_region(db, wrap=[pause_proxy]),
            creation_layer="backing",
        )
        instance_b = CompositeRegion(
            memory_region(),
            dbm_region(db),
            creation_layer="backing",
        )

        outcome: dict = {}

        def read_on_a():
            try:
                outcome["first"] = instance_a.get("asset")
            except BaseException as exc:  # pragma: no cover - reported
                outcome["error"] = exc

        thread_a = threading.Thread(target=read_on_a, name="instance-A")
        thread_a.start()

        assert entered_backing_read.wait(
            15
        ), "A did not reach the backing read of the old value"
        # A has fetched the old value from the shared file and is paused
        # before its read/backfill completes; its local tier is empty.
        assert (
            instance_a.local_region.get_value_metadata(
                "asset", ignore_expiration=True
            )
            is None
        )

        # B writes the new value to the shared backing (and its own L1).
        instance_b.set("asset", new_value)

        # Resume A; it finishes the old snapshot's versioned backfill.
        release_a.set()
        thread_a.join(20)
        assert not thread_a.is_alive(), "A's read thread did not finish"

        if "error" in outcome:
            raise outcome["error"]
        assert outcome["first"] == old_value

        # A's backfill of the stale snapshot has landed in its L1.
        stale_local = instance_a.local_region.get_value_metadata(
            "asset", ignore_expiration=True
        )
        assert stale_local is not None
        assert stale_local.payload == old_value

        # The requirement: A's next read must not regress to the old
        # value even though its local tier was just backfilled with it.
        assert instance_a.get("asset") == new_value
        refreshed_local = instance_a.local_region.get_value_metadata(
            "asset", ignore_expiration=True
        )
        assert refreshed_local.payload == new_value

        # B and a brand-new instance C both observe the new value.
        assert instance_b.get("asset") == new_value
        instance_c = CompositeRegion(memory_region(), dbm_region(db))
        assert instance_c.get("asset") == new_value


class PassThroughTest:
    def test_delete_fans_out_to_both_layers(self):
        local = memory_region()
        backing = memory_region()
        comp = CompositeRegion(local, backing)
        comp.set("k", 1)
        assert comp.get("k") == 1

        comp.delete("k")
        assert local.get("k") is NO_VALUE
        assert backing.get("k") is NO_VALUE
        assert comp.get("k") is NO_VALUE

    def test_delete_multi_fans_out(self):
        local = memory_region()
        backing = memory_region()
        comp = CompositeRegion(local, backing)
        comp.set_multi({"a": 1, "b": 2})
        comp.delete_multi(["a", "b"])
        assert local.get("a") is NO_VALUE and local.get("b") is NO_VALUE
        assert backing.get("a") is NO_VALUE and backing.get("b") is NO_VALUE

    def test_invalidate_passthrough_hides_entries(self):
        local = memory_region()
        backing = memory_region()
        comp = CompositeRegion(local, backing)
        comp.set("k", 1)
        assert comp.get("k") == 1

        comp.invalidate()
        assert comp.get("k") is NO_VALUE
        assert local.region_invalidator._invalidated is not None
        assert backing.region_invalidator._invalidated is not None

        # A fresh write after invalidation is visible again.
        comp.set("k", 2)
        assert comp.get("k") == 2

    def test_get_multi_and_set_multi(self):
        comp = CompositeRegion(memory_region(), memory_region())
        comp.set_multi({"a": 1, "b": 2})
        assert comp.get_multi(["a", "b", "missing"]) == [
            1,
            2,
            NO_VALUE,
        ]


class StaleRuleTest:
    def test_stale_policy_serves_local_old_value(self):
        local = memory_region()
        backing = make_region().configure(
            "dogpile.cache.memory", wrap=[RaisingReadProxy()]
        )
        comp = CompositeRegion(local, backing, stale_policy="stale")
        local.set("k", "old-value")
        assert comp.get("k") == "old-value"

    def test_stale_on_error_alias(self):
        local = memory_region()
        backing = make_region().configure(
            "dogpile.cache.memory", wrap=[RaisingReadProxy()]
        )
        comp = CompositeRegion(local, backing, stale_on_error=True)
        local.set("k", "old-value")
        assert comp.get("k") == "old-value"

    def test_default_raise_propagates_backing_error(self):
        comp = CompositeRegion(
            memory_region(),
            make_region().configure(
                "dogpile.cache.memory", wrap=[RaisingReadProxy()]
            ),
        )
        with pytest.raises(OSError, match="not readable"):
            comp.get("k")

    def test_stale_max_age_rejects_ancient_value(self):
        local = memory_region()
        backing = make_region().configure(
            "dogpile.cache.memory", wrap=[RaisingReadProxy()]
        )
        comp = CompositeRegion(
            local, backing, stale_policy="stale", stale_max_age=10
        )
        ancient = comp._make_cached_value("ancient", version=1)
        ancient.metadata["ct"] = time.time() - 100_000
        local._set_cached_value_to_backend("k", ancient)
        with pytest.raises(OSError, match="not readable"):
            comp.get("k")

    def test_last_good_snapshot_serves_after_local_cleared(self):
        local = memory_region()
        proxy = FlakyReadProxy()
        backing = make_region().configure("dogpile.cache.memory", wrap=[proxy])
        comp = CompositeRegion(local, backing, stale_policy="stale")
        comp.set("k", "last-good")

        # Simulate the local copy being gone while the backing fails.
        local.delete("k")
        proxy.broken = True
        assert comp.get("k") == "last-good"


class CreationLayerTest:
    def test_threads_compete_once_at_backing_layer_across_instances(
        self, tmp_path
    ):
        db = tmp_path / "locks.dbm"
        instance_a = CompositeRegion(
            memory_region(), dbm_region(db), creation_layer="backing"
        )
        instance_b = CompositeRegion(
            memory_region(), dbm_region(db), creation_layer="backing"
        )

        calls = threading.Lock()
        call_count = 0

        def creator():
            nonlocal call_count
            with calls:
                call_count += 1
                current = call_count
            time.sleep(0.2)
            return "created-%d" % current

        errors: list[BaseException] = []

        def worker(comp, index):
            try:
                value = comp.get_or_create("hot-key", creator)
                assert value == "created-1"
            except BaseException as exc:  # pragma: no cover - reported
                errors.append(exc)

        threads = [
            threading.Thread(
                target=worker,
                args=(instance_a if index % 2 == 0 else instance_b, index),
            )
            for index in range(8)
        ]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(30)

        assert not any(thread.is_alive() for thread in threads)
        assert not errors, errors
        assert call_count == 1
        assert instance_a.get("hot-key") == "created-1"
        assert instance_b.get("hot-key") == "created-1"

    def test_threads_compete_once_at_local_layer_within_instance(self):
        comp = CompositeRegion(
            memory_region(), memory_region(), creation_layer="local"
        )
        call_count = 0
        count_lock = threading.Lock()

        def creator():
            nonlocal call_count
            with count_lock:
                call_count += 1
            time.sleep(0.1)
            return "local-created"

        results: list[str] = []
        result_lock = threading.Lock()

        def worker():
            value = comp.get_or_create("local-hot", creator)
            with result_lock:
                results.append(value)

        threads = [threading.Thread(target=worker) for _ in range(6)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(20)

        assert call_count == 1
        assert results == ["local-created"] * 6

    def test_cache_on_arguments_decorator(self, tmp_path):
        comp = CompositeRegion(
            memory_region(), dbm_region(tmp_path / "decorated.dbm")
        )
        calls = 0

        @comp.cache_on_arguments()
        def fetch_data(item):
            nonlocal calls
            calls += 1
            return {"item": item, "call": calls}

        assert fetch_data("x") == {"item": "x", "call": 1}
        assert fetch_data("x") == {"item": "x", "call": 1}
        assert calls == 1

        fetch_data.invalidate("x")
        assert fetch_data("x") == {"item": "x", "call": 2}
        assert calls == 2

        assert fetch_data.get("x")["item"] == "x"
