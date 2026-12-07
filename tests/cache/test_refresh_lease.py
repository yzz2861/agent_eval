import threading
import time

from dogpile.cache import CacheRegion


def _region(**kwargs):
    reg = CacheRegion(**kwargs)
    reg.configure("dogpile.cache.memory", expiration_time=10)
    return reg


class RefreshLeaseTest:
    def test_lease_expiry_does_not_expire_value(self):
        reg = _region()
        reg.set("key", "old")

        lease = reg.acquire_refresh_lease("key", timeout=0.05)
        assert lease is not None
        time.sleep(0.08)

        assert lease.expired
        assert reg.get("key") == "old"
        assert reg.get_or_create("key", lambda: "new") == "old"

    def test_takeover_and_late_write_rejection(self):
        reg = _region()
        reg.set("key", "old")

        first = reg.acquire_refresh_lease("key", timeout=0.05)
        assert first is not None
        time.sleep(0.08)

        second = reg.acquire_refresh_lease("key")
        assert second is not None
        assert second.generation == first.generation + 1
        assert second.commit("new")

        result = first.commit("late-old")
        assert not result.accepted
        assert result.code == "lease_expired"
        assert "expired" in result.reason
        assert "superseded" in result.reason
        assert first.rejection_reason == result.reason
        assert reg.refresh_lease_rejection("key")["reason"] == result.reason

        assert reg.get("key") == "new"
        assert reg.get_or_create("key", lambda: "should-not-run") == "new"

        # Returning the old worker after the new value is visible must not
        # remove or downgrade the current lease/value.
        released = first.release()
        assert not released.accepted
        assert reg.get("key") == "new"
        assert reg.refresh_lease_status("key")["generation"] == 2

    def test_explicit_release_keeps_value(self):
        reg = _region()
        reg.set("key", "old")

        lease = reg.acquire_refresh_lease("key", timeout=10)
        assert lease is not None
        assert lease.release()
        assert reg.get("key") == "old"

    def test_newer_value_is_not_overwritten(self):
        reg = _region()
        reg.set("key", "old")

        lease = reg.acquire_refresh_lease("key", timeout=10)
        assert lease is not None
        reg.set("key", "new")

        result = lease.commit("late-old")
        assert not result.accepted
        assert result.code == "value_regressed"
        assert reg.get("key") == "new"

    def test_async_runner_takeover(self):
        started = {"one": threading.Event(), "two": threading.Event()}
        finish = {"one": threading.Event(), "two": threading.Event()}
        done = {"one": threading.Event(), "two": threading.Event()}
        leases = {}
        results = {}

        def runner(cache, key, creator, lease):
            slot = "one" if lease.generation == 1 else "two"
            leases[slot] = lease

            def run():
                started[slot].set()
                finish[slot].wait(5)
                value = creator()
                results[slot] = cache.set(key, value)
                lease.release()
                done[slot].set()

            threading.Thread(target=run).start()

        reg = CacheRegion(
            async_creation_runner=runner, refresh_lease_timeout=0.05
        )
        reg.configure("dogpile.cache.memory", expiration_time=0.1)

        assert reg.get_or_create("key", lambda: "old") == "old"
        time.sleep(0.12)

        assert reg.get_or_create("key", lambda: "old") == "old"
        assert started["one"].wait(2)

        # The first worker is still computing, but its write lease has
        # expired.  A new worker can take over without waiting for it.
        time.sleep(0.12)
        assert reg.get_or_create("key", lambda: "new") == "old"
        assert started["two"].wait(2)

        finish["two"].set()
        assert done["two"].wait(2)
        assert results["two"].accepted
        assert reg.get("key") == "new"

        finish["one"].set()
        assert done["one"].wait(2)
        assert not results["one"].accepted
        assert leases["one"].rejection_reason

        assert reg.get("key") == "new"
