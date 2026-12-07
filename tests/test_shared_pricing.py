"""Preview and settlement pricing wrappers sharing computed results.

The scenario models one group of electricity-price algorithms exposed
through two independent ``cached`` wrappers, ``preview`` and ``settle``.
Each wrapper owns its own cache and its own condition variable.  A
separate :class:`cachetools.shared.SharedStore` defines the shared key
space and an explicit read entry, so the same request may borrow an
already computed shared result without touching the other wrapper's
private cache.

Four staged runs report how many times each algorithm actually runs:

* ``borrow``  - a completed shared result is borrowed, so the borrower
  computes zero times.
* ``miss``    - each wrapper misses its own cache and its condition
  merges concurrent callers for the same key into one computation.
* ``cancel``  - the preview computation is cancelled while pending;
  the settlement caller takes over the exact shared key and its result
  is still written to the settlement cache.
* ``invalidate`` - shared and local invalidation plus preview maxsize
  eviction and clearing never remove settlement entries.

The module can also be executed directly to print the count report::

    PYTHONPATH=src python -m tests.test_shared_pricing
"""

import unittest
from dataclasses import dataclass, field
from threading import Condition, Event, Lock, RLock, Thread
from typing import Any

from cachetools import LRUCache, SharedEntry, SharedStore, cached
from cachetools.shared import MISSING

TIMEOUT = 10


class PriceCancelled(Exception):
    """Raised cooperatively when a preview pricing request is cancelled."""


@dataclass(frozen=True)
class PriceRequest:
    """Identity of one pricing request in the shared key-space convention."""

    request_id: str
    tariff_version: str = "v1"
    region: str = "cn-east"


@dataclass(frozen=True)
class PriceResult:
    """A computed electricity price for one wrapper role."""

    request_id: str
    role: str
    tariff_version: str
    amount: int
    sequence: int


def preview_key(request, /):
    """Private cache key for the preview wrapper (role namespaced)."""
    return ("price-preview", request.request_id, request.tariff_version)


def settle_key(request, /):
    """Private cache key for the settlement wrapper (role namespaced)."""
    return ("price-settle", request.request_id, request.tariff_version)


def shared_key(request, /):
    """Exact shared identifier agreed by both pricing wrappers."""
    return ("price-shared", request.request_id, request.tariff_version)


class StageCondition(Condition):
    """Real condition variable that records waits and notifications."""

    def __init__(self, lock=None, name=""):
        super().__init__(lock)
        self.name = name
        self.waiting = Event()
        self.wait_count = 0
        self.notify_count = 0

    def wait(self, timeout=None):
        self.wait_count += 1
        self.waiting.set()
        return super().wait(timeout)

    def notify(self, n=1):
        self.notify_count += 1
        return super().notify(n)

    def notify_all(self):
        self.notify_count += 1
        return super().notify_all()


class Gate:
    """Deterministic hold point for a pricing computation."""

    def __init__(self):
        self.started = Event()
        self._done = Event()
        self._lock = Lock()
        self._cancelled = False

    def release(self):
        with self._lock:
            self._cancelled = False
        self._done.set()

    def cancel(self):
        with self._lock:
            self._cancelled = True
        self._done.set()

    def enter(self, request, timeout=TIMEOUT):
        self.started.set()
        if not self._done.wait(timeout):
            raise TimeoutError(f"pricing gate for {request.request_id} timed out")
        with self._lock:
            cancelled = self._cancelled
        if cancelled:
            raise PriceCancelled(f"preview pricing {request.request_id} cancelled")


class PriceAlgorithm:
    """The shared group of electricity-price algorithms, per wrapper role."""

    def __init__(self, role):
        self.role = role
        self.call_count = 0
        self._count_lock = Lock()
        self.gate = None

    def __call__(self, request):
        with self._count_lock:
            self.call_count += 1
            sequence = self.call_count
        gate = self.gate
        if gate is not None:
            gate.enter(request)
        base = len(request.request_id) * 3 + sequence * 7
        role_factor = 100 if self.role == "settle" else 0
        amount = 1000 + base + role_factor
        return PriceResult(
            request.request_id,
            self.role,
            request.tariff_version,
            amount,
            sequence,
        )


@dataclass
class StageOutcome:
    """Computation counts and observations for one staged run."""

    name: str
    preview_calls: int
    settle_calls: int
    facts: list[str] = field(default_factory=list)
    recompute_preview: int = 0
    recompute_settle: int = 0


def require(condition, message):
    if not condition:
        raise AssertionError(message)


def join_thread(thread):
    thread.join(TIMEOUT)
    require(not thread.is_alive(), f"thread {thread.name} did not finish in {TIMEOUT}s")


def run_merged(wrapper, request, gate, condition, threads=2):
    """Run concurrent callers through one wrapper and return results/errors."""

    results: list[Any] = [None] * threads
    errors: list[BaseException] = []
    workers = []

    def worker(index):
        try:
            results[index] = wrapper(request)
        except BaseException as exc:  # noqa: BLE001 - captured for assertions
            errors.append(exc)

    for index in range(threads):
        worker_thread = Thread(target=worker, args=(index,), daemon=True)
        workers.append(worker_thread)

    workers[0].start()
    require(gate.started.wait(TIMEOUT), "owner computation never started")
    for worker_thread in workers[1:]:
        worker_thread.start()
    require(condition.waiting.wait(TIMEOUT), "concurrent caller never waited")
    gate.release()
    for worker_thread in workers:
        join_thread(worker_thread)
    return results, errors


class PricePair:
    """Preview and settlement wrappers with private caches and shared store."""

    def __init__(self, preview_maxsize=2, settle_maxsize=8, store_condition=None):
        self.store = SharedStore(condition=store_condition)

        # Each wrapper uses its own cache; eviction or clear on one
        # cache can never remove entries from the other.
        self.preview_cache = LRUCache(preview_maxsize)
        self.settle_cache = LRUCache(settle_maxsize)

        # Each wrapper binds its own lock and condition variable.
        self.preview_lock = RLock()
        self.settle_lock = RLock()
        self.preview_cond = StageCondition(self.preview_lock, "preview")
        self.settle_cond = StageCondition(self.settle_lock, "settle")

        self.preview_engine = PriceAlgorithm("preview")
        self.settle_engine = PriceAlgorithm("settle")

        self.preview = cached(
            self.preview_cache,
            key=preview_key,
            lock=self.preview_lock,
            condition=self.preview_cond,
            info=True,
        )(self.preview_engine)
        self.settle = cached(
            self.settle_cache,
            key=settle_key,
            lock=self.settle_lock,
            condition=self.settle_cond,
            info=True,
        )(self.settle_engine)

        # Explicit shared-read entries with the shared key-space convention.
        self.preview_entry = SharedEntry(self.store, self.preview, shared_key)
        self.settle_entry = SharedEntry(self.store, self.settle, shared_key)


def stage_borrow():
    pair = PricePair(store_condition=StageCondition(name="shared-borrow"))
    request = PriceRequest("REQ-BORROW")

    produced = pair.preview_entry.call(request)
    require(pair.preview_engine.call_count == 1, "preview must compute once")
    require(pair.settle_engine.call_count == 0, "settlement must not compute yet")

    # The explicit shared-read entry only reads completed results.
    read = pair.settle_entry.read(request)
    require(read is produced, "shared read must return the published result")
    require(pair.settle_engine.call_count == 0, "shared read must not compute")

    # The coordinated entry borrows the finished shared result.
    borrowed = pair.settle_entry.call(request)
    require(borrowed is produced, "settlement must borrow the identical object")
    require(pair.settle_engine.call_count == 0, "borrowing must not run settlement")

    # The key convention is exact: changed identity components are
    # different shared identifiers and must not be borrowed.
    other_version = PriceRequest("REQ-BORROW", tariff_version="v2")
    other_request = PriceRequest("REQ-BORROW-OTHER")
    require(pair.settle_entry.read(other_version) is MISSING, "version differs")
    require(pair.settle_entry.read(other_request) is MISSING, "request id differs")

    # The producer warmed its own cache; a pure borrow leaves the
    # borrower's private cache untouched.
    preview_local_key = pair.preview.cache_key(request)
    require(pair.preview.cache[preview_local_key] is produced, "preview cache")
    require(len(pair.settle.cache) == 0, "borrow must not seed settle cache")

    return StageOutcome(
        "借用",
        pair.preview_engine.call_count,
        pair.settle_engine.call_count,
        [
            "预览先计算并发布共享结果，结算经显式共享读入口借用同一对象",
            "结算算法调用 0 次，两个私有缓存互不写入",
            "共享标识按完整元组精确匹配，改版本/请求号均未命中",
        ],
    )


def stage_miss():
    pair = PricePair()
    request = PriceRequest("REQ-MISS")

    # Normal wrapper path: each side misses its own cache and computes.
    preview_value = pair.preview(request)
    settle_value = pair.settle(request)
    require(preview_value.role == "preview", "preview result role")
    require(settle_value.role == "settle", "settle result role")
    require(pair.preview_engine.call_count == 1, "preview miss count")
    require(pair.settle_engine.call_count == 1, "settle miss count")

    # Repeat calls are served from each wrapper's own cache.
    require(pair.preview(request) is preview_value, "preview local hit")
    require(pair.settle(request) is settle_value, "settle local hit")
    require(pair.preview_engine.call_count == 1, "preview recomputed on hit")
    require(pair.settle_engine.call_count == 1, "settle recomputed on hit")
    preview_info = pair.preview.cache_info()
    settle_info = pair.settle.cache_info()
    require((preview_info.hits, preview_info.misses) == (1, 1), preview_info)
    require((settle_info.hits, settle_info.misses) == (1, 1), settle_info)

    # Concurrent callers of the preview wrapper merge on its condition.
    concurrent_request = PriceRequest("REQ-MISS-CONCURRENT")
    preview_gate = Gate()
    pair.preview_engine.gate = preview_gate
    preview_results, preview_errors = run_merged(
        pair.preview, concurrent_request, preview_gate, pair.preview_cond
    )
    require(not preview_errors, f"preview concurrent errors: {preview_errors}")
    require(preview_results[0] is preview_results[1], "preview merge identity")
    require(pair.preview_engine.call_count == 2, "preview stampede merged")
    require(pair.preview_cond.wait_count >= 1, "preview condition waited")
    pair.preview_engine.gate = None

    # The settlement wrapper has its own condition and merges likewise.
    settle_gate = Gate()
    pair.settle_engine.gate = settle_gate
    settle_results, settle_errors = run_merged(
        pair.settle, concurrent_request, settle_gate, pair.settle_cond
    )
    require(not settle_errors, f"settle concurrent errors: {settle_errors}")
    require(settle_results[0] is settle_results[1], "settle merge identity")
    require(pair.settle_engine.call_count == 2, "settle stampede merged")
    require(pair.settle_cond.wait_count >= 1, "settle condition waited")
    pair.settle_engine.gate = None

    return StageOutcome(
        "未命中",
        pair.preview_engine.call_count,
        pair.settle_engine.call_count,
        [
            "平时各走各的缓存：同一请求两侧各 miss 一次，各计算 1 次",
            "重复调用命中自有缓存，算法次数不再增加",
            "两侧并发 miss 分别由各自条件变量合并，每次只算 1 次",
        ],
    )


def stage_cancel():
    store_condition = StageCondition(name="shared-cancel")
    pair = PricePair(store_condition=store_condition)
    request = PriceRequest("REQ-CANCEL")
    preview_gate = Gate()
    pair.preview_engine.gate = preview_gate

    outcomes: dict[str, Any] = {}

    def preview_owner():
        try:
            outcomes["preview"] = pair.preview_entry.call(request)
        except BaseException as exc:  # noqa: BLE001 - captured for assertions
            outcomes["preview_error"] = exc

    def settle_waiter():
        try:
            outcomes["settle"] = pair.settle_entry.call(request)
        except BaseException as exc:  # noqa: BLE001 - captured for assertions
            outcomes["settle_error"] = exc

    preview_thread = Thread(target=preview_owner, daemon=True, name="preview-cancel")
    settle_thread = Thread(target=settle_waiter, daemon=True, name="settle-takeover")

    preview_thread.start()
    require(preview_gate.started.wait(TIMEOUT), "preview computation never started")

    # Settlement presents the exact same shared identifier and merges
    # onto the preview's pending coordination.
    settle_thread.start()
    require(
        store_condition.waiting.wait(TIMEOUT),
        "settlement did not wait on the shared pending key",
    )

    # Cancel the preview request cooperatively while its algorithm is held.
    preview_gate.cancel()
    join_thread(preview_thread)
    join_thread(settle_thread)

    preview_error = outcomes.get("preview_error")
    require(
        isinstance(preview_error, PriceCancelled), f"preview error: {preview_error!r}"
    )
    require("preview" not in outcomes, "cancelled preview must not return a value")

    settle_value = outcomes.get("settle")
    require(isinstance(settle_value, PriceResult), f"settle outcome: {outcomes!r}")
    require(settle_value.role == "settle", "takeover ran the settlement algorithm")
    require("settle_error" not in outcomes, outcomes.get("settle_error"))

    require(pair.preview_engine.call_count == 1, "preview body ran once before cancel")
    require(
        pair.settle_engine.call_count == 1, "settlement took over and computed once"
    )

    # The settlement result must be durable in settlement's own cache.
    settle_local_key = pair.settle.cache_key(request)
    require(
        pair.settle.cache.get(settle_local_key) is settle_value,
        "settle cache write-back",
    )
    require(pair.settle.cache_info().misses == 1, "settle wrapper recorded one miss")
    require(pair.settle(request) is settle_value, "later settle call hits own cache")
    require(pair.settle_engine.call_count == 1, "write-back must serve later hits")

    # The cancelled preview stored nothing and did not poison its cache.
    preview_local_key = pair.preview.cache_key(request)
    require(
        pair.preview.cache.get(preview_local_key) is None, "cancelled preview cached"
    )
    require(pair.preview.cache_info().misses == 1, "preview wrapper recorded one miss")

    # The takeover published the settlement result into the shared space.
    require(
        pair.store.get(shared_key(request)) is settle_value,
        "shared publish after takeover",
    )

    # The wrappers are bound to the expected per-side condition objects.
    require(
        pair.preview.cache_condition is pair.preview_cond, "preview condition binding"
    )
    require(pair.settle.cache_condition is pair.settle_cond, "settle condition binding")
    require(pair.preview.cache_lock is pair.preview_lock, "preview lock binding")
    require(pair.settle.cache_lock is pair.settle_lock, "settle lock binding")
    require(pair.preview_cond.notify_count >= 1, "preview condition notified")
    require(pair.settle_cond.notify_count >= 1, "settle condition notified")
    require(store_condition.wait_count >= 1, "shared condition was waited on")

    return StageOutcome(
        "取消",
        pair.preview_engine.call_count,
        pair.settle_engine.call_count,
        [
            "预览计算待定时，结算以完全相同的共享标识合并等待",
            "取消预览后共享 pending 移交，结算算法计算 1 次",
            "结算结果写回结算自有缓存，后续调用直接命中",
            "预览取消未写入自己的缓存，两侧条件变量均按绑定生效",
        ],
    )


def stage_exact_merge():
    store_condition = StageCondition(name="shared-exact")
    pair = PricePair(store_condition=store_condition)
    request = PriceRequest("REQ-MERGE-EXACT")
    lookalike = PriceRequest("REQ-MERGE-EXACT", tariff_version="v2")
    preview_gate = Gate()
    pair.preview_engine.gate = preview_gate

    outcomes: dict[str, Any] = {}

    def preview_owner():
        outcomes["preview"] = pair.preview_entry.call(request)

    def exact_waiter():
        outcomes["exact"] = pair.settle_entry.call(request)

    def lookalike_owner():
        outcomes["lookalike"] = pair.settle_entry.call(lookalike)

    preview_thread = Thread(target=preview_owner, daemon=True, name="exact-owner")
    exact_thread = Thread(target=exact_waiter, daemon=True, name="exact-waiter")
    lookalike_thread = Thread(target=lookalike_owner, daemon=True, name="lookalike")

    preview_thread.start()
    require(preview_gate.started.wait(TIMEOUT), "owner never started")
    exact_thread.start()
    require(store_condition.waiting.wait(TIMEOUT), "exact waiter never waited")

    # A same request id with a different tariff version is a different
    # shared identifier and must not merge onto the pending computation.
    lookalike_thread.start()
    join_thread(lookalike_thread)
    require(pair.settle_engine.call_count == 1, "look-alike key computed independently")
    lookalike_value = outcomes.get("lookalike")
    require(isinstance(lookalike_value, PriceResult), "lookalike result")
    require(lookalike_value.tariff_version == "v2", "lookalike kept its version")

    preview_gate.release()
    join_thread(preview_thread)
    join_thread(exact_thread)

    require(outcomes["preview"].role == "preview", "owner is preview")
    require(
        outcomes["exact"] is outcomes["preview"], "exact key merged to owner result"
    )
    require(
        pair.settle_engine.call_count == 1, "exact waiter borrowed without computing"
    )
    require(store_condition.wait_count >= 1, "shared condition wait counted")

    return StageOutcome(
        "精确合并",
        pair.preview_engine.call_count,
        pair.settle_engine.call_count,
        [
            "完全相同共享标识的等待者合并到在途计算并拿到同一结果",
            "仅 tariff_version 不同的近似标识不合并，独立计算 1 次",
        ],
    )


def stage_invalidate():
    pair = PricePair(preview_maxsize=2, settle_maxsize=8)
    first = PriceRequest("REQ-INV-1")
    second = PriceRequest("REQ-INV-2")
    third = PriceRequest("REQ-INV-3")

    # Preview produces three shared results through its own wrapper;
    # the preview LRU has maxsize 2 and evicts the oldest entry.
    first_preview = pair.preview_entry.call(first)
    pair.preview_entry.call(second)
    pair.preview_entry.call(third)
    require(pair.preview_engine.call_count == 3, "preview initial computations")
    require(len(pair.preview.cache) == 2, "preview maxsize eviction")
    require(pair.preview.cache_key(first) not in pair.preview.cache, "oldest evicted")

    # Settlement builds its own private cache for the same requests via
    # the normal wrapper path, independently of the shared borrows.
    first_settle = pair.settle(first)
    second_settle = pair.settle(second)
    third_settle = pair.settle(third)
    require(pair.settle_engine.call_count == 3, "settle initial computations")
    require(len(pair.settle.cache) == 3, "settle cache holds all entries")
    require(first_settle is not first_preview, "roles compute distinct values")

    # Clearing the preview wrapper's cache (including its maxsize
    # pressure) must not evict or clear settlement's entries.
    pair.preview.cache_clear()
    require(len(pair.preview.cache) == 0, "preview cleared")
    require(len(pair.settle.cache) == 3, "settle survived preview clear")
    require(pair.settle.cache[pair.settle.cache_key(first)] is first_settle, "settle 1")
    require(
        pair.settle.cache[pair.settle.cache_key(second)] is second_settle, "settle 2"
    )
    require(pair.settle.cache[pair.settle.cache_key(third)] is third_settle, "settle 3")
    require(pair.store.get(shared_key(first)) is first_preview, "shared survived clear")

    # Shared invalidation of the second request forces a preview recompute
    # because the preview private cache was cleared as well.
    pair.preview_entry.invalidate(second)
    require(pair.settle_entry.read(second) is MISSING, "shared second invalidated")
    second_preview_new = pair.preview_entry.call(second)
    require(
        pair.preview_engine.call_count == 4, "preview recomputed after invalidation"
    )
    require(second_preview_new is not None, "new preview result")

    # Invalidating one settlement-local entry and recomputing writes the
    # fresh result back into settlement's own cache.
    second_settle_key = pair.settle.cache_key(second)
    del pair.settle.cache[second_settle_key]
    require(second_settle_key not in pair.settle.cache, "settle local invalidated")
    second_settle_new = pair.settle(second)
    require(pair.settle_engine.call_count == 4, "settle recomputed after invalidation")
    require(
        pair.settle.cache[second_settle_key] is second_settle_new, "settle write-back"
    )

    # Clearing the shared space does not touch either private cache.
    pair.store.clear()
    require(len(pair.store) == 0, "shared cleared")
    require(len(pair.settle.cache) == 3, "settle cache survived shared clear")
    require(len(pair.preview.cache) == 1, "preview cache kept its recomputed entry")

    return StageOutcome(
        "失效",
        pair.preview_engine.call_count,
        pair.settle_engine.call_count,
        [
            "预览 maxsize=2 连续插入 3 条触发 LRU 淘汰，结算 3 条不受影响",
            "preview.cache_clear() 只清预览，结算缓存对象与值全部保留",
            "共享标识失效后预览重算 1 次；结算本地失效后重算 1 次并写回",
            "清空共享空间不影响两个私有缓存",
        ],
        recompute_preview=1,
        recompute_settle=1,
    )


class PricingSharedTest(unittest.TestCase):
    def test_borrow_shared_result(self):
        outcome = stage_borrow()
        self.assertEqual(outcome.preview_calls, 1)
        self.assertEqual(outcome.settle_calls, 0)

    def test_miss_and_per_wrapper_condition_merge(self):
        outcome = stage_miss()
        self.assertEqual((outcome.preview_calls, outcome.settle_calls), (2, 2))

    def test_cancel_preview_then_settle_writes_own_cache(self):
        outcome = stage_cancel()
        self.assertEqual((outcome.preview_calls, outcome.settle_calls), (1, 1))

    def test_pending_merge_requires_exact_shared_id(self):
        outcome = stage_exact_merge()
        self.assertEqual((outcome.preview_calls, outcome.settle_calls), (1, 1))

    def test_invalidation_and_cache_isolation(self):
        outcome = stage_invalidate()
        self.assertEqual(outcome.preview_calls, 4)
        self.assertEqual(outcome.settle_calls, 4)
        self.assertEqual(outcome.recompute_preview, 1)
        self.assertEqual(outcome.recompute_settle, 1)


class SharedStoreUnitTest(unittest.TestCase):
    def test_sentinel_repr(self):
        self.assertEqual(repr(MISSING), "MISSING")

    def test_publish_get_contains_len_clear(self):
        store = SharedStore()
        self.assertIsInstance(store.condition, Condition)
        self.assertIs(store.get("missing"), MISSING)
        self.assertEqual(store.get("missing", "default"), "default")

        store.publish(("ns", "k"), "value")
        self.assertEqual(store.get(("ns", "k")), "value")
        self.assertIn(("ns", "k"), store)
        self.assertEqual(len(store), 1)

        store.invalidate(("ns", "k"))
        self.assertIs(store.get(("ns", "k")), MISSING)
        self.assertNotIn(("ns", "k"), store)
        self.assertEqual(len(store), 0)

        store.publish("a", 1)
        store.publish("b", 2)
        store.clear()
        self.assertEqual(len(store), 0)

    def test_entry_key_read_call_invalidate(self):
        calls = []

        def wrapper(request):
            calls.append(request)
            return f"result-{request}"

        def key(request, /):
            return ("shared", request)

        entry = SharedEntry(SharedStore(), wrapper, key)
        self.assertEqual(entry.shared_key("req-1"), ("shared", "req-1"))
        self.assertIs(entry.read("req-1"), MISSING)

        self.assertEqual(entry.call("req-1"), "result-req-1")
        self.assertEqual(calls, ["req-1"])
        # the completed shared result is borrowed without another call
        self.assertEqual(entry.call("req-1"), "result-req-1")
        self.assertEqual(calls, ["req-1"])

        entry.invalidate("req-1")
        self.assertIs(entry.read("req-1"), MISSING)
        self.assertEqual(entry.call("req-1"), "result-req-1")
        self.assertEqual(len(calls), 2)

    def test_failed_owner_releases_pending_without_publish(self):
        store = SharedStore()
        entered = Event()
        release = Event()

        def compute():
            entered.set()
            release.wait(TIMEOUT)
            raise RuntimeError("boom")

        errors = []
        worker = Thread(
            target=lambda: self._run_failing(store, compute, errors), daemon=True
        )
        worker.start()
        self.assertTrue(entered.wait(TIMEOUT))

        # Invalidation drops the owner's pending coordination while the
        # computation is still running.
        store.invalidate("pending-key")
        release.set()
        join_thread(worker)

        self.assertEqual(len(errors), 1)
        self.assertIsInstance(errors[0], RuntimeError)
        # a later caller owns the key and computes successfully
        self.assertEqual(store.run("pending-key", lambda: "recovered"), "recovered")

    @staticmethod
    def _run_failing(store, compute, errors):
        try:
            store.run("pending-key", compute)
        except BaseException as exc:  # noqa: BLE001 - captured for assertion
            errors.append(exc)


def main():
    outcomes = [
        stage_borrow(),
        stage_miss(),
        stage_cancel(),
        stage_exact_merge(),
        stage_invalidate(),
    ]
    print("=" * 78)
    print("电价算法 预览/结算双 cached 包装器：共享借用分阶段计算次数")
    print("=" * 78)
    for outcome in outcomes:
        print(
            f"\n[{outcome.name}] 预览算法计算 {outcome.preview_calls} 次，"
            f"结算算法计算 {outcome.settle_calls} 次"
        )
        if outcome.recompute_preview or outcome.recompute_settle:
            print(
                f"  失效后重算：预览 {outcome.recompute_preview} 次，"
                f"结算 {outcome.recompute_settle} 次"
            )
        for fact in outcome.facts:
            print(f"  - {fact}")
    print("\n全部阶段校验通过。")


if __name__ == "__main__":
    main()
