"""Read budget propagation for cache-region batch probes.

The scenario mirrors a terminology import that normally issues ten cache
backend reads: a grouping proxy splits the thirty term keys into groups of
three (ten groups), while a monitor proxy counts the multi-read calls that
actually reach the in-memory backend.  A read budget caps the probe part
way through the groups; the remaining keys must be handed back and the
hits already produced must be preserved.  The monitor count has to equal
the number of underlying reads that truly traversed the proxy chain.
"""

from __future__ import annotations

import pytest

from dogpile.cache import BatchReadResult
from dogpile.cache import make_region
from dogpile.cache import ReadBudget
from dogpile.cache.api import NO_VALUE
from dogpile.cache.budget import current_read_budget
from dogpile.cache.budget import ReadBudgetExhausted
from dogpile.cache.proxy import ProxyBackend

TERM_KEYS = [f"term:{index:02d}" for index in range(30)]
GROUP_SIZE = 3
TOTAL_GROUPS = len(TERM_KEYS) // GROUP_SIZE


class GroupSplitProxy(ProxyBackend):
    """Split a batch into fixed-size groups and enforce the read budget."""

    def __init__(self, group_size: int = GROUP_SIZE) -> None:
        super().__init__()
        self.group_size = group_size

    def get_multi(self, keys, read_budget=None):
        keys = list(keys)
        results = []
        for start in range(0, len(keys), self.group_size):
            group = keys[start : start + self.group_size]
            if read_budget is not None and not read_budget.try_charge():
                read_budget.hand_back(keys[start:])
                results.extend([NO_VALUE] * (len(keys) - len(results)))
                break
            results.extend(
                self.proxied.get_multi(group, read_budget=read_budget)
            )
        return results


class ReadMonitorProxy(ProxyBackend):
    """Count every multi-read that actually passes through this proxy."""

    def __init__(self) -> None:
        super().__init__()
        self.read_count = 0
        self.group_sizes: list[int] = []

    def get_multi(self, keys, read_budget=None):
        keys = list(keys)
        self.read_count += 1
        self.group_sizes.append(len(keys))
        return self.proxied.get_multi(keys)


class ContextObservingProxy(ProxyBackend):
    """Legacy-signature proxy that observes the budget via context var."""

    def __init__(self) -> None:
        super().__init__()
        self.observed_budget = None

    def get_multi(self, keys):
        self.observed_budget = current_read_budget()
        return self.proxied.get_multi(keys)


class ReadBudgetTest:
    def test_limits_counters_and_exhaustion(self) -> None:
        budget = ReadBudget(3)
        assert budget.limit == 3
        assert budget.remaining == 3
        assert budget.exhausted is False

        assert budget.try_charge() is True
        assert budget.used == 1
        assert budget.remaining == 2

        assert budget.try_charge(2) is True
        assert budget.used == 3
        assert budget.remaining == 0
        assert budget.exhausted is True

        assert budget.try_charge() is False
        assert budget.used == 3

    def test_unlimited_budget(self) -> None:
        budget = ReadBudget()
        assert budget.limit is None
        assert budget.remaining is None
        assert budget.exhausted is False
        for _ in range(100):
            assert budget.try_charge()
        assert budget.used == 100

    def test_charge_raises_when_exhausted(self) -> None:
        budget = ReadBudget(1)
        budget.charge()
        with pytest.raises(ReadBudgetExhausted):
            budget.charge()

    def test_hand_back_and_reset(self) -> None:
        budget = ReadBudget(1)
        budget.hand_back(["term:12", "term:13"])
        assert budget.remaining_keys == ["term:12", "term:13"]
        budget.reset()
        assert budget.used == 0
        assert budget.remaining_keys == []

    def test_constructor_and_counter_aliases(self) -> None:
        assert ReadBudget(max_reads=5).limit == 5
        assert ReadBudget(read_limit=7).limit == 7

        budget = ReadBudget(2)
        budget.used = 2
        assert budget.read_count == 2
        assert budget.consumed == 2
        assert budget.count == 2
        assert budget.max_reads == 2
        assert budget.read_limit == 2

    def test_invalid_limit_rejected(self) -> None:
        with pytest.raises(ValueError):
            ReadBudget(-1)


class BudgetedBatchProbeTest:
    def _region(self):
        monitor = ReadMonitorProxy()
        splitter = GroupSplitProxy(group_size=GROUP_SIZE)
        region = make_region()
        # First entry is outermost: region -> splitter -> monitor -> memory.
        region.configure("dogpile.cache.memory", wrap=[splitter, monitor])
        return region, splitter, monitor

    def test_two_layer_proxy_midway_budget_exhaustion(self) -> None:
        region, _splitter, monitor = self._region()
        region.set_multi(
            {
                key: f"translation-{index}"
                for index, key in enumerate(TERM_KEYS[:12])
            }
        )
        # A hit sitting in a group that the budget never reaches.
        region.set(TERM_KEYS[20], "translation-20-hidden")

        budget = ReadBudget(4, name="terminology-import")
        result = region.get_multi(TERM_KEYS, read_budget=budget)

        assert isinstance(result, BatchReadResult)
        assert len(result) == len(TERM_KEYS)
        assert result.requested_keys == TERM_KEYS

        # Four groups were charged and four group reads reached the monitor.
        assert budget.used == 4
        assert budget.read_count == 4
        assert budget.exhausted is True
        assert budget.remaining == 0
        assert monitor.read_count == budget.used == 4
        assert monitor.group_sizes == [GROUP_SIZE] * 4

        # The remaining six groups (eighteen keys) are handed back.
        expected_remaining = TERM_KEYS[4 * GROUP_SIZE :]
        assert len(expected_remaining) == 18
        assert budget.remaining_keys == expected_remaining
        assert result.remaining_keys == expected_remaining
        assert result.probed_keys == TERM_KEYS[: 4 * GROUP_SIZE]

        # Hits from the completed groups are preserved, in key order.
        assert result[:12] == [f"translation-{index}" for index in range(12)]
        assert all(value is NO_VALUE for value in result[12:])
        assert result.hits == {
            key: f"translation-{index}"
            for index, key in enumerate(TERM_KEYS[:12])
        }

        # The seeded value behind the exhausted boundary is not produced.
        assert result[20] is NO_VALUE
        assert TERM_KEYS[20] not in result.hits

        # The monitor count is exactly the number of true underlying reads.
        assert monitor.read_count == 4

    def test_full_ten_group_import_uses_entire_budget(self) -> None:
        region, _splitter, monitor = self._region()
        region.set_multi(
            {
                key: f"translation-{index}"
                for index, key in enumerate(TERM_KEYS)
            }
        )

        budget = ReadBudget(TOTAL_GROUPS)
        result = region.get_multi_budgeted(TERM_KEYS, budget)

        assert isinstance(result, BatchReadResult)
        assert budget.used == TOTAL_GROUPS == 10
        assert monitor.read_count == TOTAL_GROUPS
        assert monitor.group_sizes == [GROUP_SIZE] * TOTAL_GROUPS
        assert budget.remaining_keys == []
        assert result.remaining_keys == []
        assert len(result.hits) == len(TERM_KEYS)
        assert result[0] == "translation-0"
        assert result[-1] == "translation-29"

    def test_zero_budget_performs_no_reads_and_returns_all_keys(self) -> None:
        region, _splitter, monitor = self._region()
        region.set_multi({key: key.upper() for key in TERM_KEYS})

        budget = ReadBudget(0)
        result = region.get_multi(TERM_KEYS, read_budget=budget)

        assert budget.used == 0
        assert monitor.read_count == 0
        assert budget.remaining_keys == TERM_KEYS
        assert result.remaining_keys == TERM_KEYS
        assert all(value is NO_VALUE for value in result)
        assert result.hits == {}

    def test_without_budget_returns_plain_list(self) -> None:
        region, _splitter, monitor = self._region()
        region.set_multi(
            {key: f"v-{index}" for index, key in enumerate(TERM_KEYS[:6])}
        )

        result = region.get_multi(TERM_KEYS[:6])

        assert type(result) is list
        assert not isinstance(result, BatchReadResult)
        assert result == [f"v-{index}" for index in range(6)]
        assert monitor.read_count == 2

    def test_context_budget_reaches_legacy_signature_proxy(self) -> None:
        observer = ContextObservingProxy()
        region = make_region()
        region.configure("dogpile.cache.memory", wrap=[observer])
        region.set_multi({"alpha": 1, "beta": 2})

        budget = ReadBudget(5)
        result = region.get_multi(["alpha", "beta"], read_budget=budget)

        assert observer.observed_budget is budget
        assert result == [1, 2]
        assert isinstance(result, BatchReadResult)
        assert result.remaining_keys == []

    def test_remaining_keys_mapped_back_through_key_mangler(self) -> None:
        monitor = ReadMonitorProxy()
        region = make_region(key_mangler=lambda key: f"mangled:{key}")
        region.configure(
            "dogpile.cache.memory",
            wrap=[GroupSplitProxy(group_size=2), monitor],
        )
        region.set_multi({key: key for key in ["a", "b", "c", "d", "e"]})

        budget = ReadBudget(2)
        result = region.get_multi(
            ["a", "b", "c", "d", "e"], read_budget=budget
        )

        assert budget.used == 2
        assert monitor.read_count == 2
        assert budget.remaining_keys == ["mangled:e"]
        assert result.remaining_keys == ["e"]
        assert result.probed_keys == ["a", "b", "c", "d"]
        assert result[:4] == ["a", "b", "c", "d"]
        assert result[4] is NO_VALUE

    def test_batch_result_dict_helpers(self) -> None:
        budget = ReadBudget(1)
        result = region_get_result(budget)
        assert result.as_dict() == {"a": 1, "b": NO_VALUE}
        assert result.hit_items() == [("a", 1)]


def region_get_result(budget):
    region = make_region()
    region.configure("dogpile.cache.memory")
    region.set("a", 1)
    return region.get_multi(["a", "b"], read_budget=budget)
