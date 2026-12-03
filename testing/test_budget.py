import pytest

from pluggy import HookCallBudget
from pluggy import HookimplMarker
from pluggy import HookspecMarker
from pluggy import PluginManager
from pluggy import SkipReason


hookspec = HookspecMarker("example")
hookimpl = HookimplMarker("example")


class Spec:
    @hookspec
    def compute(self, x):
        pass

    @hookspec(firstresult=True)
    def pick(self, x):
        pass


@pytest.fixture
def pm():
    pm = PluginManager("example")
    pm.add_hookspecs(Spec)
    return pm


def reasons(budget):
    return {
        record.hookimpl.plugin_name: record.skip_reason for record in budget.records
    }


def test_budget_basics():
    budget = HookCallBudget(3)
    assert budget.limit == 3
    assert budget.spent == 0
    assert budget.remaining == 3
    assert not budget.exhausted
    assert budget.affords(3)
    assert not budget.affords(3.5)
    assert budget.records == []
    assert repr(budget) == "<HookCallBudget limit=3 spent=0.0>"

    with pytest.raises(ValueError, match="non-negative"):
        HookCallBudget(-1)


def test_skippable_impl_skipped_when_unaffordable(pm):
    class P1:
        @hookimpl(trylast=True)
        def compute(self, x):
            return x + 1

    class P2:
        @hookimpl(tryfirst=True, skippable=True, cost=5)
        def compute(self, x):
            return x + 2  # pragma: no cover

    pm.register(P1(), name="P1")
    pm.register(P2(), name="P2")

    budget = HookCallBudget(2)
    res = pm.hook.compute.call_with_budget(budget, x=10)
    assert res == [11]
    assert budget.spent == 1
    record_p2, record_p1 = budget.records
    assert record_p1.executed
    assert record_p1.cost_charged == 1.0
    assert not record_p2.executed
    assert record_p2.skip_reason is SkipReason.BUDGET_EXHAUSTED
    assert record_p2.cost_charged == 0.0


def test_mandatory_impl_always_runs_even_over_budget(pm):
    class P1:
        @hookimpl(trylast=True, cost=10)
        def compute(self, x):
            return x + 1

    class P2:
        @hookimpl(tryfirst=True, skippable=True, cost=2)
        def compute(self, x):
            return x + 2  # pragma: no cover

    pm.register(P1(), name="P1")
    pm.register(P2(), name="P2")

    budget = HookCallBudget(1)
    res = pm.hook.compute.call_with_budget(budget, x=10)
    # P2 is considered first and does not fit; P1 is mandatory and runs
    # even though its cost pushes spent past the limit.
    assert res == [11]
    assert budget.spent == 10
    assert budget.remaining == -9
    assert budget.exhausted
    assert reasons(budget) == {
        "P2": SkipReason.BUDGET_EXHAUSTED,
        "P1": None,
    }


def test_exact_fit_takes_last_budget(pm):
    class P1:
        @hookimpl(tryfirst=True, skippable=True, cost=2)
        def compute(self, x):
            return x + 1

    class P2:
        @hookimpl(trylast=True, skippable=True, cost=1)
        def compute(self, x):
            return x + 2  # pragma: no cover

    pm.register(P1(), name="P1")
    pm.register(P2(), name="P2")

    budget = HookCallBudget(2)
    res = pm.hook.compute.call_with_budget(budget, x=10)
    assert res == [11]
    assert budget.remaining == 0
    assert budget.exhausted
    assert reasons(budget) == {
        "P1": None,
        "P2": SkipReason.BUDGET_EXHAUSTED,
    }


def test_zero_cost_skippable_runs_when_exhausted(pm):
    class P1:
        @hookimpl(skippable=True, cost=0)
        def compute(self, x):
            return x + 1

    pm.register(P1(), name="P1")
    budget = HookCallBudget(0)
    res = pm.hook.compute.call_with_budget(budget, x=10)
    assert res == [11]
    assert budget.exhausted


def test_firstresult_skip_reason_distinguished_from_budget(pm):
    """An implementation takes the last of the budget *and* produces the
    result: the host must see that the next implementation did not run
    because the firstresult call was complete, not for lack of budget."""

    class P1:
        @hookimpl(tryfirst=True, cost=2)
        def pick(self, x):
            return x + 1

    class P2:
        @hookimpl(trylast=True, skippable=True, cost=1)
        def pick(self, x):
            return x + 2  # pragma: no cover

    pm.register(P1(), name="P1")
    pm.register(P2(), name="P2")

    budget = HookCallBudget(2)
    res = pm.hook.pick.call_with_budget(budget, x=10)
    assert res == 11
    assert budget.remaining == 0
    assert reasons(budget) == {
        "P1": None,
        "P2": SkipReason.FIRSTRESULT,
    }


def test_firstresult_not_reached_budget_skip(pm):
    """Contrast: no result produced, budget spent -- the remaining
    implementation is skipped because of the budget."""

    class P1:
        @hookimpl(tryfirst=True, cost=2)
        def pick(self, x):
            return None

    class P2:
        @hookimpl(trylast=True, skippable=True, cost=1)
        def pick(self, x):
            return x + 2  # pragma: no cover

    pm.register(P1(), name="P1")
    pm.register(P2(), name="P2")

    budget = HookCallBudget(2)
    res = pm.hook.pick.call_with_budget(budget, x=10)
    assert res is None
    assert reasons(budget) == {
        "P1": None,
        "P2": SkipReason.BUDGET_EXHAUSTED,
    }


def test_wrapper_charged_once_at_setup(pm):
    teardowns = []

    class P1:
        @hookimpl(wrapper=True, cost=2)
        def compute(self, x):
            res = yield
            teardowns.append("P1")
            return res

    class P2:
        @hookimpl
        def compute(self, x):
            return x + 1

    pm.register(P1(), name="P1")
    pm.register(P2(), name="P2")

    budget = HookCallBudget(3)
    res = pm.hook.compute.call_with_budget(budget, x=10)
    assert res == [11]
    assert teardowns == ["P1"]
    # The wrapper is considered (and charged) before the regular impl,
    # once for both its setup and teardown phases.
    assert [(r.hookimpl.plugin_name, r.cost_charged) for r in budget.records] == [
        ("P1", 2),
        ("P2", 1.0),
    ]
    assert budget.spent == 3


def test_skippable_wrapper_skipped_entirely(pm):
    setups = []

    class P1:
        @hookimpl(wrapper=True, skippable=True, cost=5)
        def compute(self, x):
            setups.append("P1")  # pragma: no cover
            res = yield
            return res

    class P2:
        @hookimpl
        def compute(self, x):
            return x + 1

    pm.register(P1(), name="P1")
    pm.register(P2(), name="P2")

    budget = HookCallBudget(1)
    res = pm.hook.compute.call_with_budget(budget, x=10)
    assert res == [11]
    assert setups == []
    assert reasons(budget) == {
        "P1": SkipReason.BUDGET_EXHAUSTED,
        "P2": None,
    }


def test_old_style_hookwrapper_charged(pm):
    class P1:
        @hookimpl(hookwrapper=True, cost=2)
        def compute(self, x):
            outcome = yield
            outcome.force_result([r * 2 for r in outcome.get_result()])

    class P2:
        @hookimpl
        def compute(self, x):
            return x + 1

    pm.register(P1(), name="P1")
    pm.register(P2(), name="P2")

    budget = HookCallBudget(5)
    res = pm.hook.compute.call_with_budget(budget, x=10)
    assert res == [22]
    assert budget.spent == 3
    assert all(record.executed for record in budget.records)


def test_nested_calls_account_to_their_own_budget(pm):
    inner_budgets = []

    class Spec2:
        @hookspec
        def inner(self):
            pass

    pm.add_hookspecs(Spec2)

    class P1:
        @hookimpl(cost=3)
        def compute(self, x):
            budget = HookCallBudget(10)
            inner_budgets.append(budget)
            pm.hook.inner.call_with_budget(budget)
            return x + 1

    class P2:
        @hookimpl(cost=4)
        def inner(self):
            return 1

    pm.register(P1(), name="P1")
    pm.register(P2(), name="P2")

    outer_budget = HookCallBudget(10)
    res = pm.hook.compute.call_with_budget(outer_budget, x=10)
    assert res == [11]
    # The outer budget only sees the outer impl: nested calls are not
    # charged to it implicitly.
    assert outer_budget.spent == 3
    assert [r.hookimpl.plugin_name for r in outer_budget.records] == ["P1"]
    (inner_budget,) = inner_budgets
    assert inner_budget.spent == 4
    assert [r.hookimpl.plugin_name for r in inner_budget.records] == ["P2"]


def test_nested_calls_may_share_one_budget(pm):
    class Spec2:
        @hookspec
        def inner(self):
            pass

    pm.add_hookspecs(Spec2)
    shared = HookCallBudget(10)

    class P1:
        @hookimpl(cost=3)
        def compute(self, x):
            pm.hook.inner.call_with_budget(shared)
            return x + 1

    class P2:
        @hookimpl(cost=4)
        def inner(self):
            return 1

    pm.register(P1(), name="P1")
    pm.register(P2(), name="P2")

    pm.hook.compute.call_with_budget(shared, x=10)
    # Passing the same budget object down accounts both calls together.
    assert shared.spent == 7
    assert [r.hookimpl.plugin_name for r in shared.records] == ["P1", "P2"]


def test_exception_still_charges_and_propagates(pm):
    class P1:
        @hookimpl(cost=2)
        def compute(self, x):
            raise ValueError("boom")

    pm.register(P1(), name="P1")
    budget = HookCallBudget(5)
    with pytest.raises(ValueError, match="boom"):
        pm.hook.compute.call_with_budget(budget, x=10)
    # Charges are estimates and are not refunded on failure.
    assert budget.spent == 2
    (record,) = budget.records
    assert record.executed


def test_missing_argument_not_charged(pm):
    from pluggy import HookCallError

    class P1:
        @hookimpl
        def compute(self, x):
            return x  # pragma: no cover

    pm.register(P1(), name="P1")
    budget = HookCallBudget(5)
    with pytest.warns(UserWarning, match="cannot be found in this hook call"):
        with pytest.raises(HookCallError):
            pm.hook.compute.call_with_budget(budget)
    assert budget.records == []


def test_defaults_and_negative_cost_validation(pm):
    class P1:
        @hookimpl
        def compute(self, x):
            return x

    pm.register(P1(), name="P1")
    (impl,) = pm.hook.compute.get_hookimpls()
    assert impl.cost == 1.0
    assert impl.skippable is False

    class P2:
        @hookimpl(cost=-1)
        def compute(self, x):
            return x  # pragma: no cover

    with pytest.raises(ValueError, match="non-negative"):
        pm.register(P2(), name="P2")


def test_call_with_budget_works_with_monitoring(pm):
    calls = []
    pm.add_hookcall_monitoring(
        before=lambda *args: calls.append("before"),
        after=lambda *args: calls.append("after"),
    )

    class P1:
        @hookimpl(skippable=True, cost=5)
        def compute(self, x):
            return x  # pragma: no cover

    pm.register(P1(), name="P1")
    budget = HookCallBudget(1)
    assert pm.hook.compute.call_with_budget(budget, x=10) == []
    assert calls == ["before", "after"]
    assert reasons(budget) == {"P1": SkipReason.BUDGET_EXHAUSTED}


def test_plain_call_ignores_budget_machinery(pm):
    class P1:
        @hookimpl(skippable=True, cost=100)
        def compute(self, x):
            return x + 1

    pm.register(P1(), name="P1")
    # A regular call runs everything, skippable or not.
    assert pm.hook.compute(x=10) == [11]
