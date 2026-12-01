from __future__ import annotations

import asyncio
from collections.abc import Generator
from dataclasses import dataclass

import pytest

from pluggy import HookimplMarker
from pluggy import HookspecMarker
from pluggy import HookView
from pluggy import PluginManager
from pluggy import PluginValidationError


PROJECT = "context_view_test"
OLD_NAME = "old-diagnostic"
NEW_NAME = "new-diagnostic"
ALT_NAME = "alternative-diagnostic"
FIRST_OLD_NAME = "first-old"
FIRST_NEW_NAME = "FirstResultNew"

hookspec = HookspecMarker(PROJECT)
hookimpl = HookimplMarker(PROJECT)


class DiagnosticSpec:
    @hookspec
    def diagnose(self, request_id: str) -> list[str]:
        return []

    @hookspec(firstresult=True)
    def first_diagnose(self, request_id: str) -> str | None:
        return None


class Recorder:
    def __init__(self) -> None:
        self.events: list[tuple[str, str]] = []

    def record(self, request_id: str, phase: str) -> None:
        self.events.append((request_id, phase))

    def phases(self, request_id: str) -> list[str]:
        return [
            phase
            for event_request_id, phase in self.events
            if event_request_id == request_id
        ]


class OldDiagnostic:
    def __init__(self, recorder: Recorder) -> None:
        self.recorder = recorder

    @hookimpl(specname="diagnose", tryfirst=True)
    def old_tryfirst(self, request_id: str) -> str:
        self.recorder.record(request_id, "old:tryfirst")
        return "old-tryfirst"

    @hookimpl(specname="diagnose", trylast=True)
    def old_trylast(self, request_id: str) -> str:
        self.recorder.record(request_id, "old:trylast")
        return "old-trylast"

    @hookimpl(specname="diagnose", wrapper=True)
    def old_wrapper(self, request_id: str) -> Generator[None, list[str], list[str]]:
        self.recorder.record(request_id, "old:wrapper-enter")
        result = yield
        self.recorder.record(request_id, "old:wrapper-exit")
        return result


class NewTrialDiagnostic:
    def __init__(self, recorder: Recorder) -> None:
        self.recorder = recorder

    @hookimpl(specname="diagnose", tryfirst=True)
    def new_tryfirst(self, request_id: str) -> str:
        self.recorder.record(request_id, "new:tryfirst")
        return "new-tryfirst"

    @hookimpl(specname="diagnose", wrapper=True)
    def new_wrapper(self, request_id: str) -> Generator[None, list[str], list[str]]:
        self.recorder.record(request_id, "new:wrapper-enter")
        result = yield
        self.recorder.record(request_id, "new:wrapper-exit")
        return result


class AlternativeDiagnostic:
    def __init__(self, recorder: Recorder) -> None:
        self.recorder = recorder

    @hookimpl(specname="diagnose", tryfirst=True)
    def alternative_tryfirst(self, request_id: str) -> str:
        self.recorder.record(request_id, "alternative:tryfirst")
        return "alternative-tryfirst"

    @hookimpl(specname="diagnose", wrapper=True)
    def alternative_wrapper(
        self, request_id: str
    ) -> Generator[None, list[str], list[str]]:
        self.recorder.record(request_id, "alternative:wrapper-enter")
        result = yield
        self.recorder.record(request_id, "alternative:wrapper-exit")
        return result


class FirstResultOld:
    def __init__(self, recorder: Recorder) -> None:
        self.recorder = recorder

    @hookimpl(specname="first_diagnose", tryfirst=True)
    def first_old_tryfirst(self, request_id: str) -> str:
        self.recorder.record(request_id, "first-old:tryfirst")
        return "old-first"

    @hookimpl(specname="first_diagnose")
    def first_old_second(self, request_id: str) -> str:
        self.recorder.record(request_id, "first-old:second")
        return "old-second"


class FirstResultNew:
    def __init__(self, recorder: Recorder) -> None:
        self.recorder = recorder

    @hookimpl(specname="first_diagnose", tryfirst=True)
    def first_new_tryfirst(self, request_id: str) -> str:
        self.recorder.record(request_id, "first-new:tryfirst")
        return "new-first"

    @hookimpl(specname="first_diagnose")
    def first_new_second(self, request_id: str) -> str:
        self.recorder.record(request_id, "first-new:second")
        return "new-second"


class InvalidArgumentPlugin:
    @hookimpl(specname="diagnose")
    def invalid_implementation(self, unknown_argument: str) -> None:
        pass


class InvalidWrapperPlugin:
    @hookimpl(specname="diagnose", wrapper=True)
    def invalid_wrapper(self, request_id: str) -> None:
        return None


@dataclass
class Setup:
    manager: PluginManager
    recorder: Recorder
    old_diagnostic: OldDiagnostic
    new_diagnostic: NewTrialDiagnostic
    first_old: FirstResultOld
    first_new: FirstResultNew


@pytest.fixture
def setup() -> Setup:
    recorder = Recorder()
    manager = PluginManager(PROJECT)
    manager.add_hookspecs(DiagnosticSpec)

    old_diagnostic = OldDiagnostic(recorder)
    new_diagnostic = NewTrialDiagnostic(recorder)
    first_old = FirstResultOld(recorder)
    first_new = FirstResultNew(recorder)

    manager.register(old_diagnostic, name=OLD_NAME)
    manager.register(first_old, name=FIRST_OLD_NAME)

    return Setup(
        manager=manager,
        recorder=recorder,
        old_diagnostic=old_diagnostic,
        new_diagnostic=new_diagnostic,
        first_old=first_old,
        first_new=first_new,
    )


def test_hook_view_hides_named_plugin_and_merges_checked_impl(
    setup: Setup,
) -> None:
    manager = setup.manager
    recorder = setup.recorder

    assert manager.hook.diagnose(request_id="outside") == [
        "old-tryfirst",
        "old-trylast",
    ]
    assert recorder.phases("outside") == [
        "old:wrapper-enter",
        "old:tryfirst",
        "old:trylast",
        "old:wrapper-exit",
    ]
    recorder.events.clear()

    view = manager.hook_view(
        hide_plugins=[OLD_NAME],
        add_plugins={NEW_NAME: setup.new_diagnostic},
    )
    assert isinstance(view, HookView)

    with view:
        assert manager._hook_view_stack.get() == (view,)
        assert manager.hook.diagnose(request_id="trial") == ["new-tryfirst"]
        assert recorder.phases("trial") == [
            "new:wrapper-enter",
            "new:tryfirst",
            "new:wrapper-exit",
        ]

        effective = view.get_hookimpls("diagnose")
        assert [impl.function.__name__ for impl in effective] == [
            "new_tryfirst",
            "new_wrapper",
        ]
        assert [impl.plugin_name for impl in effective] == [NEW_NAME, NEW_NAME]
        assert all(impl.plugin is setup.new_diagnostic for impl in effective)

    assert manager._hook_view_stack.get() == ()
    assert manager.hook.diagnose(request_id="restored") == [
        "old-tryfirst",
        "old-trylast",
    ]
    assert recorder.phases("restored") == [
        "old:wrapper-enter",
        "old:tryfirst",
        "old:trylast",
        "old:wrapper-exit",
    ]

    assert manager.get_plugin(OLD_NAME) is setup.old_diagnostic
    assert manager.get_plugin(NEW_NAME) is None
    assert manager.list_name_plugin() == [
        (OLD_NAME, setup.old_diagnostic),
        (FIRST_OLD_NAME, setup.first_old),
    ]
    formal_impls = manager.hook.diagnose.get_hookimpls()
    assert [impl.plugin_name for impl in formal_impls] == [OLD_NAME] * 3
    assert all(impl.plugin is setup.old_diagnostic for impl in formal_impls)


def test_context_alias_and_hook_name_filter(setup: Setup) -> None:
    manager = setup.manager
    recorder = setup.recorder

    with manager.context(
        hide_plugins=OLD_NAME,
        add_plugins=setup.new_diagnostic,
        hooks="diagnose",
    ):
        assert manager.hook.diagnose(request_id="filtered") == ["new-tryfirst"]
        assert recorder.phases("filtered") == [
            "new:wrapper-enter",
            "new:tryfirst",
            "new:wrapper-exit",
        ]

        assert manager.hook.first_diagnose(request_id="filtered-first") == ("old-first")
        assert recorder.phases("filtered-first") == ["first-old:tryfirst"]

    assert manager.hook.diagnose(request_id="alias-restored") == [
        "old-tryfirst",
        "old-trylast",
    ]


def test_asyncio_tasks_get_different_context_local_orders(setup: Setup) -> None:
    manager = setup.manager
    recorder = setup.recorder

    async def run_scenario() -> tuple[list[str], list[str]]:
        barrier = asyncio.Barrier(2)

        async def run_baseline() -> list[str]:
            await barrier.wait()
            return manager.hook.diagnose(request_id="async-baseline")

        async def run_trial() -> list[str]:
            with manager.hook_view(
                hide_plugins=OLD_NAME,
                add_plugins={NEW_NAME: setup.new_diagnostic},
            ):
                await barrier.wait()
                return manager.hook.diagnose(request_id="async-trial")

        baseline_task = asyncio.create_task(run_baseline())
        trial_task = asyncio.create_task(run_trial())
        return await asyncio.gather(baseline_task, trial_task)

    baseline_result, trial_result = asyncio.run(run_scenario())

    assert baseline_result == ["old-tryfirst", "old-trylast"]
    assert trial_result == ["new-tryfirst"]
    assert recorder.phases("async-baseline") == [
        "old:wrapper-enter",
        "old:tryfirst",
        "old:trylast",
        "old:wrapper-exit",
    ]
    assert recorder.phases("async-trial") == [
        "new:wrapper-enter",
        "new:tryfirst",
        "new:wrapper-exit",
    ]
    assert manager._hook_view_stack.get() == ()

    assert manager.hook.diagnose(request_id="async-after") == [
        "old-tryfirst",
        "old-trylast",
    ]
    assert recorder.phases("async-after") == [
        "old:wrapper-enter",
        "old:tryfirst",
        "old:trylast",
        "old:wrapper-exit",
    ]


def test_nested_views_restore_each_layer(setup: Setup) -> None:
    manager = setup.manager
    recorder = setup.recorder
    alternative = AlternativeDiagnostic(recorder)

    with manager.hook_view(
        hide_plugins=[OLD_NAME],
        add_plugins={NEW_NAME: setup.new_diagnostic},
    ) as outer:
        assert manager.hook.diagnose(request_id="outer") == ["new-tryfirst"]
        assert recorder.phases("outer") == [
            "new:wrapper-enter",
            "new:tryfirst",
            "new:wrapper-exit",
        ]

        with manager.hook_view(
            hide_plugins=[NEW_NAME],
            add_plugins={ALT_NAME: alternative},
        ) as inner:
            assert manager.hook.diagnose(request_id="inner") == ["alternative-tryfirst"]
            assert recorder.phases("inner") == [
                "alternative:wrapper-enter",
                "alternative:tryfirst",
                "alternative:wrapper-exit",
            ]
            assert [
                impl.function.__name__ for impl in inner.get_hookimpls("diagnose")
            ] == ["alternative_tryfirst", "alternative_wrapper"]
            assert [impl.plugin_name for impl in inner.get_hookimpls("diagnose")] == [
                ALT_NAME,
                ALT_NAME,
            ]

        assert manager._hook_view_stack.get() == (outer,)
        assert manager.hook.diagnose(request_id="outer-again") == ["new-tryfirst"]
        assert recorder.phases("outer-again") == [
            "new:wrapper-enter",
            "new:tryfirst",
            "new:wrapper-exit",
        ]

    assert manager._hook_view_stack.get() == ()
    assert manager.hook.diagnose(request_id="original-again") == [
        "old-tryfirst",
        "old-trylast",
    ]
    assert manager.get_plugin(ALT_NAME) is None
    assert manager.get_plugin(NEW_NAME) is None


def test_firstresult_still_stops_after_first_result(setup: Setup) -> None:
    manager = setup.manager
    recorder = setup.recorder

    assert manager.hook.first_diagnose(request_id="first-outside") == "old-first"
    assert recorder.phases("first-outside") == ["first-old:tryfirst"]

    with manager.hook_view(
        hide_plugins=[FIRST_OLD_NAME],
        add_plugins={FIRST_NEW_NAME: setup.first_new},
    ):
        assert manager.hook.first_diagnose(request_id="first-trial") == "new-first"
        assert recorder.phases("first-trial") == ["first-new:tryfirst"]

    assert manager.hook.first_diagnose(request_id="first-restored") == "old-first"
    assert recorder.phases("first-restored") == ["first-old:tryfirst"]


def test_view_is_local_to_manager(setup: Setup) -> None:
    manager = setup.manager
    recorder = setup.recorder
    other_manager = PluginManager(PROJECT)
    other_manager.add_hookspecs(DiagnosticSpec)
    other_old = OldDiagnostic(recorder)
    other_manager.register(other_old, name=OLD_NAME)

    with manager.hook_view(
        hide_plugins=[OLD_NAME],
        add_plugins=[setup.new_diagnostic],
    ):
        assert manager.hook.diagnose(request_id="manager-one") == ["new-tryfirst"]
        assert other_manager.hook.diagnose(request_id="manager-two") == [
            "old-tryfirst",
            "old-trylast",
        ]

    assert other_manager.get_plugin(OLD_NAME) is other_old
    assert manager.get_plugin(OLD_NAME) is setup.old_diagnostic


def test_view_restores_after_exception(setup: Setup) -> None:
    manager = setup.manager

    with pytest.raises(RuntimeError, match="request failed"):
        with manager.hook_view(
            hide_plugins=[OLD_NAME],
            add_plugins=[setup.new_diagnostic],
        ):
            raise RuntimeError("request failed")

    assert manager._hook_view_stack.get() == ()
    assert manager.hook.diagnose(request_id="after-error") == [
        "old-tryfirst",
        "old-trylast",
    ]


def test_invalid_added_plugin_is_rejected() -> None:
    manager = PluginManager(PROJECT)
    manager.add_hookspecs(DiagnosticSpec)

    with pytest.raises(PluginValidationError):
        manager.hook_view(add_plugins=[InvalidArgumentPlugin()])

    assert manager._hook_view_stack.get() == ()
    assert manager.list_name_plugin() == []
    assert manager.hook.diagnose.get_hookimpls() == []


def test_invalid_added_wrapper_is_rejected() -> None:
    manager = PluginManager(PROJECT)
    manager.add_hookspecs(DiagnosticSpec)

    with pytest.raises(PluginValidationError):
        manager.hook_view(add_plugins=[InvalidWrapperPlugin()])

    assert manager._hook_view_stack.get() == ()
    assert manager.hook.diagnose.get_hookimpls() == []


def test_unknown_hidden_plugin_name_is_rejected(setup: Setup) -> None:
    with pytest.raises(ValueError, match="Unknown plugin name"):
        setup.manager.hook_view(hide_plugins=["not-registered"])

    assert setup.manager._hook_view_stack.get() == ()
