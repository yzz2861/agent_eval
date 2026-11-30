import types

import pytest

from RestrictedPython.Results import AuthorizationScope
from RestrictedPython.Results import ConsumptionPhase
from RestrictedPython.Results import ConsumptionPhaseError
from RestrictedPython.Results import HostMismatchError
from RestrictedPython.Results import LazyResult
from RestrictedPython.Results import Phase
from RestrictedPython.Results import ResultBoundary
from RestrictedPython.Results import ResultBoundaryClosed
from RestrictedPython.Results import ResultBoundaryError
from RestrictedPython.Results import ResultHandle
from RestrictedPython.Results import UnsupportedResultType


def make_generator(events=None):
    def generator():
        try:
            yield 1
            yield 2
            yield 3
        finally:
            if events is not None:
                events.append('closed')
    return generator()


def test_public_aliases():
    assert Phase is ConsumptionPhase
    assert AuthorizationScope is ConsumptionPhase
    assert ResultHandle is LazyResult


def test_register_and_consume_generator():
    boundary = ResultBoundary()
    handle = boundary.register(make_generator())

    assert isinstance(handle, LazyResult)
    assert handle.boundary is boundary
    assert handle.owner is boundary.current_phase
    assert handle.host is None
    assert handle.value is handle.result
    assert handle.taken == 0
    assert not handle.exhausted
    assert not handle.closed
    assert boundary.open_handles == (handle, )

    assert boundary.next(handle) == 1
    assert handle.take() == 2
    assert handle.consume() == 3
    assert handle.taken == 3
    with pytest.raises(StopIteration):
        boundary.next(handle)
    assert handle.exhausted
    assert boundary.open_handles == ()
    with pytest.raises(StopIteration):
        boundary.next(handle)


def test_handle_is_an_iterator():
    boundary = ResultBoundary()
    handle = boundary.register(make_generator())

    assert iter(handle) is handle
    assert next(handle) == 1
    assert handle.next() == 2
    handle.close()
    assert handle.closed


def test_partial_consumption_and_close_runs_generator_cleanup():
    events = []
    boundary = ResultBoundary()
    handle = boundary.register(make_generator(events))

    assert boundary.next(handle) == 1
    boundary.close(handle)

    assert events == ['closed']
    assert handle.closed
    assert handle.close_reason == 'closed'
    assert boundary.open_handles == ()
    with pytest.raises(ResultBoundaryClosed):
        boundary.next(handle)

    # Closing an already closed result is idempotent.
    boundary.close(handle)


def test_boundary_close_closes_all_pending_results():
    events = []
    boundary = ResultBoundary()
    first = boundary.register(make_generator(events))
    second = boundary.register(make_generator(events))

    assert boundary.next(first) == 1
    assert boundary.next(second) == 1
    boundary.close()

    assert events == ['closed', 'closed']
    assert first.closed and first.close_reason == 'boundary closed'
    assert second.closed and second.close_reason == 'boundary closed'
    assert boundary.closed
    assert boundary.open_handles == ()
    with pytest.raises(ResultBoundaryClosed):
        boundary.next(first)

    # A second boundary close is a no-op.
    boundary.close()


def test_consumption_must_happen_in_owning_phase():
    boundary = ResultBoundary()
    phase = boundary.phase('request')

    with phase:
        handle = boundary.register(make_generator())
        assert boundary.current_phase is phase
        assert boundary.next(handle) == 1

    with pytest.raises(ConsumptionPhaseError):
        boundary.next(handle)

    # Re-entering the same owning phase is allowed for partial consumption.
    with phase:
        assert boundary.next(handle) == 2


def test_nested_phases_are_isolated():
    boundary = ResultBoundary()
    outer = boundary.open_phase('outer')
    inner = boundary.phase('inner')

    with outer:
        handle = boundary.register(make_generator())
        with inner:
            with pytest.raises(ConsumptionPhaseError):
                boundary.next(handle)
        assert boundary.next(handle) == 1

    with pytest.raises(ConsumptionPhaseError):
        boundary.next(handle)


def test_explicit_scope_must_match_owner():
    boundary = ResultBoundary()
    phase = boundary.phase('phase')
    other = boundary.phase('other')

    with phase:
        handle = boundary.register(make_generator(), scope=phase)
        assert boundary.next(handle, scope=phase) == 1
        with pytest.raises(ConsumptionPhaseError):
            boundary.next(handle, scope=other)


def test_host_switch_closes_and_invalidates_old_results():
    events = []
    boundary = ResultBoundary('host-a')
    old_phase = boundary.phase('old')

    with old_phase:
        handle = boundary.register(make_generator(events))
        assert boundary.next(handle) == 1

    assert boundary.switch_host('host-b') == 'host-b'
    assert boundary.host == 'host-b'
    assert events == ['closed']
    assert handle.closed and handle.close_reason == 'host switched'
    with pytest.raises(HostMismatchError):
        boundary.next(handle)
    with pytest.raises(HostMismatchError):
        old_phase.__enter__()

    with boundary.phase('new') as new_phase:
        new_handle = boundary.register(make_generator())
        assert new_handle.host == 'host-b'
        assert boundary.next(new_handle) == 1
    assert new_phase.active is False


def test_switching_to_the_same_host_is_a_noop():
    boundary = ResultBoundary('host-a')
    handle = boundary.register(make_generator())

    assert boundary.switch_host('host-a') == 'host-a'
    assert not handle.closed
    assert boundary.next(handle) == 1


def test_set_host_alias():
    boundary = ResultBoundary('one')
    assert boundary.set_host('two') == 'two'
    assert boundary.host == 'two'


def test_scope_aliases_create_phases():
    boundary = ResultBoundary()
    assert boundary.scope('one').name == 'one'
    assert boundary.authorization_scope('two').name == 'two'


class HostileIterator:
    def __init__(self):
        self.calls = []

    def __iter__(self):
        self.calls.append('iter')
        raise AssertionError('__iter__ must not be called')

    def __next__(self):
        self.calls.append('next')
        raise AssertionError('__next__ must not be called')

    def __await__(self):
        self.calls.append('await')
        raise AssertionError('__await__ must not be called')

    def __getattr__(self, name):
        self.calls.append(name)
        raise AssertionError('__getattr__ must not be called')


def test_unregistered_type_is_rejected_without_protocol_calls():
    boundary = ResultBoundary()
    result = HostileIterator()

    assert boundary.is_lazy(result) is False
    with pytest.raises(UnsupportedResultType):
        boundary.register(result)
    assert boundary.register_result(result) is result
    assert result.calls == []


def test_unsupported_result_type_is_also_a_type_error():
    boundary = ResultBoundary()
    with pytest.raises(TypeError):
        boundary.register(object())


def test_unregistered_coroutine_is_not_awaited():
    async def compute():
        return 1

    coroutine = compute()
    boundary = ResultBoundary()
    try:
        assert boundary.register_result(coroutine) is coroutine
    finally:
        coroutine.close()


class Box:
    def __init__(self, values, events=None):
        self.values = list(values)
        self.events = events
        self.closed = False


def _read_box(box):
    return box.values.pop(0)


def _close_box(box):
    box.closed = True
    if box.events is not None:
        box.events.append('closed')


def test_register_type_with_reader_and_closer():
    events = []
    boundary = ResultBoundary(default_types=False)
    boundary.register_type(Box, reader=_read_box, closer=_close_box)
    handle = boundary.register(Box([1, 2], events))

    assert boundary.next(handle) == 1
    boundary.close(handle)
    assert events == ['closed']
    assert handle.result.closed


def test_register_type_replaces_existing_adapter():
    boundary = ResultBoundary(default_types=False)
    calls = []

    def first(box):
        calls.append('first')
        return box.values.pop(0)

    def second(box):
        calls.append('second')
        return box.values.pop(0)

    boundary.register_type(Box, reader=first)
    boundary.register_type(Box, reader=second)
    handle = boundary.register(Box([1]))
    assert boundary.next(handle) == 1
    assert calls == ['second']


def test_register_type_scans_past_other_adapters():
    class OtherBox(Box):
        pass

    boundary = ResultBoundary(default_types=False)
    boundary.register_type(Box, reader=_read_box)
    boundary.register_type(OtherBox, reader=_read_box)
    assert boundary.is_lazy(OtherBox([1]))


def test_allowed_types_mapping_in_constructor():
    boundary = ResultBoundary(
        default_types=False,
        allowed_types={Box: (_read_box, _close_box)},
    )
    assert boundary.is_lazy(Box([1]))


def test_allowed_types_mapping_with_reader_only():
    boundary = ResultBoundary(
        default_types=False,
        allowed_types={Box: _read_box},
    )
    handle = boundary.register(Box([1]))
    assert boundary.next(handle) == 1


def test_allowed_types_iterable_in_constructor():
    boundary = ResultBoundary(default_types=False, allowed_types=[Box])
    boundary.register_type(Box, reader=_read_box)
    assert boundary.is_lazy(Box([1]))


def test_default_types_can_be_disabled():
    boundary = ResultBoundary(default_types=False)
    with pytest.raises(UnsupportedResultType):
        boundary.register(make_generator())


def test_register_type_rejects_classes_with_custom_metaclass():
    class Meta(type):
        pass

    class Custom(metaclass=Meta):
        pass

    boundary = ResultBoundary()
    with pytest.raises(TypeError):
        boundary.register_type(Custom)


@pytest.mark.parametrize(
    'result',
    [
        iter([]),
        iter(()),
        iter({}),
        iter(frozenset()),
        iter(''),
        iter(b''),
        iter(range(0)),
        iter({}.items()),
        iter({}.keys()),
        iter({}.values()),
        reversed([]),
        reversed(()),
        reversed(range(0)),
        map(int, ()),
        filter(None, ()),
        zip((), ()),
        enumerate(()),
    ],
)
def test_default_builtin_iterator_types_are_registered(result):
    boundary = ResultBoundary()
    assert boundary.is_lazy(result)
    handle = boundary.register(result)
    with pytest.raises(StopIteration):
        boundary.next(handle)


def test_closing_builtin_iterator_without_closer():
    boundary = ResultBoundary()
    handle = boundary.register(iter([1, 2]))
    boundary.close(handle)
    assert handle.closed


def test_boundary_take_and_consume_aliases():
    boundary = ResultBoundary()
    first = boundary.register(make_generator())
    second = boundary.register(make_generator())
    third = boundary.register(make_generator())

    assert boundary.take(first) == 1
    assert boundary.consume(second) == 1
    assert boundary.advance(third) == 1


def test_next_and_close_validate_handles():
    boundary = ResultBoundary()
    other_boundary = ResultBoundary()
    other_handle = other_boundary.register(make_generator())

    with pytest.raises(TypeError):
        boundary.next(object())
    with pytest.raises(TypeError):
        boundary.close(object())
    with pytest.raises(ResultBoundaryError):
        boundary.next(other_handle)
    with pytest.raises(ResultBoundaryError):
        boundary.close(other_handle)


def test_scope_arguments_are_validated():
    boundary = ResultBoundary()
    handle = boundary.register(make_generator())

    with pytest.raises(TypeError):
        boundary.register(make_generator(), scope='not a phase')
    with pytest.raises(TypeError):
        boundary.next(handle, scope='not a phase')


def test_phase_from_another_boundary_is_rejected():
    boundary = ResultBoundary()
    other_boundary = ResultBoundary()
    other_phase = other_boundary.phase()

    with pytest.raises(ConsumptionPhaseError):
        boundary.register(make_generator(), scope=other_phase)
    with pytest.raises(ConsumptionPhaseError):
        boundary._enter_phase(other_phase)


def test_phase_must_be_current_when_registering():
    boundary = ResultBoundary()
    phase = boundary.phase()
    with pytest.raises(ConsumptionPhaseError):
        boundary.register(make_generator(), scope=phase)


def test_invalidated_phase_is_rejected():
    boundary = ResultBoundary()
    phase = boundary.phase()
    phase.invalidated = True
    with pytest.raises(HostMismatchError):
        boundary._enter_phase(phase)
    with pytest.raises(HostMismatchError):
        boundary._check_phase(phase, None)


def test_phase_for_another_host_is_rejected():
    boundary = ResultBoundary('active-host')
    phase = ConsumptionPhase(boundary, name='stale', host='other-host')
    with pytest.raises(HostMismatchError):
        boundary._enter_phase(phase)


def test_entering_the_same_phase_twice_keeps_it_active_until_last_exit():
    boundary = ResultBoundary()
    phase = boundary.phase('nested')

    with phase:
        with phase:
            assert phase._depth == 2
        assert phase.active is True
    assert phase.active is False


def test_exiting_old_phase_after_host_switch_is_safe():
    boundary = ResultBoundary('old-host')
    phase = boundary.phase('old')
    phase.__enter__()
    boundary.switch_host('new-host')
    phase.__exit__(None, None, None)
    assert phase.active is False


def test_boundary_operations_after_close():
    boundary = ResultBoundary()
    boundary.close()

    with pytest.raises(ResultBoundaryClosed):
        boundary.__enter__()
    with pytest.raises(ResultBoundaryClosed):
        boundary.phase()
    with pytest.raises(ResultBoundaryClosed):
        boundary.register(make_generator())
    with pytest.raises(ResultBoundaryClosed):
        boundary.register_result(make_generator())
    with pytest.raises(ResultBoundaryClosed):
        boundary.switch_host('other')
    with pytest.raises(ResultBoundaryClosed):
        boundary.register_type(Box)


def test_boundary_context_manager_closes_on_exit():
    with ResultBoundary() as boundary:
        handle = boundary.register(make_generator())
        assert not boundary.closed
    assert boundary.closed
    assert handle.closed


def test_boundary_context_manager_propagates_exceptions():
    with pytest.raises(ValueError):
        with ResultBoundary():
            raise ValueError('boom')


def test_repr_does_not_consume_results():
    boundary = ResultBoundary()
    phase = boundary.phase('name')
    handle = boundary.register(make_generator())

    assert 'ConsumptionPhase' in repr(phase)
    assert 'LazyResult' in repr(handle)
    assert 'generator' in repr(handle)


def test_exit_phase_for_non_entered_phase():
    boundary = ResultBoundary()
    phase = boundary.phase()
    boundary._exit_phase(phase)
    assert phase.active is False


def test_remove_unknown_handle_is_a_noop():
    boundary = ResultBoundary()
    handle = LazyResult(
        boundary=boundary,
        result=iter([]),
        scope=boundary.current_phase,
        host=None,
    )
    boundary._remove_handle(handle)
    assert boundary.open_handles == ()


def test_remove_handle_scans_existing_handles():
    boundary = ResultBoundary()
    first = boundary.register(make_generator())
    second = boundary.register(make_generator())

    boundary._remove_handle(second)
    assert boundary.open_handles == (first, )


def test_close_handle_without_adapter_is_safe():
    boundary = ResultBoundary()
    handle = LazyResult(
        boundary=boundary,
        result=object(),
        scope=boundary.current_phase,
        host=None,
    )
    boundary._handles.append(handle)
    boundary._close_handle(handle, 'test')
    assert handle.closed


def test_generator_type_is_exact():
    boundary = ResultBoundary()
    assert boundary.is_lazy(make_generator())
    assert isinstance(make_generator(), types.GeneratorType)
