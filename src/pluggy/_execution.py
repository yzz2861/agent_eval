"""
Hook call execution (multicall) machinery.
"""

from __future__ import annotations

from collections.abc import Generator
from collections.abc import Mapping
from collections.abc import Sequence
from typing import cast
from typing import NoReturn
from typing import TYPE_CHECKING
from typing import TypeAlias
import warnings

from ._impl import HookImpl
from ._result import HookCallError
from ._result import Result
from ._structured_trace import _CallTrace
from ._structured_trace import begin_call_trace
from ._warnings import PluggyTeardownRaisedWarning


# Need to distinguish between old- and new-style hook wrappers.
# Wrapping with a tuple is the fastest type-safe way I found to do it.
Teardown: TypeAlias = Generator[None, object, object]


def run_old_style_hookwrapper(
    hook_impl: HookImpl,
    hook_name: str,
    args: Sequence[object],
    kwargs: Mapping[str, object] | None,
) -> Teardown:
    """
    backward compatibility wrapper to run a old style hookwrapper as a wrapper
    """
    if kwargs is None:
        res = hook_impl.function(*args)
    else:
        res = hook_impl.function(*args, **kwargs)
    if TYPE_CHECKING:
        teardown = cast(Teardown, res)
    else:
        teardown = res
    try:
        next(teardown)
    except StopIteration:
        _raise_wrapfail(teardown, "did not yield")
    try:
        res = yield
        result = Result(res, None)
    except BaseException as exc:
        result = Result(None, exc)
    try:
        teardown.send(result)
    except StopIteration:
        pass
    except BaseException as e:
        _warn_teardown_exception(hook_name, hook_impl, e)
        raise
    else:
        _raise_wrapfail(teardown, "has second yield")
    finally:
        teardown.close()
    return result.get_result()


def _raise_wrapfail(
    wrap_controller: Generator[None, object, object],
    msg: str,
) -> NoReturn:
    co = wrap_controller.gi_code  # type: ignore[attr-defined]
    raise RuntimeError(
        f"wrap_controller at {co.co_name!r} {co.co_filename}:{co.co_firstlineno} {msg}"
    )


def _warn_teardown_exception(
    hook_name: str, hook_impl: HookImpl, e: BaseException
) -> None:
    msg = (
        f"A plugin raised an exception during an old-style hookwrapper teardown.\n"
        f"Plugin: {hook_impl.plugin_name}, Hook: {hook_name}\n"
        f"{type(e).__name__}: {e}\n"
        f"For more information see https://pluggy.readthedocs.io/en/stable/api_reference.html#pluggy.PluggyTeardownRaisedWarning"
    )
    warnings.warn(PluggyTeardownRaisedWarning(msg), stacklevel=6)


def _impl_trace_kind(hook_impl: HookImpl) -> str:
    if hook_impl.hookwrapper:
        return "old_wrapper"
    if hook_impl.wrapper:
        return "wrapper"
    return "plain"


def _multicall(
    hook_name: str,
    hook_impls: Sequence[HookImpl],
    caller_kwargs: Mapping[str, object],
    firstresult: bool,
) -> object | list[object]:
    """Execute a call into multiple python functions/methods and return the
    result(s).

    ``caller_kwargs`` comes from HookCaller.__call__().

    When a structured tracer is active the engine emits correlation and
    value-change events through the trace handle; otherwise the handle is a
    no-op and the execution path is unchanged.
    """
    __tracebackhide__ = True
    trace: _CallTrace = begin_call_trace(
        hook_name, hook_impls, caller_kwargs, firstresult
    )
    try:
        results: list[object] = []
        exception: BaseException | None = None
        teardowns: list[tuple[HookImpl, Teardown]] = []
        current_impl: HookImpl | None = None
        current_phase = "call"
        try:  # run impl and wrapper setup functions in a loop
            for execution_index, hook_impl in enumerate(reversed(hook_impls)):
                current_impl = hook_impl
                current_phase = "arguments"
                try:
                    args = [caller_kwargs[argname] for argname in hook_impl.argnames]
                    if hook_impl.kwargnames:
                        kwargs = {
                            argname: caller_kwargs[argname]
                            for argname in hook_impl.kwargnames
                            if argname in caller_kwargs
                        } or None
                    else:
                        kwargs = None
                except KeyError as e:
                    raise HookCallError(
                        f"hook call must provide argument {e.args[0]!r}"
                    ) from e

                current_phase = (
                    "wrapper_setup"
                    if hook_impl.hookwrapper or hook_impl.wrapper
                    else "call"
                )
                trace.impl_started(
                    hook_impl,
                    kind=_impl_trace_kind(hook_impl),
                    index=execution_index,
                )

                if hook_impl.hookwrapper:
                    function_gen = run_old_style_hookwrapper(
                        hook_impl, hook_name, args, kwargs
                    )

                    next(function_gen)  # first yield
                    teardowns.append((hook_impl, function_gen))

                elif hook_impl.wrapper:
                    if kwargs is None:
                        res = hook_impl.function(*args)
                    else:
                        res = hook_impl.function(*args, **kwargs)
                    # If this cast is not valid, a type error is raised below,
                    # which is the desired response.
                    if TYPE_CHECKING:
                        function_gen = cast(Generator[None, object, object], res)
                    else:
                        function_gen = res
                    try:
                        next(function_gen)  # first yield
                    except StopIteration:
                        _raise_wrapfail(function_gen, "did not yield")
                    teardowns.append((hook_impl, function_gen))
                else:
                    if kwargs is None:
                        res = hook_impl.function(*args)
                    else:
                        res = hook_impl.function(*args, **kwargs)
                    trace.impl_result(hook_impl, res)
                    if res is not None:
                        results.append(res)
                        if firstresult:  # halt further impl calls
                            remaining = len(hook_impls) - execution_index - 1
                            trace.short_circuited(hook_impl, res, remaining=remaining)
                            break
        except BaseException as exc:
            exception = exc
            trace.impl_failed(current_impl, exc, phase=current_phase)
        finally:
            if firstresult:  # first result hooks return a single value
                result: object = results[0] if results else None
            else:
                result = results

            # run all wrapper post-yield blocks
            for hook_impl, teardown in reversed(teardowns):
                before = result
                try:
                    if exception is not None:
                        try:
                            teardown.throw(exception)
                        except RuntimeError as re:
                            # StopIteration from generator causes RuntimeError
                            # even for coroutine usage - see #544
                            if (
                                isinstance(exception, StopIteration)
                                and re.__cause__ is exception
                            ):
                                teardown.close()
                                continue
                            else:
                                raise
                    else:
                        teardown.send(result)
                    # Following is unreachable for a well behaved hook wrapper.
                    # Try to force finalizers otherwise postponed till GC action.
                    # Note: close() may raise if generator handles GeneratorExit.
                    teardown.close()
                except StopIteration as si:
                    trace.wrapper_completed(hook_impl, before=before, after=si.value)
                    result = si.value
                    exception = None
                    continue
                except BaseException as e:
                    trace.wrapper_failed(hook_impl, e)
                    exception = e
                    continue
                _raise_wrapfail(teardown, "has second yield")

        trace.call_finished(result=result, exception=exception)
        if exception is not None:
            raise exception
        else:
            return result
    finally:
        trace.close()
