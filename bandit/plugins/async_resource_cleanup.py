# SPDX-License-Identifier: Apache-2.0
r"""
==========================================================
B114: Async resource cleanup may not survive cancellation
==========================================================

An ``async def`` with a ``finally`` block does not guarantee that a resource
is actually released when the task is cancelled.  The ``finally`` block may
contain an ``await`` that suspends while releasing the resource, and a second
cancellation can interrupt that ``await``.  In that case cleanup has *started*
but has not *completed*.

This test is intentionally a limited model.  It only reasons about a small,
explicitly declared set of adapters::

    ACQUIRE_ADAPTERS / ACQUIRE_TERMINALS
        Calls that obtain a resource.  The result must be bound to a name (or
        used with ``async with``) before the resource can be tracked.

    ASYNC_RELEASE_ADAPTERS / ASYNC_RELEASE_TERMINALS
        Suspending release operations such as ``await conn.aclose()``.

    SYNC_RELEASE_ADAPTERS / SYNC_RELEASE_TERMINALS
        Non-suspending release operations such as ``conn.close()``.  These
        complete atomically with respect to cancellation.

    SHIELD_ADAPTERS / SHIELD_SCOPE_ADAPTERS
        Cancellation-shielding adapters.  ``await asyncio.shield(...)`` and
        ``anyio.CancelScope(shield=True)`` are examples.  A release awaited
        inside a shield has completion evidence even if the outer await is
        cancelled.

The analysis follows ``try``/``except``/``finally`` exception edges and the
scope of shields.  Unknown async helpers are treated conservatively: they may
suspend, may be cancelled, and are never assumed to have released a resource.
The code being inspected is only parsed with :mod:`ast`; it is never imported
or executed.

**Config Options:**

None.  The adapter model is deliberately static: extending it requires an
explicit code change so that the check cannot silently grow beyond its model.

:Example:

.. code-block:: none

    >> Issue: Async resource cleanup is not cancellation-safe
       Severity: High   Confidence: High
       CWE: CWE-404 (https://cwe.mitre.org/data/definitions/404.html)
       Location: ./examples/async_resource_cleanup.py:12

.. seealso::

 - https://docs.python.org/3/library/asyncio-task.html
 - https://cwe.mitre.org/data/definitions/404.html

.. versionadded:: 1.8.7

"""
import ast

import bandit
from bandit.core import issue
from bandit.core import test_properties as test
from bandit.core import utils


# The model is deliberately small and explicit.  Qualnames are matched first;
# terminals are matched as a fallback for aliases and method receivers.
ACQUIRE_ADAPTERS = frozenset(
    {
        "aiofiles.open",
        "aiohttp.ClientSession",
        "aiosqlite.connect",
        "anyio.open_file",
        "asyncpg.connect",
        "asyncio.open_connection",
        "asyncio.start_server",
    }
)
ACQUIRE_TERMINALS = frozenset(
    {
        "acquire",
        "ClientSession",
        "connect",
        "create_pool",
        "open",
        "open_connection",
        "open_file",
    }
)

ASYNC_RELEASE_ADAPTERS = frozenset()
ASYNC_RELEASE_TERMINALS = frozenset(
    {
        "__aexit__",
        "aclose",
        "cancel",
        "cleanup",
        "disconnect",
        "release",
        "shutdown",
        "terminate",
        "wait_closed",
    }
)

SYNC_RELEASE_ADAPTERS = frozenset({"asyncio.StreamWriter.close"})
SYNC_RELEASE_TERMINALS = frozenset(
    {
        "__exit__",
        "abort",
        "cancel",
        "close",
        "disconnect",
        "release",
        "shutdown",
        "terminate",
    }
)

SHIELD_ADAPTERS = frozenset(
    {"anyio.shield", "asyncio.shield", "trio.shield"}
)
SHIELD_TERMINALS = frozenset({"shield"})
SHIELD_SCOPE_ADAPTERS = frozenset(
    {"anyio.CancelScope", "trio.CancelScope"}
)
SHIELD_SCOPE_TERMINALS = frozenset({"CancelScope"})

_TRY_NODES = (ast.Try,)
if hasattr(ast, "TryStar"):
    _TRY_NODES = _TRY_NODES + (ast.TryStar,)

_CANCELLATION_TERMINALS = frozenset({"CancelledError", "BaseException"})

_MAX_ABSTRACT_STATES = 256


def _terminal(qualname):
    if not qualname:
        return ""
    return qualname.rsplit(".", 1)[-1]


def _matches(qualname, adapters, terminals):
    return qualname in adapters or _terminal(qualname) in terminals


def _expr_text(node):
    if node is None:
        return ""
    try:
        return ast.unparse(node)
    except Exception:  # pragma: no cover - defensive for odd AST shapes
        if isinstance(node, ast.Name):
            return node.id
        return "<expr>"


def _call_text(call):
    name = _expr_text(call.func) or "<call>"
    return f"{name}()"


def _is_true(node):
    if isinstance(node, ast.Constant):
        return node.value is True
    return isinstance(node, ast.Name) and node.id == "True"


class _Resource:
    """State of one resource on one abstract path."""

    def __init__(self, key, display, lineno, acquire, external=False):
        self.key = key
        self.display = display
        self.lineno = lineno
        self.acquire = acquire
        self.external = external
        self.group = {key}
        self.completed = False
        self.cleanup_entered = []
        self.started = []
        self.unknown = []
        self.unawaited = []

    def clone(self):
        clone = _Resource(
            self.key,
            self.display,
            self.lineno,
            self.acquire,
            external=self.external,
        )
        clone.completed = self.completed
        clone.group = set(self.group)
        clone.cleanup_entered = list(self.cleanup_entered)
        clone.started = list(self.started)
        clone.unknown = list(self.unknown)
        clone.unawaited = list(self.unawaited)
        return clone

    def mark_started(self, line, note):
        self.started.append((line, note))

    def mark_unknown(self, line, note):
        self.unknown.append((line, note))


class _State:
    """An abstract state: live resources, shield depth, and a path."""

    def __init__(self, resources=None, shield=0, path=None):
        self.resources = resources if resources is not None else {}
        self.shield = shield
        self.path = path if path is not None else []

    def clone(self):
        return _State(
            {key: value.clone() for key, value in self.resources.items()},
            self.shield,
            list(self.path),
        )

    def add_path(self, item):
        self.path.append(item)
        return self

    def live(self):
        return [
            resource
            for resource in self.resources.values()
            if not resource.completed
        ]


class _Exit:
    def __init__(self, state, reason, detail=""):
        self.state = state
        self.reason = reason
        self.detail = detail


class _Flow:
    def __init__(self, normal=None, exits=None):
        self.normal = normal if normal is not None else []
        self.exits = exits if exits is not None else []


class _Finding:
    def __init__(
        self,
        resource,
        missing,
        path,
        hazard_line,
        definite,
        uncertain,
    ):
        self.resource = resource
        self.missing = missing
        self.path = path
        self.hazard_line = hazard_line
        self.definite = definite
        self.uncertain = uncertain


def _state_key(state):
    resources = []
    for key in sorted(state.resources):
        resource = state.resources[key]
        resources.append(
            (
                key,
                resource.completed,
                tuple(resource.cleanup_entered),
                tuple(resource.started),
                tuple(resource.unknown),
                tuple(resource.unawaited),
            )
        )
    return state.shield, tuple(resources)


def _exit_priority(exit):
    path = " ".join(exit.state.path)
    return (
        path.count("cancellation"),
        path.count("exception edge"),
        path.count("finally edge"),
        len(exit.state.path),
    )


def _dedupe(items, key):
    seen = set()
    result = []
    for item in items:
        marker = key(item)
        if marker in seen:
            continue
        seen.add(marker)
        result.append(item)
    return result


def _cap_states(states):
    if len(states) <= _MAX_ABSTRACT_STATES:
        return states
    return _dedupe(states, _state_key)[:_MAX_ABSTRACT_STATES]


def _cap_exits(exits):
    if len(exits) <= _MAX_ABSTRACT_STATES:
        return exits
    return _dedupe(
        exits, lambda exit: (_state_key(exit.state), exit.reason)
    )[:_MAX_ABSTRACT_STATES]


class _Analyzer:
    def __init__(self, function, aliases):
        self.function = function
        self.aliases = aliases or {}
        self.findings = []
        self._seen_findings = set()
        self._anonymous = 0
        self.parameter_names = self._collect_parameter_names(function)
        self.acquire_names = self._collect_acquire_names(function)

    # ------------------------------------------------------------------
    # model helpers
    # ------------------------------------------------------------------

    def _call_name(self, call):
        return utils.get_call_name(call, self.aliases)

    def _is_acquire(self, call):
        qualname = self._call_name(call)
        if _matches(qualname, ACQUIRE_ADAPTERS, ACQUIRE_TERMINALS):
            return True
        terminal = _terminal(qualname)
        return terminal.startswith(
            ("acquire_", "connect_", "open_")
        ) or terminal.endswith(("_acquire", "_connect", "_open"))

    def _is_async_release(self, call):
        return _matches(
            self._call_name(call),
            ASYNC_RELEASE_ADAPTERS,
            ASYNC_RELEASE_TERMINALS,
        )

    def _is_sync_release(self, call):
        return _matches(
            self._call_name(call),
            SYNC_RELEASE_ADAPTERS,
            SYNC_RELEASE_TERMINALS,
        )

    def _is_shield_call(self, call):
        return _matches(
            self._call_name(call), SHIELD_ADAPTERS, SHIELD_TERMINALS
        )

    def _is_shield_scope(self, node):
        if not isinstance(node, ast.Call):
            return False
        if not _matches(
            self._call_name(node),
            SHIELD_SCOPE_ADAPTERS,
            SHIELD_SCOPE_TERMINALS,
        ):
            return False
        for keyword in node.keywords:
            if keyword.arg == "shield":
                return _is_true(keyword.value)
        return False

    @staticmethod
    def _collect_parameter_names(function):
        arguments = function.args
        names = set()
        for arg in (
            list(getattr(arguments, "posonlyargs", []))
            + list(arguments.args)
            + list(arguments.kwonlyargs)
        ):
            names.add(arg.arg)
        if arguments.vararg is not None:
            names.add(arguments.vararg.arg)
        if arguments.kwarg is not None:
            names.add(arguments.kwarg.arg)
        return names

    def _collect_acquire_names(self, function):
        names = set()
        pending = list(function.body)
        while pending:
            node = pending.pop()
            if isinstance(
                node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)
            ):
                continue
            if isinstance(node, ast.Assign):
                call = self._acquire_call(node.value)
                if call is not None:
                    for target in node.targets:
                        names.update(self._target_names(target))
            elif isinstance(node, ast.AnnAssign):
                call = self._acquire_call(node.value)
                if call is not None:
                    names.update(self._target_names(node.target))
            elif isinstance(node, ast.NamedExpr):
                call = self._acquire_call(node.value)
                if call is not None:
                    names.update(self._target_names(node.target))
            elif isinstance(node, (ast.AsyncWith, ast.With)):
                for item in node.items:
                    if self._acquire_call(item.context_expr) is not None:
                        names.update(self._target_names(item.optional_vars))
            pending.extend(ast.iter_child_nodes(node))
        return names

    def _acquire_call(self, node):
        if isinstance(node, ast.Await):
            node = node.value
        if isinstance(node, ast.NamedExpr):
            return self._acquire_call(node.value)
        if isinstance(node, ast.Call) and self._is_acquire(node):
            return node
        return None

    @staticmethod
    def _target_names(target):
        if target is None:
            return []
        if isinstance(target, ast.Name):
            return [target.id]
        if isinstance(target, (ast.Tuple, ast.List)):
            names = []
            for element in target.elts:
                names.extend(_Analyzer._target_names(element))
            return names
        if isinstance(target, ast.Starred):
            return _Analyzer._target_names(target.value)
        text = _expr_text(target)
        return [text] if text else []

    def _new_resource(self, display, call, external=False):
        return _Resource(
            key=display,
            display=display,
            lineno=call.lineno if call is not None else 0,
            acquire=_call_text(call) if call is not None else "",
            external=external,
        )

    def _bind_targets(self, target, call, state):
        names = self._target_names(target)
        if not names:
            self._anonymous += 1
            name = f"<unbound {_call_text(call)} L{call.lineno}>"
            state.resources[name] = self._new_resource(name, call)
            state.add_path(f"acquire {name} at L{call.lineno}")
            return state
        group = set(names)
        for name in names:
            old = state.resources.get(name)
            if old is not None and not old.completed:
                self._report_overwrite(old, state)
            resource = self._new_resource(name, call)
            resource.group = set(group)
            state.resources[name] = resource
            state.add_path(f"acquire {name} at L{call.lineno}")
        return state

    @staticmethod
    def _complete_group(state, resource):
        for key in resource.group:
            member = state.resources.get(key)
            if member is not None:
                member.completed = True

    @staticmethod
    def _start_group(state, resource, line, note):
        for key in resource.group:
            member = state.resources.get(key)
            if member is not None:
                member.mark_started(line, note)

    @staticmethod
    def _unawait_group(state, resource, line, note):
        for key in resource.group:
            member = state.resources.get(key)
            if member is not None:
                member.unawaited.append((line, note))

    @staticmethod
    def _enter_cleanup(state, line):
        for resource in state.live():
            resource.cleanup_entered.append(line)

    def _report_overwrite(self, resource, state):
        missing = (
            f"resource was overwritten at L{resource.lineno} by a new "
            "acquisition before a completed release was observed"
        )
        self._add_finding(
            resource, missing, state, resource.lineno, True, False
        )

    def _external_resource(self, display, call, state):
        resource = state.resources.get(display)
        if resource is not None:
            return resource
        resource = self._new_resource(display, None, external=True)
        resource.lineno = 0
        resource.acquire = "external or parameter"
        state.resources[display] = resource
        state.add_path(
            f"external resource {display!r} first observed at L{call.lineno}"
        )
        return resource

    def _release_target(self, call, state):
        receiver = ""
        if isinstance(call.func, ast.Attribute):
            receiver = _expr_text(call.func.value)
        if receiver and receiver in state.resources:
            return state.resources[receiver]
        if receiver and receiver in self.acquire_names:
            return None
        if receiver:
            return self._external_resource(receiver, call, state)
        for argument in call.args:
            name = _expr_text(argument)
            if name and name in state.resources:
                return state.resources[name]
            if name and name in self.parameter_names:
                return self._external_resource(name, call, state)
        return None

    # ------------------------------------------------------------------
    # expression evaluation
    # ------------------------------------------------------------------

    def _eval_expr(self, node, state, region):
        if node is None:
            return _Flow([state], [])
        if isinstance(node, ast.Await):
            return self._eval_await(node, state, region)
        if isinstance(node, ast.Call):
            return self._eval_call(node, state, region)
        if isinstance(node, ast.NamedExpr):
            flow = self._eval_expr(node.value, state, region)
            call = self._acquire_call(node.value)
            normal = []
            for item in flow.normal:
                if call is not None:
                    item = self._bind_targets(node.target, call, item)
                normal.append(item)
            return _Flow(normal, flow.exits)
        if isinstance(node, ast.Lambda):
            return _Flow([state], [])
        if isinstance(node, ast.BoolOp):
            normal = [state]
            exits = []
            for value in node.values:
                next_normal = []
                for item in normal:
                    flow = self._eval_expr(value, item, region)
                    next_normal.extend(flow.normal)
                    exits.extend(flow.exits)
                normal = next_normal
            return _Flow(normal, exits)
        if isinstance(node, ast.IfExp):
            test_flow = self._eval_expr(node.test, state, region)
            normal = []
            exits = list(test_flow.exits)
            for item in test_flow.normal:
                body = self._eval_expr(node.body, item.clone(), region)
                orelse = self._eval_expr(node.orelse, item.clone(), region)
                normal.extend(body.normal)
                normal.extend(orelse.normal)
                exits.extend(body.exits)
                exits.extend(orelse.exits)
            return _Flow(normal, exits)
        if isinstance(node, (ast.ListComp, ast.SetComp, ast.GeneratorExp)):
            normal = [state]
            exits = []
            for generator in node.generators:
                normal, exits = self._eval_many(
                    [generator.iter] + list(generator.ifs),
                    normal,
                    exits,
                    region,
                )
            normal, exits = self._eval_many(
                [node.elt], normal, exits, region
            )
            return _Flow(normal, exits)
        if isinstance(node, ast.DictComp):
            normal = [state]
            exits = []
            for generator in node.generators:
                normal, exits = self._eval_many(
                    [generator.iter] + list(generator.ifs),
                    normal,
                    exits,
                    region,
                )
            normal, exits = self._eval_many(
                [node.key, node.value], normal, exits, region
            )
            return _Flow(normal, exits)
        normal = [state]
        exits = []
        for child in ast.iter_child_nodes(node):
            if isinstance(child, ast.expr):
                normal, exits = self._eval_many(
                    [child], normal, exits, region
                )
            elif isinstance(child, ast.keyword):
                normal, exits = self._eval_many(
                    [child.value], normal, exits, region
                )
            elif isinstance(child, ast.comprehension):
                normal, exits = self._eval_many(
                    [child.iter] + list(child.ifs),
                    normal,
                    exits,
                    region,
                )
        return _Flow(normal, exits)

    def _eval_many(self, nodes, normal, exits, region):
        for node in nodes:
            next_normal = []
            for item in normal:
                flow = self._eval_expr(node, item, region)
                next_normal.extend(flow.normal)
                exits.extend(flow.exits)
            normal = next_normal
        return normal, exits

    def _eval_call_children(self, call, state, region, skip_main=False):
        children = [call.func] + list(call.args)
        if skip_main and call.args:
            children = [call.func] + list(call.args[1:])
        children.extend(keyword.value for keyword in call.keywords)
        normal = [state]
        exits = []
        for child in children:
            normal, exits = self._eval_many(
                [child], normal, exits, region
            )
        return _Flow(normal, exits)

    def _eval_call(self, call, state, region):
        if self._is_shield_call(call):
            return self._eval_shield_call(
                call, state, region, outer_await=False
            )
        flow = self._eval_call_children(call, state, region)
        normal = []
        exits = list(flow.exits)
        for item in flow.normal:
            base = item.clone()
            if self._is_sync_release(call):
                resource = self._release_target(call, base)
                if resource is not None:
                    self._complete_group(base, resource)
                base.add_path(
                    f"synchronous release {_expr_text(call)} at L{call.lineno}"
                )
            elif self._is_async_release(call):
                resource = self._release_target(call, base)
                if resource is not None:
                    self._unawait_group(
                        base, resource, call.lineno, _call_text(call)
                    )
                base.add_path(
                    f"async release called without await at L{call.lineno}"
                )
            normal.append(base)
        return _Flow(normal, exits)

    def _eval_await(self, node, state, region):
        value = node.value
        if isinstance(value, ast.Call) and self._is_shield_call(value):
            return self._eval_shield_call(
                value, state, region, outer_await=True
            )
        if isinstance(value, ast.Call):
            return self._eval_awaited_call(value, state, region)
        flow = self._eval_expr(value, state, region)
        normal = []
        exits = list(flow.exits)
        for item in flow.normal:
            normal_item, cancel = self._unknown_await(
                item, node.lineno, region, _expr_text(value)
            )
            normal.append(normal_item)
            if cancel is not None:
                exits.append(cancel)
        return _Flow(normal, exits)

    def _eval_awaited_call(self, call, state, region):
        flow = self._eval_call_children(call, state, region)
        normal = []
        exits = list(flow.exits)
        for item in flow.normal:
            base = item.clone()
            if self._is_async_release(call) or self._is_sync_release(call):
                resource = self._release_target(call, base)
                if resource is not None:
                    self._complete_group(base, resource)
                base.add_path(
                    f"release completed at await L{call.lineno}"
                )
                normal.append(base)
                if base.shield == 0:
                    cancel = item.clone()
                    cancel_resource = self._release_target(call, cancel)
                    if cancel_resource is not None:
                        self._start_group(
                            cancel,
                            cancel_resource,
                            call.lineno,
                            _call_text(call),
                        )
                    cancel.add_path(
                        "cancellation at cleanup await "
                        f"L{call.lineno}"
                    )
                    if region == "cancel-handler":
                        cancel.add_path(
                            "second cancellation while handling "
                            "cancellation"
                        )
                    exits.append(
                        _Exit(
                            cancel,
                            "cancel",
                            "cleanup started but not completed",
                        )
                    )
            else:
                normal_item, cancel = self._unknown_await(
                    base, call.lineno, region, _call_text(call)
                )
                normal.append(normal_item)
                if cancel is not None:
                    exits.append(cancel)
        return _Flow(normal, exits)

    def _unknown_await(self, state, line, region, description):
        normal = state.clone()
        normal.add_path(f"await {description} at L{line}")
        if region in ("finally", "handler", "cancel-handler"):
            for resource in normal.live():
                resource.mark_unknown(line, description)
        if normal.shield > 0:
            return normal, None
        cancel = normal.clone()
        cancel.add_path(f"cancellation at await L{line}")
        return normal, _Exit(
            cancel,
            "cancel",
            "unknown async helper may suspend before completion",
        )

    def _eval_shield_call(self, call, state, region, outer_await):
        flow = self._eval_call_children(
            call, state, region, skip_main=True
        )
        normal = []
        exits = list(flow.exits)
        for item in flow.normal:
            if not call.args:
                normal.append(item)
                continue
            shielded = item.clone()
            shielded.shield += 1
            shielded.add_path(f"shield at L{call.lineno}")
            arg_flow = self._eval_shielded_value(
                call.args[0], shielded, region
            )
            exits.extend(arg_flow.exits)
            for inner in arg_flow.normal:
                normal.append(inner)
                if outer_await and item.shield == 0:
                    cancel = inner.clone()
                    cancel.add_path(
                        "cancellation at outer shield await "
                        f"L{call.lineno}; shielded cleanup continues"
                    )
                    exits.append(
                        _Exit(
                            cancel,
                            "cancel",
                            "shielded cleanup continues",
                        )
                    )
        return _Flow(normal, exits)

    def _eval_shielded_value(self, node, state, region):
        if isinstance(node, ast.Call):
            if self._is_shield_call(node):
                return self._eval_shield_call(
                    node, state, region, outer_await=False
                )
            return self._eval_awaited_call(node, state, region)
        return self._eval_expr(node, state, region)

    # ------------------------------------------------------------------
    # statement evaluation
    # ------------------------------------------------------------------

    def _analyze_block(self, statements, state, region):
        normal = [state]
        exits = []
        for statement in statements:
            if not normal:
                break
            next_normal = []
            for item in normal:
                flow = self._analyze_stmt(statement, item, region)
                next_normal.extend(flow.normal)
                exits.extend(flow.exits)
            normal = _dedupe(next_normal, _state_key)
            exits = _dedupe(
                exits,
                lambda exit: (
                    _state_key(exit.state),
                    exit.reason,
                    tuple(exit.state.path),
                ),
            )
            normal = _cap_states(normal)
            exits = _cap_exits(exits)
        return _Flow(normal, exits)

    def _analyze_stmt(self, statement, state, region):
        if isinstance(statement, _TRY_NODES):
            return self._analyze_try(statement, state, region)
        if isinstance(statement, ast.If):
            return self._analyze_if(statement, state, region)
        if isinstance(statement, (ast.For, ast.AsyncFor, ast.While)):
            return self._analyze_loop(statement, state, region)
        if isinstance(statement, (ast.With, ast.AsyncWith)):
            return self._analyze_with(
                statement.items,
                0,
                state,
                region,
                isinstance(statement, ast.AsyncWith),
                statement,
            )
        if isinstance(statement, (ast.Assign, ast.AnnAssign)):
            return self._analyze_assign(statement, state, region)
        if isinstance(statement, ast.AugAssign):
            return self._eval_expr(statement.value, state, region)
        if isinstance(statement, ast.Expr):
            return self._analyze_expr_stmt(statement, state, region)
        if isinstance(statement, ast.Return):
            flow = self._eval_expr(statement.value, state, region)
            exits = list(flow.exits)
            for item in flow.normal:
                self._mark_returned(
                    item, statement.value, statement.lineno
                )
                exits.append(_Exit(item, "return"))
            return _Flow([], exits)
        if isinstance(statement, ast.Raise):
            flow = self._eval_expr(statement.exc, state, region)
            flow = _merge_flow(
                flow, self._eval_expr(statement.cause, state, region)
            )
            exits = list(flow.exits)
            reason = self._raise_reason(statement, region)
            for item in flow.normal:
                exits.append(_Exit(item, reason))
            return _Flow([], exits)
        if isinstance(statement, ast.Break):
            return _Flow([], [_Exit(state, "break")])
        if isinstance(statement, ast.Continue):
            return _Flow([], [_Exit(state, "continue")])
        if isinstance(statement, ast.Assert):
            flow = self._eval_expr(statement.test, state, region)
            flow = _merge_flow(
                flow, self._eval_expr(statement.msg, state, region)
            )
            exits = list(flow.exits)
            for item in flow.normal:
                exits.append(_Exit(item.clone(), "raise"))
            return _Flow(flow.normal, exits)
        if isinstance(statement, ast.Match):
            return self._analyze_match(statement, state, region)
        if isinstance(
            statement, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)
        ):
            return _Flow([state], [])
        return _Flow([state], [])

    def _analyze_assign(self, statement, state, region):
        value = getattr(statement, "value", None)
        flow = self._eval_expr(value, state, region)
        call = self._acquire_call(value)
        normal = []
        for item in flow.normal:
            if call is not None:
                if isinstance(statement, ast.Assign):
                    for target in statement.targets:
                        item = self._bind_targets(target, call, item)
                else:
                    item = self._bind_targets(statement.target, call, item)
            normal.append(item)
        return _Flow(normal, flow.exits)

    def _raise_reason(self, statement, region):
        expression = statement.exc
        if expression is None:
            if region == "cancel-handler":
                return "cancel"
            return "raise"
        if isinstance(expression, ast.Call):
            expression = expression.func
        terminals = self._exception_terminals(expression)
        if terminals & _CANCELLATION_TERMINALS:
            return "cancel"
        return "raise"

    def _mark_returned(self, state, expression, line):
        for key in self._returned_resource_keys(expression):
            resource = state.resources.get(key)
            if resource is None or resource.completed:
                continue
            self._complete_group(state, resource)
            state.add_path(
                f"ownership of {key} transferred by return L{line}"
            )

    def _returned_resource_keys(self, expression):
        if expression is None:
            return []
        if isinstance(expression, (ast.Name, ast.Attribute, ast.Subscript)):
            return [_expr_text(expression)]
        if isinstance(expression, (ast.Tuple, ast.List, ast.Set)):
            keys = []
            for element in expression.elts:
                keys.extend(self._returned_resource_keys(element))
            return keys
        if isinstance(expression, ast.IfExp):
            return self._returned_resource_keys(
                expression.body
            ) + self._returned_resource_keys(expression.orelse)
        if isinstance(expression, ast.NamedExpr):
            return self._returned_resource_keys(expression.value)
        return []

    def _analyze_expr_stmt(self, statement, state, region):
        flow = self._eval_expr(statement.value, state, region)
        call = self._acquire_call(statement.value)
        if call is None:
            return flow
        normal = []
        for item in flow.normal:
            self._anonymous += 1
            name = f"<unbound {_call_text(call)} L{call.lineno}>"
            item.resources[name] = self._new_resource(name, call)
            item.add_path(f"acquire {name} at L{call.lineno}")
            normal.append(item)
        return _Flow(normal, flow.exits)

    def _analyze_if(self, statement, state, region):
        test_flow = self._eval_expr(statement.test, state, region)
        normal = []
        exits = list(test_flow.exits)
        for item in test_flow.normal:
            body = self._analyze_block(
                statement.body, item.clone(), region
            )
            orelse = self._analyze_block(
                statement.orelse, item.clone(), region
            )
            normal.extend(body.normal)
            normal.extend(orelse.normal)
            exits.extend(body.exits)
            exits.extend(orelse.exits)
        return _Flow(normal, exits)

    def _analyze_loop(self, statement, state, region):
        normal = []
        exits = []
        if isinstance(statement, ast.AsyncFor):
            iter_flow = self._eval_expr(statement.iter, state, region)
        elif isinstance(statement, ast.For):
            iter_flow = self._eval_expr(statement.iter, state, region)
        else:
            iter_flow = self._eval_expr(statement.test, state, region)
        exits.extend(iter_flow.exits)
        for item in iter_flow.normal:
            normal.append(item.clone())
            if isinstance(statement, ast.AsyncFor):
                cancel = item.clone()
                cancel.add_path(
                    f"cancellation at async iteration L{statement.lineno}"
                )
                exits.append(_Exit(cancel, "cancel"))
            body = self._analyze_block(
                statement.body, item.clone(), region
            )
            normal.extend(body.normal)
            for exit in body.exits:
                if exit.reason in ("break", "continue"):
                    normal.append(exit.state)
                else:
                    exits.append(exit)
            orelse = self._analyze_block(
                statement.orelse, item.clone(), region
            )
            normal.extend(orelse.normal)
            exits.extend(orelse.exits)
        return _Flow(normal, exits)

    def _analyze_match(self, statement, state, region):
        subject_flow = self._eval_expr(statement.subject, state, region)
        normal = []
        exits = list(subject_flow.exits)
        for item in subject_flow.normal:
            normal.append(item.clone())
            for case in statement.cases:
                flow = self._analyze_block(case.body, item.clone(), region)
                normal.extend(flow.normal)
                exits.extend(flow.exits)
        return _Flow(normal, exits)

    def _analyze_try(self, statement, state, region):
        body = self._analyze_block(statement.body, state, "body")
        else_normal = []
        else_exits = []
        if statement.orelse:
            for item in body.normal:
                flow = self._analyze_block(
                    statement.orelse, item, "body"
                )
                else_normal.extend(flow.normal)
                else_exits.extend(flow.exits)
        else:
            else_normal = list(body.normal)

        handlers = list(statement.handlers)
        cancellation_handlers = [
            handler
            for handler in handlers
            if self._handler_catches_cancellation(handler)
        ]
        ordinary_handlers = [
            handler
            for handler in handlers
            if self._handler_catches_non_cancellation(handler)
        ]

        pre_finally_normal = list(else_normal)
        pre_finally_exits = list(else_exits)
        for exit in body.exits:
            if exit.reason == "cancel":
                targets = cancellation_handlers
            elif exit.reason == "raise":
                targets = ordinary_handlers
            else:
                targets = []
            if not targets:
                pre_finally_exits.append(exit)
                continue
            for handler in targets:
                handler_state = exit.state.clone()
                handler_state.add_path(
                    f"exception edge L{statement.lineno} -> "
                    f"except L{handler.lineno} ({exit.reason})"
                )
                handler_region = (
                    "cancel-handler"
                    if handler in cancellation_handlers
                    else "handler"
                )
                self._enter_cleanup(handler_state, handler.lineno)
                flow = self._analyze_block(
                    handler.body, handler_state, handler_region
                )
                pre_finally_normal.extend(flow.normal)
                pre_finally_exits.extend(flow.exits)

        if not statement.finalbody:
            return _Flow(pre_finally_normal, pre_finally_exits)

        pre_finally_normal = _cap_states(pre_finally_normal)
        pre_finally_exits = _cap_exits(pre_finally_exits)
        final_normal = []
        final_exits = []
        for item in pre_finally_normal:
            item = item.clone()
            self._enter_cleanup(item, statement.lineno)
            flow = self._analyze_block(
                statement.finalbody, item, "finally"
            )
            final_normal.extend(flow.normal)
            final_exits.extend(flow.exits)
        for exit in pre_finally_exits:
            item = exit.state.clone()
            item.add_path(f"finally edge L{statement.lineno}")
            self._enter_cleanup(item, statement.lineno)
            flow = self._analyze_block(
                statement.finalbody, item, "finally"
            )
            for result in flow.normal:
                final_exits.append(
                    _Exit(result, exit.reason, exit.detail)
                )
            final_exits.extend(flow.exits)
        return _Flow(final_normal, final_exits)

    @staticmethod
    def _exception_terminals(node):
        if node is None:
            return set()
        if isinstance(node, ast.Name):
            return {node.id}
        if isinstance(node, ast.Attribute):
            return {node.attr}
        if isinstance(node, ast.Tuple):
            terminals = set()
            for element in node.elts:
                terminals.update(_Analyzer._exception_terminals(element))
            return terminals
        return {_expr_text(node)}

    def _handler_catches_cancellation(self, handler):
        if handler.type is None:
            return True
        terminals = self._exception_terminals(handler.type)
        return bool(terminals & _CANCELLATION_TERMINALS)

    def _handler_catches_non_cancellation(self, handler):
        if handler.type is None:
            return True
        terminals = self._exception_terminals(handler.type)
        return bool(terminals - {"CancelledError"})

    # ------------------------------------------------------------------
    # async with / shield scopes
    # ------------------------------------------------------------------

    def _analyze_with(
        self, items, index, state, region, is_async, statement
    ):
        if index == len(items):
            return self._analyze_block(statement.body, state, region)
        item = items[index]
        context_flow = self._eval_expr(item.context_expr, state, region)
        normal = []
        exits = list(context_flow.exits)
        for item_state in context_flow.normal:
            entered = item_state.clone()
            shield_scope = self._is_shield_scope(item.context_expr)
            if shield_scope:
                entered.shield += 1
                entered.add_path(
                    f"shield scope at L{item.context_expr.lineno}"
                )
            resource_keys = []
            call = self._acquire_call(item.context_expr)
            if call is not None:
                names = self._target_names(item.optional_vars)
                before = set(entered.resources)
                entered = self._bind_targets(
                    item.optional_vars, call, entered
                )
                resource_keys = names or [
                    key for key in entered.resources if key not in before
                ]
            flow = self._analyze_with(
                items,
                index + 1,
                entered,
                region,
                is_async,
                statement,
            )
            done_normal, done_exits = self._close_with(
                flow.normal,
                flow.exits,
                resource_keys,
                is_async,
                entered.shield > 0,
                statement,
                shield_scope,
            )
            normal.extend(done_normal)
            exits.extend(done_exits)
        return _Flow(normal, exits)

    def _close_with(
        self,
        normal_states,
        exit_states,
        resource_keys,
        is_async,
        shielded,
        statement,
        shield_scope,
    ):
        normal = []
        exits = []
        line = getattr(statement, "lineno", 0)
        for item in normal_states:
            done, cancel = self._close_with_state(
                item,
                resource_keys,
                is_async,
                shielded,
                line,
                shield_scope,
            )
            normal.append(done)
            if cancel is not None:
                exits.append(_Exit(cancel, "cancel"))
        for exit in exit_states:
            done, cancel = self._close_with_state(
                exit.state,
                resource_keys,
                is_async,
                shielded,
                line,
                shield_scope,
            )
            exits.append(_Exit(done, exit.reason, exit.detail))
            if cancel is not None:
                exits.append(_Exit(cancel, "cancel"))
        return normal, exits

    def _close_with_state(
        self,
        state,
        resource_keys,
        is_async,
        shielded,
        line,
        shield_scope,
    ):
        done = state.clone()
        cancel = None
        live_resources = []
        seen_groups = set()
        for key in resource_keys:
            resource = done.resources.get(key)
            if resource is None or resource.completed:
                continue
            group = tuple(sorted(resource.group))
            if group in seen_groups:
                continue
            seen_groups.add(group)
            live_resources.append(resource)
        if live_resources:
            if is_async and not shielded:
                for resource in live_resources:
                    self._complete_group(done, resource)
                done.add_path(f"implicit __aexit__ L{line} completed")
                cancel = state.clone()
                for resource in live_resources:
                    cancel_resource = cancel.resources.get(resource.key)
                    if cancel_resource is not None:
                        self._start_group(
                            cancel, cancel_resource, line, "implicit __aexit__"
                        )
                cancel.add_path(
                    "cancellation at implicit __aexit__ "
                    f"L{line}; cleanup started but not completed"
                )
            else:
                for resource in live_resources:
                    self._complete_group(done, resource)
                kind = "__aexit__" if is_async else "__exit__"
                done.add_path(f"implicit {kind} L{line} completed")
        if shield_scope:
            done.shield = max(0, done.shield - 1)
            if cancel is not None:
                cancel.shield = max(0, cancel.shield - 1)
        return done, cancel

    # ------------------------------------------------------------------
    # reporting
    # ------------------------------------------------------------------

    def _missing_text(self, resource):
        parts = []
        if resource.unawaited:
            line, call = resource.unawaited[-1]
            parts.append(
                f"async release {call} at L{line} was invoked without "
                "await, so completion was never observed"
            )
        if resource.started:
            line, call = resource.started[-1]
            parts.append(
                f"cleanup started at {call} L{line} but can be cancelled "
                "again; no shield completion evidence"
            )
        if resource.unknown:
            line, call = resource.unknown[-1]
            if resource.cleanup_entered:
                entered = resource.cleanup_entered[-1]
                parts.append(
                    f"cleanup started at L{entered} but unknown async "
                    f"helper {call} at L{line} may suspend before release "
                    "completion"
                )
            else:
                parts.append(
                    f"unknown async helper {call} at L{line} may suspend "
                    "before release completion"
                )
        if not parts:
            if resource.cleanup_entered:
                entered = resource.cleanup_entered[-1]
                parts.append(
                    f"cleanup started at L{entered} but no release adapter "
                    "completed; the resource may remain live"
                )
            else:
                parts.append(
                    "no release adapter completed on this path; the "
                    "resource may remain live"
                )
        return "; ".join(parts)

    def _add_finding(
        self,
        resource,
        missing,
        state,
        hazard_line,
        definite,
        uncertain,
    ):
        marker = (tuple(sorted(resource.group)), resource.lineno, missing)
        if marker in self._seen_findings:
            return
        self._seen_findings.add(marker)
        self.findings.append(
            _Finding(
                resource,
                missing,
                list(state.path),
                hazard_line or resource.lineno,
                definite,
                uncertain,
            )
        )

    def _report_state(self, state):
        for resource in state.live():
            missing = self._missing_text(resource)
            definite = bool(resource.started or resource.unawaited)
            uncertain = bool(resource.unknown or resource.external)
            if resource.started:
                hazard_line = resource.started[-1][0]
            elif resource.unknown:
                hazard_line = resource.unknown[-1][0]
            elif resource.unawaited:
                hazard_line = resource.unawaited[-1][0]
            else:
                hazard_line = resource.lineno
            self._add_finding(
                resource,
                missing,
                state,
                hazard_line,
                definite,
                uncertain,
            )

    def _issue(self):
        if not self.findings:
            return None
        lines = []
        for finding in self.findings[:5]:
            resource = finding.resource
            label = resource.display
            if len(resource.group) > 1:
                label = ", ".join(sorted(resource.group))
            if resource.lineno:
                where = (
                    f"resource {label!r} acquired at "
                    f"L{resource.lineno} via {resource.acquire}"
                )
            else:
                where = (
                    f"resource {label!r} (acquisition not "
                    "modeled; external or parameter)"
                )
            path = " -> ".join(finding.path[-10:])
            if not path:
                path = "function exit"
            lines.append(
                f"{where}; possible-leak path: {path}; "
                f"missing completion evidence: {finding.missing}"
            )
        if len(self.findings) > 5:
            lines.append(
                f"... and {len(self.findings) - 5} more resource path(s)"
            )
        definite = any(finding.definite for finding in self.findings)
        uncertain = any(finding.uncertain for finding in self.findings)
        severity = bandit.HIGH if definite else bandit.MEDIUM
        confidence = bandit.MEDIUM if uncertain else bandit.HIGH
        return bandit.Issue(
            severity=severity,
            confidence=confidence,
            cwe=issue.Cwe.IMPROPER_RESOURCE_SHUTDOWN,
            text=(
                "Async resource cleanup is not cancellation-safe:\n"
                + "\n".join(lines)
            ),
            lineno=self.findings[0].hazard_line or None,
        )

    def run(self):
        flow = self._analyze_block(self.function.body, _State(), "body")
        for exit in sorted(
            flow.exits, key=_exit_priority, reverse=True
        ):
            state = exit.state.clone()
            state.add_path(f"{exit.reason} exit")
            self._report_state(state)
        for normal in flow.normal:
            state = normal.clone()
            state.add_path("normal function exit")
            self._report_state(state)
        return self._issue()


def _merge_flow(first, second):
    return _Flow(
        list(first.normal) + list(second.normal),
        list(first.exits) + list(second.exits),
    )


@test.checks("AsyncFunctionDef")
@test.test_id("B114")
def async_resource_cleanup(context):
    """Check async resource cleanup across cancellation edges.

    This test only parses and walks the function AST.  It never imports or
    executes the code under inspection.
    """
    node = context.node
    if not isinstance(node, ast.AsyncFunctionDef):
        return None
    context_data = getattr(context, "_context", {}) or {}
    aliases = {}
    if isinstance(context_data, dict):
        aliases = context_data.get("import_aliases") or {}
    if not aliases:
        aliases = getattr(context, "import_aliases", None) or {}
    return _Analyzer(node, aliases).run()
