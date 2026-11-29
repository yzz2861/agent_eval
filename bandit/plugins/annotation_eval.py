#
# SPDX-License-Identifier: Apache-2.0
r"""
=====================================================
B616: Test for implicit evaluation of deferred annotations
=====================================================

This plugin detects consumption points where deferred annotations are
implicitly evaluated, for example by ``typing.get_type_hints()`` or by
``inspect.get_annotations(..., eval_str=True)``.

Annotations are plain metadata at definition time. With
``from __future__ import annotations`` (PEP 563) or with explicit string
forward references such as ``x: "SomeType"``, the annotation is stored as
a string and only evaluated later, when a resolution entry point such as
``typing.get_type_hints()`` is called. Backends that register third-party
objects (plugins, models, serializers) and later resolve their annotations
may therefore evaluate arbitrary expressions embedded in those annotations.

The check distinguishes definition-time annotations from deferred ones,
tracks objects flowing from module-level registries into resolution entry
points (including custom wrapper functions), and only considers an
explicitly allowed subset of type expressions (names, attributes,
subscripts, tuples, literals, and ``X | Y`` unions) as safely
interpretable. An unknown global resolution namespace (``globalns`` /
``localns`` that is not a statically known mapping) is never treated as
trusted. The analysis is purely static: annotations under inspection are
parsed, never executed.

:Example:

.. code-block:: none

    >> Issue: [B616:deferred_annotation_eval] Implicit evaluation of
       deferred annotations: object from registry 'PLUGIN_REGISTRY' reaches
       typing.get_type_hints, which evaluates annotation expressions.
       Severity: Medium   Confidence: High
       CWE: CWE-94 (https://cwe.mitre.org/data/definitions/94.html)
       Location: examples/deferred_annotation_eval.py:57:0

.. seealso::

     - https://cwe.mitre.org/data/definitions/94.html
     - https://peps.python.org/pep-0563/
     - https://docs.python.org/3/library/typing.html#typing.get_type_hints

.. versionadded:: 1.9.0

"""
import ast

import bandit
from bandit.core import issue
from bandit.core import test_properties as test
from bandit.core import utils

_GET_TYPE_HINTS = "typing.get_type_hints"
_GET_ANNOTATIONS = "inspect.get_annotations"

_REGISTRY_MUTATORS = frozenset(
    {"append", "add", "register", "update", "setdefault"}
)
_REGISTRY_ACCESSORS = frozenset(
    {"get", "pop", "items", "values", "keys", "setdefault"}
)

_MAX_SUBSET_DEPTH = 32


def _entry_point_name(call_node, aliases):
    """Return the qualified resolution entry point name, or None.

    inspect.get_annotations only evaluates annotations when called
    with eval_str=True.
    """
    qualname = utils.get_call_name(call_node, aliases)
    if qualname == _GET_TYPE_HINTS:
        return qualname
    if qualname == _GET_ANNOTATIONS:
        for keyword in call_node.keywords:
            if (
                keyword.arg == "eval_str"
                and isinstance(keyword.value, ast.Constant)
                and keyword.value.value
            ):
                return qualname
    return None


def _module_root(node):
    current = node
    while hasattr(current, "_bandit_parent"):
        current = current._bandit_parent
    return current if isinstance(current, ast.Module) else None


def _enclosing_function(node):
    current = getattr(node, "_bandit_parent", None)
    while current is not None:
        if isinstance(current, (ast.FunctionDef, ast.AsyncFunctionDef)):
            return current
        current = getattr(current, "_bandit_parent", None)
    return None


def _param_names(func_node):
    args = func_node.args
    names = [
        arg.arg
        for arg in list(args.posonlyargs)
        + list(args.args)
        + list(args.kwonlyargs)
    ]
    if args.vararg:
        names.append(args.vararg.arg)
    if args.kwarg:
        names.append(args.kwarg.arg)
    return names


def _target_names(target):
    if isinstance(target, ast.Name):
        yield target.id
    elif isinstance(target, (ast.Tuple, ast.List)):
        for element in target.elts:
            yield from _target_names(element)


def _registry_source(expr, registries):
    """Return the registry name if expr reads an object from a registry."""
    if isinstance(expr, ast.Name) and expr.id in registries:
        return expr.id
    if (
        isinstance(expr, ast.Subscript)
        and isinstance(expr.value, ast.Name)
        and expr.value.id in registries
    ):
        return expr.value.id
    if (
        isinstance(expr, ast.Call)
        and isinstance(expr.func, ast.Attribute)
        and isinstance(expr.func.value, ast.Name)
        and expr.func.value.id in registries
        and expr.func.attr in _REGISTRY_ACCESSORS
    ):
        return expr.func.value.id
    return None


class _ModuleFacts:
    """Statically derived facts about the module under inspection."""

    def __init__(self):
        self.has_future_annotations = False
        self.local_defs = {}
        self.registries = set()
        self.registry_aliases = {}
        self.literal_dicts = set()
        self.wrappers = set()


def _collect_module_facts(module_node, aliases):
    facts = _ModuleFacts()
    candidates = {}

    for node in ast.walk(module_node):
        if isinstance(node, ast.ImportFrom) and node.module == "__future__":
            if any(alias.name == "annotations" for alias in node.names):
                facts.has_future_annotations = True
        elif isinstance(
            node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)
        ):
            facts.local_defs.setdefault(node.name, node)
        elif isinstance(node, ast.Assign) and isinstance(
            node.value, (ast.Dict, ast.List, ast.Set, ast.Call)
        ):
            for target in node.targets:
                if isinstance(target, ast.Name):
                    candidates[target.id] = node.value
                    if isinstance(node.value, ast.Dict):
                        facts.literal_dicts.add(target.id)

    # A candidate container becomes a registry once objects are stored
    # into it or it is used as a registration decorator.
    for node in ast.walk(module_node):
        if isinstance(node, ast.Assign):
            for target in node.targets:
                if (
                    isinstance(target, ast.Subscript)
                    and isinstance(target.value, ast.Name)
                    and target.value.id in candidates
                ):
                    facts.registries.add(target.value.id)
        elif isinstance(node, ast.Call) and isinstance(
            node.func, ast.Attribute
        ):
            base = node.func.value
            if (
                isinstance(base, ast.Name)
                and base.id in candidates
                and node.func.attr in _REGISTRY_MUTATORS
            ):
                facts.registries.add(base.id)
        elif isinstance(
            node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)
        ):
            for decorator in node.decorator_list:
                deco = (
                    decorator.func
                    if isinstance(decorator, ast.Call)
                    else decorator
                )
                if (
                    isinstance(deco, ast.Attribute)
                    and isinstance(deco.value, ast.Name)
                    and deco.value.id in candidates
                ):
                    facts.registries.add(deco.value.id)
                elif isinstance(deco, ast.Name) and deco.id in candidates:
                    facts.registries.add(deco.id)

    # Names that receive objects read back out of a registry.
    for node in ast.walk(module_node):
        if isinstance(node, ast.Assign):
            registry = _registry_source(node.value, facts.registries)
            if registry:
                for target in node.targets:
                    for name in _target_names(target):
                        facts.registry_aliases[name] = registry
        elif isinstance(node, (ast.For, ast.AsyncFor)):
            registry = _registry_source(node.iter, facts.registries)
            if registry:
                for name in _target_names(node.target):
                    facts.registry_aliases[name] = registry

    # Custom resolution wrappers: functions whose body reaches a
    # resolution entry point, possibly through another wrapper.
    changed = True
    while changed:
        changed = False
        for node in ast.walk(module_node):
            if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            if node.name in facts.wrappers:
                continue
            for sub_node in ast.walk(node):
                if not isinstance(sub_node, ast.Call):
                    continue
                if _entry_point_name(sub_node, aliases) or (
                    utils.get_call_name(sub_node, aliases) in facts.wrappers
                ):
                    facts.wrappers.add(node.name)
                    changed = True
                    break

    return facts


def _is_safe_type_expr(node, depth=0):
    """Check node against the allowed type-expression subset.

    The subset covers names, attribute access, subscription, tuples and
    lists of those, literals, nested string forward references, and
    PEP 604 unions. Anything else (calls, operators, comprehensions,
    lambdas, ...) requires real evaluation and is not safely
    interpretable.
    """
    if depth > _MAX_SUBSET_DEPTH:
        return False
    if isinstance(node, ast.Name):
        return True
    if isinstance(node, ast.Constant):
        if isinstance(node.value, str):
            return _is_safe_annotation_string(node.value, depth + 1)
        return node.value is None or isinstance(
            node.value, (bool, int, float, complex, bytes, type(Ellipsis))
        )
    if isinstance(node, ast.Attribute):
        return _is_safe_type_expr(node.value, depth + 1)
    if isinstance(node, ast.Subscript):
        return _is_safe_type_expr(
            node.value, depth + 1
        ) and _is_safe_type_expr(node.slice, depth + 1)
    if isinstance(node, (ast.Tuple, ast.List)):
        return all(
            _is_safe_type_expr(element, depth + 1) for element in node.elts
        )
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.BitOr):
        return _is_safe_type_expr(
            node.left, depth + 1
        ) and _is_safe_type_expr(node.right, depth + 1)
    return False


def _is_safe_annotation_string(source, depth=0):
    """Statically parse a deferred annotation string, never execute it."""
    try:
        parsed = ast.parse(source, mode="eval")
    except (SyntaxError, ValueError, MemoryError, RecursionError):
        return False
    return _is_safe_type_expr(parsed.body, depth)


def _deferred_annotations(def_node, has_future_annotations):
    """Collect annotations of def_node that are evaluated lazily."""
    annotations = []
    if isinstance(def_node, ast.ClassDef):
        for stmt in def_node.body:
            if isinstance(stmt, ast.AnnAssign):
                annotations.append(stmt.annotation)
    else:
        args = def_node.args
        for arg in (
            list(args.posonlyargs) + list(args.args) + list(args.kwonlyargs)
        ):
            if arg.annotation is not None:
                annotations.append(arg.annotation)
        for arg in (args.vararg, args.kwarg):
            if arg is not None and arg.annotation is not None:
                annotations.append(arg.annotation)
        if def_node.returns is not None:
            annotations.append(def_node.returns)

    deferred = []
    for annotation in annotations:
        if has_future_annotations:
            # PEP 563: every annotation is stored as a string.
            deferred.append((annotation, annotation))
        elif isinstance(annotation, ast.Constant) and isinstance(
            annotation.value, str
        ):
            # Explicit string forward reference.
            deferred.append((annotation, annotation.value))
    return deferred


def _unsafe_deferred_annotations(def_node, has_future_annotations):
    """Return deferred annotations outside the safe subset."""
    unsafe = []
    for node, payload in _deferred_annotations(
        def_node, has_future_annotations
    ):
        if isinstance(payload, str):
            safe = _is_safe_annotation_string(payload)
        else:
            safe = _is_safe_type_expr(payload)
        if not safe:
            unsafe.append(node)
    return unsafe


def _unparse(node):
    try:
        return ast.unparse(node)
    except Exception:  # pragma: no cover - defensive
        return repr(node)


def _call_arg(call_node, position, keyword):
    if len(call_node.args) > position:
        return call_node.args[position]
    for kw in call_node.keywords:
        if kw.arg == keyword:
            return kw.value
    return None


def _is_trusted_namespace(expr, facts):
    if isinstance(expr, ast.Dict):
        return True
    if isinstance(expr, ast.Name) and expr.id in facts.literal_dicts:
        return True
    return False


def _classify_provenance(expr, facts, local_params):
    if isinstance(expr, ast.Name):
        name = expr.id
        if name in facts.registry_aliases:
            return ("registry", facts.registry_aliases[name])
        if name in facts.local_defs:
            return ("local", name)
        if name in local_params:
            return ("parameter", name)
        return ("unknown", name)
    registry = _registry_source(expr, facts.registries)
    if registry:
        return ("registry", registry)
    return ("unknown", _unparse(expr))


@test.checks("Call")
@test.test_id("B616")
def deferred_annotation_eval(context):
    """Check for implicit evaluation of deferred annotations.

    Flags resolution entry points (typing.get_type_hints,
    inspect.get_annotations with eval_str=True, and module-local wrapper
    functions around them) when the resolved object comes from a registry
    of third-party objects, when its deferred annotations fall outside the
    safely interpretable type-expression subset, or when the resolution
    namespace is not statically known.
    """
    node = context.node
    aliases = context.import_aliases or {}

    module_node = _module_root(node)
    if module_node is None:
        return

    entry_point = _entry_point_name(node, aliases)
    qualname = None
    if entry_point is None:
        qualname = utils.get_call_name(node, aliases)
        if not qualname or "." in qualname:
            return

    facts = _collect_module_facts(module_node, aliases)

    if entry_point is not None:
        target = _call_arg(node, 0, "obj")
        consumer = entry_point
    else:
        if qualname not in facts.wrappers:
            return
        wrapper_def = facts.local_defs.get(qualname)
        keyword = None
        if wrapper_def is not None:
            params = _param_names(wrapper_def)
            keyword = params[0] if params else None
        target = _call_arg(node, 0, keyword)
        consumer = qualname

    if target is None:
        return

    issues = []

    enclosing = _enclosing_function(node)
    local_params = set(_param_names(enclosing)) if enclosing else set()
    kind, detail = _classify_provenance(target, facts, local_params)

    if (
        kind == "parameter"
        and enclosing is not None
        and enclosing.name in facts.wrappers
    ):
        # The object only flows through a resolution wrapper; the real
        # consumption points are the wrapper's call sites, which are
        # checked individually.
        pass
    elif kind == "registry":
        issues.append(
            (
                bandit.HIGH,
                "Implicit evaluation of deferred annotations: object from "
                "registry '%s' reaches %s, which evaluates annotation "
                "expressions; missing trust premise: annotations of "
                "third-party objects were not verified against the safe "
                "type-expression subset and no trusted resolution "
                "namespace is established." % (detail, consumer),
            )
        )
    elif kind == "local":
        def_node = facts.local_defs.get(detail)
        if def_node is not None:
            unsafe = _unsafe_deferred_annotations(
                def_node, facts.has_future_annotations
            )
            if unsafe:
                rendered = ", ".join(
                    "'%s'" % _unparse(annotation) for annotation in unsafe
                )
                issues.append(
                    (
                        bandit.HIGH,
                        "Call to %s implicitly evaluates deferred "
                        "annotation(s) of '%s' at this point; annotation "
                        "%s is outside the safely interpretable "
                        "type-expression subset."
                        % (consumer, detail, rendered),
                    )
                )
    elif kind != "parameter":
        issues.append(
            (
                bandit.MEDIUM,
                "Call to %s may implicitly evaluate deferred annotations "
                "of an object with unknown provenance (%s); missing trust "
                "premise: a known definition source or an explicit "
                "trusted resolution namespace." % (consumer, detail),
            )
        )

    # An unknown global resolution namespace cannot be trusted.
    if entry_point == _GET_TYPE_HINTS:
        for keyword in node.keywords:
            if keyword.arg in ("globalns", "localns") and not (
                isinstance(keyword.value, ast.Constant)
                and keyword.value.value is None
            ):
                if not _is_trusted_namespace(keyword.value, facts):
                    issues.append(
                        (
                            bandit.MEDIUM,
                            "Call to %s resolves annotations with a %s "
                            "namespace that is not statically known; an "
                            "unknown resolution namespace cannot be "
                            "trusted." % (consumer, keyword.arg),
                        )
                    )

    if not issues:
        return

    confidence, text = issues[0]
    return bandit.Issue(
        severity=bandit.MEDIUM,
        confidence=confidence,
        text=text,
        cwe=issue.Cwe.CODE_INJECTION,
        lineno=node.lineno,
    )
