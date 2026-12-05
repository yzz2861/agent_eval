"""Explicit fragment caching with explainable invalidation.

Templates opt in with the ``fragment_cache`` tag::

    {% fragment_cache "fixed_strata" depends=catalog_version context=["tenant"] %}
    ...
    {% endfragment_cache %}

A hit requires the same logical block, compiled fragment artifact, declared
dependencies, context variables read by the fragment, and template artifacts
reachable through includes and ``super()`` inheritance.

Unknown custom filters/tests are treated as potentially side-effecting and
bypass the cache by default so their calls are never skipped.
"""

from __future__ import annotations

import hashlib
import json
import threading
import time
import typing as t
from dataclasses import dataclass
from dataclasses import field

from . import nodes
from .compiler import DependencyFinderVisitor
from .ext import Extension
from .filters import FILTERS as BUILTIN_FILTERS
from .meta import find_undeclared_variables
from .runtime import Context
from .runtime import Undefined
from .tests import TESTS as BUILTIN_TESTS
from .visitor import NodeTransformer
from .visitor import NodeVisitor

if t.TYPE_CHECKING:
    from .environment import Environment

__all__ = [
    "CacheDecision",
    "FragmentCache",
    "FragmentCacheExtension",
    "format_decision",
    "fingerprint_value",
    "install_fragment_cache",
]

SCHEMA_VERSION = "jinja2.fragment-cache/1"
_OPTION_NAMES = frozenset({"depends", "context", "pure_filters"})


@dataclass
class CacheDecision:
    seq: int
    block: str
    key: str
    outcome: t.Literal["hit", "recompute", "bypass"]
    reasons: list[str]
    fingerprint: dict[str, str] = field(default_factory=dict)
    changed: list[dict[str, str]] = field(default_factory=list)
    output_chars: int = 0
    recorded_at: float = field(default_factory=time.monotonic)


@dataclass
class CacheEntry:
    output: t.Any
    fingerprint: dict[str, str]
    seq: int


def fingerprint_value(value: t.Any) -> str:
    canonical = _canonical_value(value)
    payload = json.dumps(
        canonical,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
        default=str,
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def callable_digest(value: t.Any) -> str:
    code = getattr(value, "__code__", None)
    if code is not None:
        payload = (
            getattr(value, "__module__", type(value).__module__),
            getattr(value, "__qualname__", type(value).__qualname__),
            code.co_filename,
            code.co_firstlineno,
            code.co_name,
            code.co_argcount,
            code.co_kwonlyargcount,
            code.co_code.hex(),
            tuple(code.co_names),
            tuple(code.co_varnames),
        )
        return "callable:" + fingerprint_value(payload)
    return "object:" + fingerprint_value(
        (type(value).__module__, type(value).__qualname__, repr(value))
    )


def template_artifact_digest(environment: Environment, name: t.Any) -> str:
    if not isinstance(name, str):
        return "dynamic-name:" + fingerprint_value(name)
    loader = getattr(environment, "loader", None)
    if loader is None:
        return "template-name:" + fingerprint_value(name)
    try:
        source, _filename, _uptodate = loader.get_source(environment, name)
    except Exception as exc:
        return f"template-error:{type(exc).__name__}:{fingerprint_value(str(exc))}"
    return "template-source:" + fingerprint_value((name, source))


def template_target_digest(environment: Environment, target: t.Any) -> str:
    if isinstance(target, (list, tuple)):
        return "template-list:" + fingerprint_value(
            [template_target_digest(environment, item) for item in target]
        )
    return template_artifact_digest(environment, target)


def block_function_digest(environment: Environment, func: t.Any) -> str:
    globals_map = getattr(func, "__globals__", None)
    owner = globals_map.get("__jinja_template__") if globals_map else None
    owner_name = getattr(owner, "name", None)
    if owner_name:
        return "block-owner:" + template_artifact_digest(environment, owner_name)
    code = getattr(func, "__code__", None)
    if code is not None:
        return "block-code:" + fingerprint_value(
            (
                getattr(func, "__name__", code.co_name),
                code.co_firstlineno,
                code.co_code.hex(),
                tuple(code.co_names),
                tuple(code.co_varnames),
            )
        )
    return "block-object:" + fingerprint_value(repr(func))


def component_label(component: str) -> str:
    labels = {
        "schema": "缓存协议版本",
        "block_artifact": "声明片段的块模板编译产物",
        "render_config": "渲染配置（自动转义、语法、异步模式）",
        "declared_dependencies": "显式声明的 depends 依赖值",
        "context_constraints": "显式声明的 context 约束",
        "pure_filters_option": "运行时 pure_filters 声明",
        "template:own": "当前模板产物",
        "inheritance:super-chain": "继承 super 调用链中的父块模板产物",
    }
    if component in labels:
        return labels[component]
    if component.startswith("context_constraint:"):
        return f"显式上下文约束 `{component.split(':', 1)[1]}`"
    if component.startswith("context_variable:"):
        return f"片段引用的渲染上下文变量 `{component.split(':', 1)[1]}`"
    if component.startswith("include:"):
        return f"第 {component.split(':', 1)[1]} 个 include 的模板产物或动态目标"
    if component.startswith("callable:filter:"):
        return f"过滤器 `{component.rsplit(':', 1)[1]}` 的实现产物"
    if component.startswith("callable:test:"):
        return f"测试 `{component.rsplit(':', 1)[1]}` 的实现产物"
    return component


def format_decision(decision: CacheDecision) -> str:
    lines = [f"#{decision.seq} [{decision.outcome}] {decision.block}"]
    lines.extend(f"  - {reason}" for reason in decision.reasons)
    if decision.changed:
        lines.append("  changed components:")
        for change in decision.changed:
            lines.append(
                f"    {change['component']}: {change['previous'][:12]} -> "
                f"{change['current'][:12]}"
            )
    if decision.fingerprint:
        lines.append("  fingerprints:")
        for component, digest in decision.fingerprint.items():
            lines.append(f"    {component}={digest[:12]}")
    return "\n".join(lines)


class FragmentCache:
    def __init__(
        self,
        *,
        name: str = "fragment-cache",
        max_entries: int = 512,
        pure_filters: t.Iterable[str] = (),
        unsafe_filters: t.Iterable[str] = (),
        unknown_callables: t.Literal["bypass", "cache"] = "bypass",
    ) -> None:
        self.name = name
        self.max_entries = max_entries
        self.pure_filters = frozenset(pure_filters)
        self.unsafe_filters = frozenset(unsafe_filters)
        self.unknown_callables = unknown_callables
        self._entries: dict[str, CacheEntry] = {}
        self._events: list[CacheDecision] = []
        self._lock = threading.RLock()
        self._sequence = 0
        self.hits = 0
        self.recomputes = 0
        self.bypasses = 0

    def next_sequence(self) -> int:
        with self._lock:
            self._sequence += 1
            return self._sequence

    def lookup(
        self, key: str, fingerprint: dict[str, str]
    ) -> tuple[CacheEntry | None, list[dict[str, str]]]:
        with self._lock:
            entry = self._entries.get(key)
            if entry is None:
                return None, [
                    {
                        "component": "cache-entry",
                        "label": "缓存条目",
                        "previous": "<absent>",
                        "current": fingerprint_value(key),
                    }
                ]
            changed: list[dict[str, str]] = []
            for component in sorted(set(entry.fingerprint) | set(fingerprint)):
                previous = entry.fingerprint.get(component)
                current = fingerprint.get(component)
                if previous != current:
                    changed.append(
                        {
                            "component": component,
                            "label": component_label(component),
                            "previous": previous or "<absent>",
                            "current": current or "<absent>",
                        }
                    )
            return (entry if not changed else None), changed

    def store(
        self, key: str, output: t.Any, fingerprint: dict[str, str], seq: int
    ) -> None:
        with self._lock:
            if self.max_entries > 0 and len(self._entries) >= self.max_entries:
                oldest = next(iter(self._entries))
                del self._entries[oldest]
            self._entries[key] = CacheEntry(output, fingerprint, seq)

    def record(self, decision: CacheDecision) -> None:
        with self._lock:
            self._events.append(decision)
            if len(self._events) > 2000:
                del self._events[: len(self._events) - 2000]
            if decision.outcome == "hit":
                self.hits += 1
            elif decision.outcome == "bypass":
                self.bypasses += 1
            else:
                self.recomputes += 1

    def events(self) -> list[CacheDecision]:
        with self._lock:
            return list(self._events)

    def clear(self) -> None:
        with self._lock:
            self._entries.clear()
            self._events.clear()
            self.hits = self.recomputes = self.bypasses = 0
            self._sequence = 0

    def format_log(self) -> str:
        return "\n\n".join(format_decision(event) for event in self.events())


class _FragmentDependencyVisitor(NodeVisitor):
    def __init__(self) -> None:
        self.uses_super = False
        self.nested_cache = False
        self.includes: list[nodes.Include] = []

    def visit_Name(self, node: nodes.Name) -> None:
        if node.ctx == "load" and node.name == "super":
            self.uses_super = True
        self.generic_visit(node)

    def visit_Include(self, node: nodes.Include) -> None:
        self.includes.append(node)
        self.generic_visit(node)

    def visit_CallBlock(self, node: nodes.CallBlock) -> None:
        target = node.call.node
        if (
            isinstance(target, nodes.ExtensionAttribute)
            and target.name == "_cache_block"
        ):
            self.nested_cache = True
        self.generic_visit(node)


@dataclass(frozen=True)
class FragmentAnalysis:
    artifact: str
    variables: tuple[str, ...]
    filters: tuple[str, ...]
    tests: tuple[str, ...]
    includes: tuple[dict[str, t.Any], ...]
    include_nodes: tuple[nodes.Expr, ...]
    uses_super: bool
    nested_cache: bool


def _canonical_value(value: t.Any) -> t.Any:
    if isinstance(value, nodes.Node):
        result: dict[str, t.Any] = {"__node__": type(value).__name__}
        for field_name in value.fields:
            result[field_name] = _canonical_value(getattr(value, field_name))
        return result
    if value is None or isinstance(value, (str, bool, int)):
        return value
    if isinstance(value, float):
        return repr(value)
    if isinstance(value, bytes):
        return {"__bytes_sha256__": hashlib.sha256(value).hexdigest()}
    if isinstance(value, Undefined):
        return {
            "__undefined__": type(value).__name__,
            "name": getattr(value, "_undefined_name", None),
        }
    if isinstance(value, t.Mapping):
        return {
            fingerprint_value(key): _canonical_value(item)
            for key, item in value.items()
        }
    if isinstance(value, (list, tuple)):
        return [_canonical_value(item) for item in value]
    if isinstance(value, (set, frozenset)):
        return sorted(
            (_canonical_value(item) for item in value),
            key=lambda item: fingerprint_value(item),
        )
    if callable(value):
        return {"__callable__": callable_digest(value)}
    return {
        "__type__": f"{type(value).__module__}.{type(value).__qualname__}",
        "__repr__": repr(value),
    }


def _template_ref_info(template: nodes.Expr) -> dict[str, t.Any]:
    if isinstance(template, nodes.Const) and isinstance(template.value, str):
        return {"kind": "const", "name": template.value}
    if isinstance(template, (nodes.List, nodes.Tuple)) and all(
        isinstance(item, nodes.Const) and isinstance(item.value, str)
        for item in template.items
    ):
        return {
            "kind": "const-list",
            "names": tuple(item.value for item in template.items),
        }
    return {"kind": "dynamic"}


class _RuntimeFilterTransformer(NodeTransformer):
    """Keep non-builtin filters in the runtime call path.

    Jinja's optimizer may constant-fold a filter whose arguments are all
    constants.  Replacing an untrusted filter node with an explicit extension
    call prevents that compile-time evaluation and preserves the normal
    context/async filter invocation rules through ``Environment.call_filter``.
    """

    def __init__(
        self, extension: FragmentCacheExtension, safe_names: frozenset[str] | set[str]
    ) -> None:
        self.extension = extension
        self.safe_names = set(safe_names)

    def visit_Filter(self, node: nodes.Filter) -> nodes.Node:
        transformed = t.cast(nodes.Filter, self.generic_visit(node))
        if transformed.node is None or transformed.name in self.safe_names:
            return transformed

        target = self.extension.attr("_call_filter_runtime", lineno=transformed.lineno)
        return nodes.Call(
            target,
            [
                nodes.ContextReference(lineno=transformed.lineno),
                nodes.Const(transformed.name, lineno=transformed.lineno),
                transformed.node,
                *transformed.args,
            ],
            transformed.kwargs,
            transformed.dyn_args,
            transformed.dyn_kwargs,
            lineno=transformed.lineno,
        )


def analyze_fragment(
    environment: Environment,
    body: list[nodes.Node],
    lineno: int,
    name: str | None,
    safe_filter_names: set[str] | None = None,
    extension: FragmentCacheExtension | None = None,
) -> FragmentAnalysis:
    visitor = _FragmentDependencyVisitor()
    for statement in body:
        visitor.visit(statement)

    callable_visitor = DependencyFinderVisitor()
    for statement in body:
        callable_visitor.visit(statement)

    if safe_filter_names is not None and extension is not None:
        transformer = _RuntimeFilterTransformer(extension, safe_filter_names)
        body[:] = [transformer.visit(statement) for statement in body]

    synthetic = nodes.Template(list(body), lineno=lineno)
    synthetic.set_environment(environment)
    special_runtime_names = {"super", "self", "caller", "loop"}
    variables = tuple(
        sorted(
            name
            for name in find_undeclared_variables(synthetic)
            if name not in special_runtime_names
        )
    )

    try:
        generated = environment.compile(
            synthetic,
            name=name or "<fragment-artifact>",
            raw=True,
            optimized=environment.optimized,
        )
        artifact = "generated-code:" + hashlib.sha256(generated.encode()).hexdigest()
    except Exception:
        artifact = "ast:" + fingerprint_value(_canonical_value(synthetic))

    return FragmentAnalysis(
        artifact=artifact,
        variables=variables,
        filters=tuple(sorted(callable_visitor.filters)),
        tests=tuple(sorted(callable_visitor.tests)),
        includes=tuple(_template_ref_info(item.template) for item in visitor.includes),
        include_nodes=tuple(item.template for item in visitor.includes),
        uses_super=visitor.uses_super,
        nested_cache=visitor.nested_cache,
    )


def _name_set(value: t.Any) -> set[str]:
    if value is None:
        return set()
    if isinstance(value, str):
        return {value}
    if isinstance(value, (list, tuple, set, frozenset)):
        return {str(item) for item in value if isinstance(item, str)}
    return {str(value)}


def _static_string_names(node: nodes.Expr | None) -> set[str]:
    if node is None:
        return set()
    if isinstance(node, nodes.Const) and isinstance(node.value, (list, tuple)):
        return {str(item) for item in node.value if isinstance(item, str)}
    if isinstance(node, (nodes.List, nodes.Tuple)):
        return {
            item.value
            for item in node.items
            if isinstance(item, nodes.Const) and isinstance(item.value, str)
        }
    return set()


def build_fingerprint(
    context: Context,
    spec: dict[str, t.Any],
    depends_value: t.Any,
    context_value: t.Any,
    pure_filters_value: t.Any,
    include_targets: t.Any,
    super_ref: t.Any,
) -> dict[str, str]:
    environment = context.environment
    fingerprint: dict[str, str] = {}
    fingerprint["schema"] = fingerprint_value(SCHEMA_VERSION)
    fingerprint["block_artifact"] = str(spec["artifact"])
    fingerprint["render_config"] = fingerprint_value(
        {
            "autoescape": context.eval_ctx.autoescape,
            "block_start_string": environment.block_start_string,
            "block_end_string": environment.block_end_string,
            "variable_start_string": environment.variable_start_string,
            "variable_end_string": environment.variable_end_string,
            "is_async": environment.is_async,
            "optimized": environment.optimized,
        }
    )
    fingerprint["declared_dependencies"] = fingerprint_value(depends_value)
    fingerprint["pure_filters_option"] = fingerprint_value(
        _name_set(pure_filters_value)
    )

    if context_value is not None:
        if isinstance(context_value, (list, tuple)) and all(
            isinstance(name, str) for name in context_value
        ):
            for name in context_value:
                fingerprint[f"context_constraint:{name}"] = fingerprint_value(
                    context.resolve(name)
                )
        elif isinstance(context_value, t.Mapping):
            fingerprint["context_constraints"] = fingerprint_value(dict(context_value))
        else:
            fingerprint["context_constraints"] = fingerprint_value(context_value)

    for name in spec.get("variables", ()):
        fingerprint[f"context_variable:{name}"] = fingerprint_value(
            context.resolve(name)
        )

    own_name = context.name or spec.get("template")
    if own_name:
        fingerprint["template:own"] = template_artifact_digest(environment, own_name)

    if isinstance(include_targets, (list, tuple)):
        for index, target in enumerate(include_targets):
            fingerprint[f"include:{index}"] = fingerprint_value(
                (target, template_target_digest(environment, target))
            )

    stack = getattr(super_ref, "_stack", None)
    if isinstance(stack, (list, tuple)):
        fingerprint["inheritance:super-chain"] = fingerprint_value(
            [block_function_digest(environment, func) for func in stack]
        )
    elif spec.get("uses_super"):
        fingerprint["inheritance:super-chain"] = "unresolved-super-reference"

    for name in spec.get("filters", ()):
        func = environment.filters.get(name)
        fingerprint[f"callable:filter:{name}"] = (
            callable_digest(func) if func is not None else "missing-filter"
        )
    for name in spec.get("tests", ()):
        func = environment.tests.get(name)
        fingerprint[f"callable:test:{name}"] = (
            callable_digest(func) if func is not None else "missing-test"
        )

    return fingerprint


class FragmentCacheExtension(Extension):
    tags = {"fragment_cache"}

    def __init__(self, environment: Environment) -> None:
        super().__init__(environment)
        if not hasattr(environment, "fragment_cache"):
            environment.fragment_cache = FragmentCache()  # type: ignore[attr-defined]

    def parse(self, parser: t.Any) -> nodes.Node:
        tag_token = next(parser.stream)
        lineno = tag_token.lineno
        name_expr = parser.parse_expression()
        options: dict[str, nodes.Expr] = {}
        while parser.stream.current.type != "block_end":
            if parser.stream.current.type == "comma":
                next(parser.stream)
            key_token = parser.stream.expect("name")
            option_name = key_token.value
            if option_name not in _OPTION_NAMES:
                parser.fail(
                    f"unknown fragment_cache option {option_name!r}; supported: "
                    "depends, context, pure_filters",
                    key_token.lineno,
                )
            parser.stream.expect("assign")
            options[option_name] = parser.parse_expression()
            if parser.stream.current.type == "comma":
                next(parser.stream)

        body = parser.parse_statements(("name:endfragment_cache",), drop_needle=True)

        cache = getattr(self.environment, "fragment_cache", None)
        cache_pure = getattr(cache, "pure_filters", frozenset())
        safe_filters = (
            set(BUILTIN_FILTERS)
            | {str(name) for name in cache_pure}
            | _static_string_names(options.get("pure_filters"))
        )
        analysis = analyze_fragment(
            self.environment,
            body,
            lineno,
            parser.name,
            safe_filter_names=safe_filters,
            extension=self,
        )

        spec = {
            "version": SCHEMA_VERSION,
            "template": parser.name or "<string>",
            "lineno": lineno,
            "artifact": analysis.artifact,
            "variables": analysis.variables,
            "filters": analysis.filters,
            "tests": analysis.tests,
            "includes": analysis.includes,
            "uses_super": analysis.uses_super,
            "nested_cache": analysis.nested_cache,
        }

        args: list[nodes.Expr] = [
            nodes.ContextReference(lineno=lineno),
            nodes.Const(spec, lineno=lineno),
            name_expr,
            options.get("depends", nodes.Const(None, lineno=lineno)),
            options.get("context", nodes.Const(None, lineno=lineno)),
            options.get("pure_filters", nodes.List([], lineno=lineno)),
            (
                nodes.List(list(analysis.include_nodes), lineno=lineno)
                if analysis.include_nodes
                else nodes.Const((), lineno=lineno)
            ),
            (
                nodes.Name("super", "load", lineno=lineno)
                if analysis.uses_super
                else nodes.Const(None, lineno=lineno)
            ),
        ]
        call = self.call_method("_cache_block", args, lineno=lineno)
        return nodes.CallBlock(call, [], [], body, lineno=lineno)

    def _cache_manager(self, context: Context) -> FragmentCache:
        cache = getattr(context.environment, "fragment_cache", None)
        if not isinstance(cache, FragmentCache):
            cache = FragmentCache()
            context.environment.fragment_cache = cache  # type: ignore[attr-defined]
        return cache

    def _call_filter_runtime(
        self,
        context: Context,
        name: str,
        value: t.Any,
        *args: t.Any,
        **kwargs: t.Any,
    ) -> t.Any:
        return context.environment.call_filter(
            name,
            value,
            list(args),
            kwargs,
            context=context,
            eval_ctx=context.eval_ctx,
        )

    @staticmethod
    def _block_label(name: t.Any) -> str:
        if isinstance(name, str):
            return name
        return f"dynamic-{fingerprint_value(name)[:12]}"

    def _unsafe_callables(
        self, cache: FragmentCache, spec: dict[str, t.Any], pure_value: t.Any
    ) -> list[str]:
        declared_pure = cache.pure_filters | _name_set(pure_value)
        unsafe: list[str] = []
        for kind, names, builtins in (
            ("filter", spec.get("filters", ()), BUILTIN_FILTERS),
            ("test", spec.get("tests", ()), BUILTIN_TESTS),
        ):
            for raw_name in names:
                name = str(raw_name)
                if name in cache.unsafe_filters:
                    unsafe.append(f"{kind} {name!r} is explicitly unsafe")
                elif name not in builtins and name not in declared_pure:
                    unsafe.append(
                        f"{kind} {name!r} is not declared pure "
                        "and may have side effects"
                    )
        return unsafe

    def _prepare(
        self,
        context: Context,
        spec: dict[str, t.Any],
        name: t.Any,
        depends_value: t.Any,
        context_value: t.Any,
        pure_filters_value: t.Any,
        include_targets: t.Any,
        super_ref: t.Any,
    ) -> tuple[
        FragmentCache,
        int,
        str,
        str,
        list[str],
        dict[str, str] | None,
        CacheEntry | None,
        list[dict[str, str]],
    ]:
        cache = self._cache_manager(context)
        seq = cache.next_sequence()
        label = self._block_label(name)
        template_name = context.name or spec.get("template") or "<string>"
        key = f"{cache.name}|{template_name}|{label}"
        unsafe = self._unsafe_callables(cache, spec, pure_filters_value)

        if spec.get("nested_cache") or (unsafe and cache.unknown_callables == "bypass"):
            return cache, seq, label, key, unsafe, None, None, []

        fingerprint = build_fingerprint(
            context,
            spec,
            depends_value,
            context_value,
            pure_filters_value,
            include_targets,
            super_ref,
        )
        entry, changed = cache.lookup(key, fingerprint)
        return cache, seq, label, key, unsafe, fingerprint, entry, changed

    @staticmethod
    def _record(
        cache: FragmentCache,
        seq: int,
        block: str,
        key: str,
        outcome: t.Literal["hit", "recompute", "bypass"],
        reasons: list[str],
        fingerprint: dict[str, str] | None = None,
        changed: list[dict[str, str]] | None = None,
        output: t.Any = None,
    ) -> CacheDecision:
        decision = CacheDecision(
            seq=seq,
            block=block,
            key=key,
            outcome=outcome,
            reasons=reasons,
            fingerprint=fingerprint or {},
            changed=changed or [],
            output_chars=len(output) if isinstance(output, str) else 0,
        )
        cache.record(decision)
        return decision

    def _bypass_reasons(self, spec: dict[str, t.Any], unsafe: list[str]) -> list[str]:
        reasons: list[str] = []
        if spec.get("nested_cache"):
            reasons.append(
                "外层片段包含另一个显式缓存块；为保留内层失效和副作用语义，"
                "外层直接渲染、不使用缓存。"
            )
        if unsafe:
            reasons.append(
                "未声明为纯函数的过滤器/测试："
                + "; ".join(unsafe)
                + "。默认旁路缓存，使每次渲染仍执行这些调用，避免副作用被跳过。"
            )
        return reasons

    def _hit_reasons(self, fingerprint: dict[str, str]) -> list[str]:
        groups = sorted({component_label(component) for component in fingerprint})
        return [
            f"命中 {len(fingerprint)} 个指纹组件：块模板产物、依赖值、上下文约束、"
            "模板/include/super 产物及可调用对象实现均一致。",
            "参与比对的约束：" + "、".join(groups),
        ]

    def _miss_reasons(self, block: str, changed: list[dict[str, str]]) -> list[str]:
        if not changed or changed[0]["component"] == "cache-entry":
            return [f"重算 `{block}`：缓存中还没有该逻辑块的已确认产物。"]
        reasons = [f"重算 `{block}`：缓存键中的输出约束发生变化。"]
        for change in changed:
            reasons.append(
                f"  - {change['label']}：{change['previous'][:12]} → "
                f"{change['current'][:12]}。"
            )
        return reasons

    def _cache_block(
        self, context: Context, *args: t.Any, caller: t.Callable[..., t.Any]
    ) -> t.Any:
        if context.environment.is_async:
            return self._async_cache_block(context, *args, caller=caller)
        return self._sync_cache_block(context, *args, caller=caller)

    def _sync_cache_block(
        self,
        context: Context,
        spec: dict[str, t.Any],
        name: t.Any,
        depends_value: t.Any,
        context_value: t.Any,
        pure_filters_value: t.Any,
        include_targets: t.Any,
        super_ref: t.Any,
        caller: t.Callable[[], t.Any],
    ) -> t.Any:
        prepared = self._prepare(
            context,
            spec,
            name,
            depends_value,
            context_value,
            pure_filters_value,
            include_targets,
            super_ref,
        )
        cache, seq, label, key, _unsafe, fingerprint, entry, changed = prepared

        if fingerprint is None:
            decision = self._record(
                cache,
                seq,
                label,
                key,
                "bypass",
                self._bypass_reasons(spec, _unsafe),
            )
            output = caller()
            decision.output_chars = len(output) if isinstance(output, str) else 0
            return output

        if entry is not None:
            self._record(
                cache,
                seq,
                label,
                key,
                "hit",
                self._hit_reasons(fingerprint),
                fingerprint=fingerprint,
                output=entry.output,
            )
            return entry.output

        output = caller()
        cache.store(key, output, fingerprint, seq)
        decision = self._record(
            cache,
            seq,
            label,
            key,
            "recompute",
            self._miss_reasons(label, changed),
            fingerprint=fingerprint,
            changed=changed,
            output=output,
        )
        decision.output_chars = len(output) if isinstance(output, str) else 0
        return output

    async def _async_cache_block(
        self,
        context: Context,
        spec: dict[str, t.Any],
        name: t.Any,
        depends_value: t.Any,
        context_value: t.Any,
        pure_filters_value: t.Any,
        include_targets: t.Any,
        super_ref: t.Any,
        caller: t.Callable[[], t.Awaitable[t.Any] | t.Any],
    ) -> t.Any:
        prepared = self._prepare(
            context,
            spec,
            name,
            depends_value,
            context_value,
            pure_filters_value,
            include_targets,
            super_ref,
        )
        cache, seq, label, key, _unsafe, fingerprint, entry, changed = prepared

        if fingerprint is None:
            decision = self._record(
                cache,
                seq,
                label,
                key,
                "bypass",
                self._bypass_reasons(spec, _unsafe),
            )
            output = await caller()
            decision.output_chars = len(output) if isinstance(output, str) else 0
            return output

        if entry is not None:
            self._record(
                cache,
                seq,
                label,
                key,
                "hit",
                self._hit_reasons(fingerprint),
                fingerprint=fingerprint,
                output=entry.output,
            )
            return entry.output

        output = await caller()
        cache.store(key, output, fingerprint, seq)
        decision = self._record(
            cache,
            seq,
            label,
            key,
            "recompute",
            self._miss_reasons(label, changed),
            fingerprint=fingerprint,
            changed=changed,
            output=output,
        )
        decision.output_chars = len(output) if isinstance(output, str) else 0
        return output


def install_fragment_cache(environment: Environment, **kwargs: t.Any) -> FragmentCache:
    cache = FragmentCache(**kwargs)
    environment.fragment_cache = cache  # type: ignore[attr-defined]
    if FragmentCacheExtension.identifier not in environment.extensions:
        environment.add_extension(FragmentCacheExtension)
    return cache
