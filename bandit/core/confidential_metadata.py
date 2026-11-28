# SPDX-License-Identifier: Apache-2.0
"""Data-flow checks for declared confidential metadata fields.

The analysis is intentionally declaration driven.  A value only becomes
confidential when the project declares a matching privacy field, and an
exposure is only reported when that value reaches a declared public
interface.  Calls whose confidentiality semantics are not known are kept as
review items instead of being treated as safe declassification points.
"""
from __future__ import annotations

import ast
import io
import tokenize
from dataclasses import dataclass, field
from typing import Any, Iterable, Sequence


_MISSING = object()

_PRIVACY_KEYS = (
    "privacy",
    "privacy_fields",
    "confidential_fields",
    "confidential",
    "private_fields",
    "sensitive",
    "sensitive_fields",
    "metadata_fields",
    "metadata",
    "fields",
)
_PUBLIC_KEYS = (
    "public",
    "public_interfaces",
    "public_apis",
    "public_outputs",
    "public_sinks",
    "exports",
    "endpoints",
    "interfaces",
)
_SAFE_KEYS = (
    "safe_transforms",
    "sanitizers",
    "redactors",
    "declassifiers",
)

_KNOWN_TRANSFORMS = {
    "all",
    "any",
    "ascii",
    "b64decode",
    "b64encode",
    "b85decode",
    "b85encode",
    "bin",
    "bool",
    "bytearray",
    "bytes",
    "capitalize",
    "casefold",
    "decode",
    "dict",
    "digest",
    "dumps",
    "encode",
    "enumerate",
    "frozenset",
    "format",
    "format_map",
    "get",
    "hex",
    "hexdigest",
    "int",
    "items",
    "iter",
    "join",
    "keys",
    "len",
    "list",
    "lower",
    "lstrip",
    "max",
    "min",
    "oct",
    "ord",
    "partition",
    "repr",
    "replace",
    "reverse",
    "rjust",
    "round",
    "rsplit",
    "rstrip",
    "set",
    "sha1",
    "sha224",
    "sha256",
    "sha384",
    "sha512",
    "slice",
    "sorted",
    "split",
    "splitlines",
    "str",
    "strip",
    "sum",
    "swapcase",
    "title",
    "tuple",
    "upper",
    "values",
    "zfill",
}


def _as_list(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        value = value.replace(",", " ").split()
    if isinstance(value, dict):
        for key in (
            "fields",
            "paths",
            "names",
            "values",
            "interfaces",
            "apis",
        ):
            if key in value:
                return _as_list(value[key])
        return []
    if not isinstance(value, (list, tuple, set, frozenset)):
        return []

    values = []
    for item in value:
        if isinstance(item, dict):
            item = item.get("name") or item.get("field") or item.get("path")
        if isinstance(item, str) and item.strip():
            values.append(item.strip())
    return values


def _first_option(config: dict[str, Any], names: Sequence[str]) -> Any:
    for name in names:
        if name in config and config[name] is not None:
            return config[name]
    return None


def _normalize_path(value: str) -> tuple[str, ...]:
    value = value.strip().strip("\"'")
    value = value.replace("[", ".").replace("]", ".")
    value = value.replace("(", ".").replace(")", ".")
    parts = []
    for part in value.split("."):
        part = part.strip().strip("\"'")
        if part:
            parts.append(part)
    return tuple(parts)


def _normalize_names(values: Iterable[str]) -> tuple[str, ...]:
    if isinstance(values, str):
        values = (values,)
    names = []
    for value in values:
        value = value.strip()
        if value and value not in names:
            names.append(value)
    return tuple(names)


@dataclass(frozen=True)
class ConfidentialMetadataConfig:
    """Normalized plugin configuration."""

    privacy_fields: tuple[str, ...] = ()
    public_interfaces: tuple[str, ...] = ()
    safe_transforms: tuple[str, ...] = ()

    @property
    def privacy_paths(self) -> tuple[tuple[str, ...], ...]:
        paths = []
        for value in self.privacy_fields:
            path = _normalize_path(value)
            if path and path not in paths:
                paths.append(path)
        return tuple(paths)

    def matching_field(self, segments: Sequence[str]) -> str | None:
        """Return the declared field matching an attribute/subscript path."""
        if not segments:
            return None
        normalized = tuple(str(part) for part in segments)
        folded = tuple(part.casefold() for part in normalized)
        for declared in self.privacy_fields:
            path = _normalize_path(declared)
            if not path:
                continue
            declared_folded = tuple(part.casefold() for part in path)
            if folded[-len(declared_folded) :] == declared_folded:
                return declared
            if declared_folded[-len(folded) :] == folded:
                return declared
        return None

    def is_public(self, name: str | None) -> bool:
        if not name:
            return False
        name = name.strip()
        for interface in self.public_interfaces:
            interface = interface.strip()
            if not interface:
                continue
            if name == interface or name.endswith("." + interface):
                return True
            if interface.endswith("." + name):
                return True
        return False

    def is_safe_transform(self, name: str | None) -> bool:
        if not name:
            return False
        leaf = name.rsplit(".", 1)[-1]
        if leaf in _KNOWN_TRANSFORMS:
            return True
        for transform in self.safe_transforms:
            transform = transform.strip()
            if not transform:
                continue
            if name == transform or name.endswith("." + transform):
                return True
            if transform.endswith("." + name):
                return True
        return False


def normalize_config(
    config: dict[str, Any] | None,
) -> ConfidentialMetadataConfig:
    config = config or {}
    if not isinstance(config, dict):
        config = {}

    privacy = _first_option(config, _PRIVACY_KEYS)
    public = _first_option(config, _PUBLIC_KEYS)
    fields = config.get("fields")
    if isinstance(fields, dict):
        if privacy is None or privacy is fields:
            nested = _first_option(fields, _PRIVACY_KEYS)
            if nested is not None:
                privacy = nested
        if public is None or public is fields:
            nested = _first_option(fields, _PUBLIC_KEYS)
            if nested is not None:
                public = nested
    interfaces = config.get("interfaces")
    if isinstance(interfaces, dict) and (
        public is None or public is interfaces
    ):
        nested = _first_option(interfaces, _PUBLIC_KEYS)
        if nested is not None:
            public = nested

    privacy = _as_list(privacy)
    public = _as_list(public)
    safe = _as_list(_first_option(config, _SAFE_KEYS))
    return ConfidentialMetadataConfig(
        privacy_fields=_normalize_names(privacy),
        public_interfaces=_normalize_names(public),
        safe_transforms=_normalize_names(safe),
    )


@dataclass(frozen=True)
class FlowStep:
    kind: str
    label: str
    lineno: int
    col_offset: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "label": self.label,
            "line_number": self.lineno,
            "col_offset": self.col_offset,
        }


@dataclass(frozen=True)
class Taint:
    origins: frozenset[str]
    steps: tuple[FlowStep, ...] = ()
    unknown_steps: tuple[FlowStep, ...] = ()
    derived: bool = False

    @classmethod
    def source(cls, name: str, node: ast.AST) -> Taint:
        step = FlowStep(
            "source",
            name,
            getattr(node, "lineno", 0),
            getattr(node, "col_offset", 0),
        )
        return cls(frozenset((name,)), (step,))

    @classmethod
    def merge(cls, *values: Taint | None) -> Taint | None:
        present = [value for value in values if value is not None]
        if not present:
            return None

        origins: set[str] = set()
        steps: list[FlowStep] = []
        unknown: list[FlowStep] = []
        derived = False
        for value in present:
            origins.update(value.origins)
            for step in value.steps:
                if step not in steps:
                    steps.append(step)
            for step in value.unknown_steps:
                if step not in unknown:
                    unknown.append(step)
            derived = derived or value.derived

        if len(steps) > 18:
            steps = steps[:3] + steps[-15:]
        return cls(frozenset(origins), tuple(steps), tuple(unknown), derived)

    def add_step(self, step: FlowStep, derived: bool = True) -> Taint:
        steps = self.steps
        if step not in steps:
            steps = steps + (step,)
            if len(steps) > 18:
                steps = steps[:3] + steps[-15:]
        return Taint(
            self.origins,
            steps,
            self.unknown_steps,
            self.derived or derived,
        )

    def add_unknown(self, step: FlowStep) -> Taint:
        unknown = self.unknown_steps
        if step not in unknown:
            unknown = unknown + (step,)
        steps = self.steps
        if step not in steps:
            steps = steps + (step,)
            if len(steps) > 18:
                steps = steps[:3] + steps[-15:]
        return Taint(
            self.origins,
            steps,
            unknown,
            True,
        )


@dataclass
class AbstractValue:
    taint: Taint | None = None
    fields: dict[str, AbstractValue] = field(default_factory=dict)
    label: str = ""
    literal: Any = _MISSING

    def clone(self) -> AbstractValue:
        return AbstractValue(
            taint=self.taint,
            fields={key: value.clone() for key, value in self.fields.items()},
            label=self.label,
            literal=self.literal,
        )

    def aggregate_taint(self) -> Taint | None:
        values = [self.taint]
        values.extend(
            value.aggregate_taint() for value in self.fields.values()
        )
        return Taint.merge(*values)

    def field_value(self, name: str) -> AbstractValue:
        if name in self.fields:
            return self.fields[name].clone()
        taint = self.aggregate_taint()
        if taint is not None:
            return AbstractValue(taint=taint, label=name)
        return AbstractValue(label=name)

    def set_field(
        self, name: str, value: AbstractValue, node: ast.AST | None = None
    ) -> None:
        if value.taint is not None and node is not None:
            step = FlowStep(
                "field",
                name,
                getattr(node, "lineno", 0),
                getattr(node, "col_offset", 0),
            )
            value.taint = value.taint.add_step(step)
        value.label = name
        self.fields[name] = value

    def remove_field(self, name: str) -> None:
        self.fields.pop(name, None)


@dataclass
class ConfidentialityFinding:
    kind: str
    sink: str
    origins: tuple[str, ...]
    flow: tuple[FlowStep, ...]
    lineno: int
    col_offset: int
    derived: bool
    unknown_transforms: tuple[str, ...]
    review: bool
    reason: str = ""

    @property
    def status(self) -> str:
        return "review" if self.review else "confirmed"

    def to_dict(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "kind": self.kind,
            "sink": self.sink,
            "privacy_fields": list(self.origins),
            "line_number": self.lineno,
            "col_offset": self.col_offset,
            "derived": self.derived,
            "unknown_transforms": list(self.unknown_transforms),
            "reason": self.reason,
            "flow": [step.to_dict() for step in self.flow],
        }


@dataclass
class ConfidentialityReport:
    filename: str
    privacy_fields: tuple[str, ...]
    public_interfaces: tuple[str, ...]
    findings: list[ConfidentialityFinding] = field(default_factory=list)

    @property
    def review_items(self) -> list[ConfidentialityFinding]:
        return [finding for finding in self.findings if finding.review]

    @property
    def confirmed_items(self) -> list[ConfidentialityFinding]:
        return [finding for finding in self.findings if not finding.review]

    @property
    def explanation(self) -> str:
        reviews = self.review_items
        if not reviews:
            if self.confirmed_items:
                return (
                    "Declared confidential fields reach public interfaces. "
                    "Derived values keep the same restriction."
                )
            return "No declared confidential field reached a public interface."

        reasons = []
        for finding in reviews:
            if finding.reason and finding.reason not in reasons:
                reasons.append(finding.reason)
        return " ".join(reasons)

    def to_dict(self) -> dict[str, Any]:
        findings = [item.to_dict() for item in self.findings]
        reviews = [item.to_dict() for item in self.review_items]
        return {
            "filename": self.filename,
            "privacy_fields": list(self.privacy_fields),
            "public_interfaces": list(self.public_interfaces),
            "summary": {
                "findings": len(self.findings),
                "confirmed": len(self.confirmed_items),
                "review_items": len(self.review_items),
            },
            "findings": findings,
            "review_items": reviews,
            "explanation": self.explanation,
        }


@dataclass
class _FunctionInfo:
    node: ast.FunctionDef | ast.AsyncFunctionDef
    qualname: str
    public: bool = False


@dataclass
class _AnalysisContext:
    qualname: str = "<module>"
    public_function: bool = False
    returns: list[AbstractValue] = field(default_factory=list)


@dataclass(frozen=True)
class _UnknownCandidate:
    name: str
    lineno: int
    col_offset: int
    taint: Taint


def _literal_key(node: ast.AST) -> str | None:
    if isinstance(node, ast.Constant) and isinstance(
        node.value, (str, int, float)
    ):
        return str(node.value)
    if isinstance(node, ast.UnaryOp) and isinstance(
        node.operand, ast.Constant
    ):
        return None
    return None


def _expression_path(node: ast.AST) -> tuple[str, ...]:
    if isinstance(node, ast.Name):
        return (node.id,)
    if isinstance(node, ast.Attribute):
        return _expression_path(node.value) + (node.attr,)
    if isinstance(node, ast.Subscript):
        key = _literal_key(node.slice)
        base = _expression_path(node.value)
        if key is None:
            return base
        return base + (key,)
    if isinstance(node, ast.Call):
        return _expression_path(node.func)
    return ()


def _call_name(node: ast.AST) -> str | None:
    path = _expression_path(node)
    if not path:
        return None
    return ".".join(path)


def _call_leaf(name: str | None) -> str:
    if not name:
        return ""
    return name.rsplit(".", 1)[-1]


def _merge_values(values: Iterable[AbstractValue]) -> AbstractValue:
    values = list(values)
    if not values:
        return AbstractValue()
    taint = Taint.merge(*(value.aggregate_taint() for value in values))
    fields: dict[str, AbstractValue] = {}
    labels = []
    for value in values:
        if value.label:
            labels.append(value.label)
        for key, item in value.fields.items():
            if key in fields:
                fields[key] = _merge_values((fields[key], item))
            else:
                fields[key] = item.clone()
    return AbstractValue(
        taint=taint,
        fields=fields,
        label=labels[-1] if labels else "",
    )


class _Analyzer:
    def __init__(self, tree: ast.Module, config: ConfidentialMetadataConfig):
        self.tree = tree
        self.config = config
        self.functions: list[_FunctionInfo] = []
        self.functions_by_qualname: dict[str, _FunctionInfo] = {}
        self.findings: dict[tuple[Any, ...], ConfidentialityFinding] = {}
        self.unknown_candidates: list[_UnknownCandidate] = []
        self.consumed_unknown: set[tuple[str, int, int]] = set()
        self._call_stack: list[str] = []
        self._collect_functions(tree, "")

    def _collect_functions(self, node: ast.AST, prefix: str) -> None:
        for child in ast.iter_child_nodes(node):
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
                qualname = (
                    prefix + "." + child.name if prefix else child.name
                )
                info = _FunctionInfo(
                    node=child,
                    qualname=qualname,
                    public=self.config.is_public(qualname)
                    or self.config.is_public(child.name),
                )
                self.functions.append(info)
                self.functions_by_qualname[qualname] = info
                self._collect_functions(child, qualname)
            elif isinstance(child, ast.ClassDef):
                qualname = (
                    prefix + "." + child.name if prefix else child.name
                )
                self._collect_functions(child, qualname)

    def _find_function(self, name: str | None) -> _FunctionInfo | None:
        if not name:
            return None
        if name in self.functions_by_qualname:
            return self.functions_by_qualname[name]

        matches = []
        for qualname, info in self.functions_by_qualname.items():
            if qualname.endswith("." + name) or name.endswith("." + qualname):
                matches.append(info)
        if len(matches) == 1:
            return matches[0]
        return None

    def _source_taint(self, node: ast.AST) -> Taint | None:
        path = _expression_path(node)
        matched = self.config.matching_field(path)
        if matched is None:
            return None
        return Taint.source(matched, node)

    def _eval(
        self, node: ast.AST | None, env: dict[str, AbstractValue]
    ) -> AbstractValue:
        if node is None:
            return AbstractValue()

        source = self._source_taint(node)
        if source is not None:
            return AbstractValue(taint=source, label="source")

        if isinstance(node, ast.Name):
            value = env.get(node.id)
            if value is None:
                return AbstractValue(label=node.id)
            return value.clone()

        if isinstance(node, ast.Constant):
            return AbstractValue(literal=node.value)

        if isinstance(node, ast.Attribute):
            base = self._eval(node.value, env)
            return base.field_value(node.attr)

        if isinstance(node, ast.Subscript):
            base = self._eval(node.value, env)
            key = _literal_key(node.slice)
            if key is None:
                key_value = self._eval(node.slice, env)
                base_taint = base.aggregate_taint()
                return AbstractValue(
                    taint=Taint.merge(
                        base_taint, key_value.aggregate_taint()
                    )
                )
            return base.field_value(key)

        if isinstance(node, ast.Dict):
            value = AbstractValue()
            for key_node, item_node in zip(node.keys, node.values):
                if key_node is None:
                    unpacked = self._eval(item_node, env)
                    for key, item in unpacked.fields.items():
                        value.fields[key] = item.clone()
                    if unpacked.taint is not None:
                        value.taint = Taint.merge(value.taint, unpacked.taint)
                    continue

                key = _literal_key(key_node)
                item = self._eval(item_node, env)
                matched = self.config.matching_field((key,)) if key else None
                if matched is not None:
                    source = Taint.source(matched, item_node)
                    item.taint = Taint.merge(item.taint, source)
                if key is not None:
                    value.set_field(key, item, item_node)
                else:
                    value.taint = Taint.merge(
                        value.taint, item.aggregate_taint()
                    )
            return value

        if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
            value = AbstractValue()
            for index, item_node in enumerate(node.elts):
                item = self._eval(item_node, env)
                value.set_field(str(index), item, item_node)
            return value

        if isinstance(node, ast.Starred):
            return self._eval(node.value, env)

        if isinstance(node, ast.JoinedStr):
            return _merge_values(self._eval(item, env) for item in node.values)

        if isinstance(node, ast.FormattedValue):
            return self._eval(node.value, env)

        if isinstance(node, ast.BinOp):
            return _merge_values(
                (self._eval(node.left, env), self._eval(node.right, env))
            )

        if isinstance(node, ast.UnaryOp):
            return self._eval(node.operand, env)

        if isinstance(node, ast.BoolOp):
            return _merge_values(self._eval(item, env) for item in node.values)

        if isinstance(node, ast.IfExp):
            return _merge_values(
                (self._eval(node.body, env), self._eval(node.orelse, env))
            )

        if isinstance(node, (ast.Await, ast.Yield, ast.YieldFrom)):
            return self._eval(node.value, env)

        if isinstance(node, ast.NamedExpr):
            value = self._eval(node.value, env)
            self._assign_target(node.target, value, env)
            return value

        if isinstance(node, ast.Call):
            return self._eval_call(node, env)

        if isinstance(node, (ast.ListComp, ast.SetComp, ast.GeneratorExp)):
            values = [self._eval(node.elt, env)]
            for generator in node.generators:
                values.append(self._eval(generator.iter, env))
            return _merge_values(values)

        if isinstance(node, ast.DictComp):
            values = [self._eval(node.key, env), self._eval(node.value, env)]
            for generator in node.generators:
                values.append(self._eval(generator.iter, env))
            return _merge_values(values)

        if isinstance(node, ast.Compare):
            values = [self._eval(node.left, env)]
            values.extend(self._eval(item, env) for item in node.comparators)
            return _merge_values(values)

        if isinstance(node, ast.Lambda):
            return AbstractValue()

        if isinstance(node, ast.Slice):
            return _merge_values(
                self._eval(item, env)
                for item in (node.lower, node.upper, node.step)
                if item is not None
            )

        return AbstractValue()

    def _eval_call(
        self, node: ast.Call, env: dict[str, AbstractValue]
    ) -> AbstractValue:
        name = _call_name(node.func)
        leaf = _call_leaf(name)
        args = [self._eval(item, env) for item in node.args]
        kwargs = []
        for keyword in node.keywords:
            value = self._eval(keyword.value, env)
            if keyword.arg:
                matched = self.config.matching_field((keyword.arg,))
                if matched is not None:
                    value.taint = Taint.merge(
                        value.taint, Taint.source(matched, keyword.value)
                    )
            kwargs.append(value)

        receiver_value = None
        if isinstance(node.func, ast.Attribute):
            receiver_value = self._eval(node.func.value, env)

        if (
            isinstance(node.func, ast.Attribute)
            and leaf in ("get", "pop", "setdefault")
            and node.args
        ):
            key = _literal_key(node.args[0])
            if key is not None and receiver_value is not None:
                result = receiver_value.field_value(key)
                matched = self.config.matching_field((key,))
                if matched is not None:
                    result.taint = Taint.merge(
                        result.taint,
                        Taint.source(matched, node.args[0]),
                    )
                if leaf == "pop" and isinstance(node.func.value, ast.Name):
                    owner = env.get(node.func.value.id)
                    if owner is not None:
                        owner.remove_field(key)
                return result

        if leaf == "keys":
            return AbstractValue()

        receiver_taint = (
            receiver_value.aggregate_taint()
            if receiver_value is not None
            else None
        )

        argument_taint = Taint.merge(
            receiver_taint,
            *(value.aggregate_taint() for value in args + kwargs),
        )

        if self.config.is_public(name) or self.config.is_public(leaf):
            if argument_taint is not None:
                self._add_finding(
                    "public_interface",
                    name or leaf,
                    getattr(node, "lineno", 0),
                    getattr(node, "col_offset", 0),
                    argument_taint,
                )
            return AbstractValue(taint=argument_taint)

        function = self._find_function(name)
        if function is not None and function.qualname not in self._call_stack:
            result = self._inline_function(function, args, node, env)
            return result

        if leaf in ("hasattr", "setattr"):
            return AbstractValue()

        if leaf == "getattr" and args:
            if len(node.args) > 1:
                key = _literal_key(node.args[1])
                if key is not None:
                    result = args[0].field_value(key)
                    matched = self.config.matching_field((key,))
                    if matched is not None:
                        result.taint = Taint.merge(
                            result.taint,
                            Taint.source(matched, node.args[1]),
                        )
                    return result
            return args[0].clone()

        safe_transform = self.config.is_safe_transform(
            name
        ) or self.config.is_safe_transform(leaf)
        if safe_transform:
            if argument_taint is None:
                return AbstractValue()
            step = FlowStep(
                "transform",
                name or leaf,
                getattr(node, "lineno", 0),
                getattr(node, "col_offset", 0),
            )
            return AbstractValue(taint=argument_taint.add_step(step))

        if argument_taint is None:
            return AbstractValue()

        step = FlowStep(
            "unknown",
            name or leaf,
            getattr(node, "lineno", 0),
            getattr(node, "col_offset", 0),
        )
        unknown_taint = argument_taint.add_unknown(step)
        self.unknown_candidates.append(
            _UnknownCandidate(
                name=name or leaf,
                lineno=getattr(node, "lineno", 0),
                col_offset=getattr(node, "col_offset", 0),
                taint=unknown_taint,
            )
        )
        return AbstractValue(taint=unknown_taint)

    def _inline_function(
        self,
        function: _FunctionInfo,
        args: list[AbstractValue],
        call_node: ast.Call,
        _caller_env: dict[str, AbstractValue],
    ) -> AbstractValue:
        local = {}
        parameters = list(function.node.args.posonlyargs)
        parameters.extend(function.node.args.args)
        if parameters and parameters[0].arg in ("self", "cls"):
            parameters = parameters[1:]

        for parameter, value in zip(parameters, args):
            local[parameter.arg] = value.clone()

        for keyword in call_node.keywords:
            if keyword.arg in local:
                local[keyword.arg] = self._eval(keyword.value, _caller_env)

        context = _AnalysisContext(
            qualname=function.qualname,
            public_function=function.public,
        )
        self._call_stack.append(function.qualname)
        try:
            self._analyze_statements(function.node.body, local, context)
        finally:
            self._call_stack.pop()

        result = _merge_values(context.returns)
        taint = result.aggregate_taint()
        if taint is not None:
            step = FlowStep(
                "transform",
                function.qualname,
                getattr(call_node, "lineno", 0),
                getattr(call_node, "col_offset", 0),
            )
            result.taint = taint.add_step(step)
        return result

    def _assign_target(
        self,
        target: ast.AST,
        value: AbstractValue,
        env: dict[str, AbstractValue],
    ) -> None:
        if isinstance(target, ast.Name):
            assigned = value.clone()
            assigned.label = target.id
            if assigned.taint is not None:
                step = FlowStep(
                    "assign",
                    target.id,
                    getattr(target, "lineno", 0),
                    getattr(target, "col_offset", 0),
                )
                assigned.taint = assigned.taint.add_step(step)
            env[target.id] = assigned
            if self.config.is_public(target.id) and assigned.taint is not None:
                self._add_finding(
                    "public_interface",
                    target.id,
                    getattr(target, "lineno", 0),
                    getattr(target, "col_offset", 0),
                    assigned.taint,
                )
            return

        if isinstance(target, (ast.Tuple, ast.List)):
            for index, item in enumerate(target.elts):
                if isinstance(value, AbstractValue) and value.fields:
                    child = value.fields.get(str(index), value)
                else:
                    child = value
                self._assign_target(item, child, env)
            return

        if isinstance(target, ast.Starred):
            self._assign_target(target.value, value, env)
            return

        if isinstance(target, ast.Attribute):
            base_name = _call_name(target.value)
            base = env.get(base_name) if base_name else None
            if base is None:
                base = AbstractValue()
                if base_name:
                    env[base_name] = base
            assigned = value.clone()
            matched = self.config.matching_field(_expression_path(target))
            if matched is not None:
                assigned.taint = Taint.merge(
                    assigned.taint, Taint.source(matched, target)
                )
            base.set_field(target.attr, assigned, target)
            return

        if isinstance(target, ast.Subscript):
            base_name = _call_name(target.value)
            base = env.get(base_name) if base_name else None
            if base is None:
                base = AbstractValue()
                if base_name:
                    env[base_name] = base
            key = _literal_key(target.slice)
            if key is None:
                return
            assigned = value.clone()
            matched = self.config.matching_field(_expression_path(target))
            if matched is not None:
                assigned.taint = Taint.merge(
                    assigned.taint, Taint.source(matched, target)
                )
            base.set_field(key, assigned, target)

    def _delete_target(
        self, target: ast.AST, env: dict[str, AbstractValue]
    ) -> None:
        if isinstance(target, ast.Name):
            env.pop(target.id, None)
        elif isinstance(target, ast.Attribute):
            base_name = _call_name(target.value)
            if base_name in env:
                env[base_name].remove_field(target.attr)
        elif isinstance(target, ast.Subscript):
            base_name = _call_name(target.value)
            key = _literal_key(target.slice)
            if base_name in env and key is not None:
                env[base_name].remove_field(key)

    def _add_finding(
        self,
        kind: str,
        sink: str,
        lineno: int,
        col_offset: int,
        taint: Taint,
    ) -> None:
        for step in taint.unknown_steps:
            self.consumed_unknown.add(
                (step.label, step.lineno, step.col_offset)
            )

        key = (kind, sink, lineno, col_offset)
        existing = self.findings.get(key)
        if existing is not None:
            previous_unknown = tuple(
                step for step in existing.flow if step.kind == "unknown"
            )
            previous = Taint(
                existing.origins,
                existing.flow,
                previous_unknown,
                existing.derived,
            )
            merged = Taint.merge(
                previous,
                taint,
            )
            existing.origins = tuple(sorted(merged.origins))
            existing.flow = merged.steps
            existing.derived = merged.derived
            existing.unknown_transforms = tuple(
                dict.fromkeys(step.label for step in merged.unknown_steps)
            )
            existing.review = existing.review or bool(merged.unknown_steps)
            existing.reason = self._reason(existing)
            return

        finding = ConfidentialityFinding(
            kind=kind,
            sink=sink,
            origins=tuple(sorted(taint.origins)),
            flow=taint.steps,
            lineno=lineno,
            col_offset=col_offset,
            derived=taint.derived,
            unknown_transforms=tuple(
                step.label for step in taint.unknown_steps
            ),
            review=bool(taint.unknown_steps),
        )
        finding.reason = self._reason(finding)
        self.findings[key] = finding

    @staticmethod
    def _reason(finding: ConfidentialityFinding) -> str:
        fields = ", ".join(repr(item) for item in finding.origins)
        if finding.kind == "unknown_propagation":
            transforms = ", ".join(
                repr(item) for item in finding.unknown_transforms
            )
            return (
                f"Review required: declared confidential field {fields} is "
                f"passed to {transforms or finding.sink}, whose propagation "
                "semantics are not declared. The derived value may still "
                "carry the confidentiality restriction."
            )

        if finding.review:
            transforms = ", ".join(
                repr(item) for item in finding.unknown_transforms
            )
            return (
                f"Review required: derived data carrying {fields} reaches "
                f"public interface {finding.sink!r}, but the transformation "
                f"through {transforms} is not fully known. Removing the "
                "original field alone cannot prove declassification."
            )

        if finding.derived:
            return (
                f"Declared confidential field {fields} reaches public "
                f"interface {finding.sink!r} through a derived value. "
                "Derived summaries inherit the restriction, so deleting the "
                "original field does not remove this item."
            )

        return (
            f"Declared confidential field {fields} flows directly into "
            f"public interface {finding.sink!r}."
        )

    def _analyze_statements(
        self,
        statements: Sequence[ast.stmt],
        env: dict[str, AbstractValue],
        context: _AnalysisContext,
    ) -> None:
        for statement in statements:
            self._analyze_statement(statement, env, context)

    def _analyze_statement(
        self,
        statement: ast.stmt,
        env: dict[str, AbstractValue],
        context: _AnalysisContext,
    ) -> None:
        if isinstance(statement, ast.Expr):
            self._eval(statement.value, env)
            return

        if isinstance(statement, ast.Assign):
            value = self._eval(statement.value, env)
            for target in statement.targets:
                self._assign_target(target, value, env)
            return

        if isinstance(statement, ast.AnnAssign):
            value = self._eval(statement.value, env)
            self._assign_target(statement.target, value, env)
            return

        if isinstance(statement, ast.AugAssign):
            current = self._eval(statement.target, env)
            value = _merge_values(
                (current, self._eval(statement.value, env))
            )
            self._assign_target(statement.target, value, env)
            return

        if isinstance(statement, ast.Return):
            value = self._eval(statement.value, env)
            context.returns.append(value)
            taint = value.aggregate_taint()
            if context.public_function and taint is not None:
                self._add_finding(
                    "public_interface",
                    context.qualname + " (return)",
                    getattr(statement, "lineno", 0),
                    getattr(statement, "col_offset", 0),
                    taint,
                )
            return

        if isinstance(statement, ast.Delete):
            for target in statement.targets:
                self._delete_target(target, env)
            return

        if isinstance(statement, ast.If):
            self._eval(statement.test, env)
            body_env = {key: value.clone() for key, value in env.items()}
            else_env = {key: value.clone() for key, value in env.items()}
            self._analyze_statements(statement.body, body_env, context)
            self._analyze_statements(statement.orelse, else_env, context)
            env.clear()
            for key in set(body_env) | set(else_env):
                env[key] = _merge_values(
                    item
                    for item in (body_env.get(key), else_env.get(key))
                    if item is not None
                )
            return

        if isinstance(statement, (ast.For, ast.AsyncFor)):
            iterable = self._eval(statement.iter, env)
            before = {key: value.clone() for key, value in env.items()}
            body_env = {key: value.clone() for key, value in before.items()}
            self._assign_target(statement.target, iterable, body_env)
            self._analyze_statements(statement.body, body_env, context)
            self._analyze_statements(statement.orelse, body_env, context)
            env.clear()
            for key in set(before) | set(body_env):
                values = [
                    item
                    for item in (before.get(key), body_env.get(key))
                    if item is not None
                ]
                env[key] = _merge_values(values)
            return

        if isinstance(statement, ast.While):
            self._eval(statement.test, env)
            body_env = {key: value.clone() for key, value in env.items()}
            self._analyze_statements(statement.body, body_env, context)
            self._analyze_statements(statement.orelse, body_env, context)
            for key, value in body_env.items():
                env[key] = _merge_values((env.get(key, value), value))
            return

        if isinstance(statement, (ast.With, ast.AsyncWith)):
            for item in statement.items:
                value = self._eval(item.context_expr, env)
                if item.optional_vars is not None:
                    self._assign_target(item.optional_vars, value, env)
            self._analyze_statements(statement.body, env, context)
            return

        if isinstance(statement, ast.Try):
            self._analyze_statements(statement.body, env, context)
            for handler in statement.handlers:
                handler_env = {
                    key: value.clone() for key, value in env.items()
                }
                self._analyze_statements(handler.body, handler_env, context)
            self._analyze_statements(statement.orelse, env, context)
            self._analyze_statements(statement.finalbody, env, context)
            return

        if isinstance(statement, ast.Raise):
            self._eval(statement.exc, env)
            return

        if isinstance(statement, ast.Assert):
            self._eval(statement.test, env)
            self._eval(statement.msg, env)
            return

        if isinstance(statement, ast.Match):
            subject = self._eval(statement.subject, env)
            for case in statement.cases:
                case_env = {key: value.clone() for key, value in env.items()}
                if case.guard is not None:
                    self._eval(case.guard, case_env)
                self._bind_pattern(case.pattern, subject, case_env)
                self._analyze_statements(case.body, case_env, context)
            return

    def _bind_pattern(
        self,
        pattern: ast.pattern,
        value: AbstractValue,
        env: dict[str, AbstractValue],
    ) -> None:
        if isinstance(pattern, ast.MatchAs) and pattern.name:
            self._assign_target(ast.Name(id=pattern.name), value, env)
        elif isinstance(pattern, ast.MatchStar) and pattern.name:
            self._assign_target(ast.Name(id=pattern.name), value, env)
        elif isinstance(pattern, ast.MatchSequence):
            for index, item in enumerate(pattern.patterns):
                child = value.fields.get(str(index), value)
                self._bind_pattern(item, child, env)
        elif isinstance(pattern, ast.MatchMapping):
            for key, item in zip(pattern.keys, pattern.patterns):
                if isinstance(key, ast.Constant):
                    child = value.fields.get(str(key.value), value)
                    self._bind_pattern(item, child, env)

    def _analyze_function(self, function: _FunctionInfo) -> None:
        local = {}
        arguments = list(function.node.args.posonlyargs)
        arguments.extend(function.node.args.args)
        arguments.extend(function.node.args.kwonlyargs)
        for argument in arguments:
            if argument.arg in ("self", "cls"):
                continue
            matched = self.config.matching_field((argument.arg,))
            if matched is not None:
                local[argument.arg] = AbstractValue(
                    taint=Taint.source(matched, function.node)
                )
            else:
                local[argument.arg] = AbstractValue(label=argument.arg)

        context = _AnalysisContext(
            qualname=function.qualname,
            public_function=function.public,
        )
        self._call_stack.append(function.qualname)
        try:
            self._analyze_statements(function.node.body, local, context)
        finally:
            self._call_stack.pop()

    def run(self) -> list[ConfidentialityFinding]:
        module_context = _AnalysisContext()
        module_env = {}
        self._analyze_statements(self.tree.body, module_env, module_context)

        for function in self.functions:
            self._analyze_function(function)

        for candidate in self.unknown_candidates:
            consumed = (
                candidate.name,
                candidate.lineno,
                candidate.col_offset,
            ) in self.consumed_unknown
            if consumed:
                continue
            key = (
                "unknown_propagation",
                candidate.name,
                candidate.lineno,
                candidate.col_offset,
            )
            if key in self.findings:
                continue
            finding = ConfidentialityFinding(
                kind="unknown_propagation",
                sink=candidate.name,
                origins=tuple(sorted(candidate.taint.origins)),
                flow=candidate.taint.steps,
                lineno=candidate.lineno,
                col_offset=candidate.col_offset,
                derived=candidate.taint.derived,
                unknown_transforms=tuple(
                    step.label for step in candidate.taint.unknown_steps
                ),
                review=True,
            )
            finding.reason = self._reason(finding)
            self.findings[key] = finding

        return sorted(
            self.findings.values(),
            key=lambda item: (item.lineno, item.col_offset, item.sink),
        )


def analyze_source(
    source: str | bytes,
    privacy_fields: Iterable[str] = (),
    public_interfaces: Iterable[str] = (),
    safe_transforms: Iterable[str] = (),
    filename: str = "<memory>",
) -> ConfidentialityReport:
    """Analyze source code and return a serializable confidentiality report."""
    if isinstance(source, bytes):
        encoding, _ = tokenize.detect_encoding(io.BytesIO(source).readline)
        source = source.decode(encoding)
    config = ConfidentialMetadataConfig(
        privacy_fields=_normalize_names(privacy_fields),
        public_interfaces=_normalize_names(public_interfaces),
        safe_transforms=_normalize_names(safe_transforms),
    )
    tree = ast.parse(source, filename=filename)
    if not config.privacy_fields or not config.public_interfaces:
        return ConfidentialityReport(
            filename=filename,
            privacy_fields=config.privacy_fields,
            public_interfaces=config.public_interfaces,
        )
    findings = _Analyzer(tree, config).run()
    return ConfidentialityReport(
        filename=filename,
        privacy_fields=config.privacy_fields,
        public_interfaces=config.public_interfaces,
        findings=findings,
    )


def analyze_config(
    source: str | bytes,
    config: dict[str, Any] | None,
    filename: str = "<memory>",
) -> ConfidentialityReport:
    normalized = normalize_config(config)
    return analyze_source(
        source,
        privacy_fields=normalized.privacy_fields,
        public_interfaces=normalized.public_interfaces,
        safe_transforms=normalized.safe_transforms,
        filename=filename,
    )


def analyze_file(
    filename: str, config: dict[str, Any] | None
) -> ConfidentialityReport:
    with open(filename, "rb") as source_file:
        source = source_file.read()
    return analyze_config(source, config, filename=filename)


analyze = analyze_source
generate_report = analyze_source
