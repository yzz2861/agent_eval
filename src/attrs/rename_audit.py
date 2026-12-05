# SPDX-License-Identifier: MIT
"""Compare legacy constructor calls with a renamed attrs class.

This module is a small migration-audit entry point for the common situation
where an attrs configuration object changes a leading-underscore field into a
public field. It separates two questions that are easy to conflate:

1. Does the old call's argument shape bind to the new generated __init__?
2. If it binds, does the resulting witness pass converters and validators?

The public API is compare_attrs_classes. Command-line usage is::

    python -m attrs.rename_audit --old myapp.config:OldConfig --new ... --scan myapp

The scanner only reads Python source and never evaluates scanned expressions.
Non-literal expressions are replaced by small representative witness values
after their target parameters have been determined.
"""

from __future__ import annotations

import argparse
import ast
import datetime as _datetime
import enum
import importlib
import inspect
import json
import sys
import traceback
import types
import uuid as _uuid

from dataclasses import dataclass, field
from pathlib import Path
from typing import (
    Any,
    Callable,
    Iterable,
    Mapping,
    Sequence,
    get_args,
    get_origin,
)

from attr import fields as attrs_fields
from attr import has as attrs_has


__all__ = [
    "AuditReport",
    "CallAudit",
    "CallSpec",
    "Change",
    "FieldMapping",
    "ScanResult",
    "SignatureStatus",
    "WitnessResult",
    "audit_paths",
    "compare_attrs_classes",
    "generate_representative_calls",
    "load_attrs_class",
    "main",
    "render_json",
    "render_text",
    "scan_call_sites",
    "scan_paths",
]


PLACEHOLDER = object()
"""Marker for a scanned expression that could not be evaluated literally."""


class Group:
    """Primary migration bucket for a call."""

    BINDABLE = "still_bindable"
    KEYWORD_RENAME = "keyword_rename_required"
    KEYWORD_ONLY = "inheritance_keyword_only_failure"
    UNRESOLVED = "unresolved"
    INVALID_OLD_CALL = "invalid_old_call"


@dataclass(frozen=True)
class CallSpec:
    """A constructor call shape and optional concrete witness values."""

    args: tuple[Any, ...] = ()
    kwargs: Mapping[str, Any] = field(default_factory=dict)
    label: str = ""
    location: str | None = None
    expression: str | None = None
    dynamic: bool = False


@dataclass(frozen=True)
class Change:
    """One deterministic argument transformation suggested for a call."""

    kind: str
    old: str | None = None
    new: str | None = None
    index: int | None = None
    inherited: bool = False
    keyword_only: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "old": self.old,
            "new": self.new,
            "index": self.index,
            "inherited": self.inherited,
            "keyword_only": self.keyword_only,
        }


@dataclass(frozen=True)
class SignatureStatus:
    """Result of binding a call shape to a signature."""

    bound: bool
    error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {"bound": self.bound, "error": self.error}


@dataclass(frozen=True)
class WitnessResult:
    """A generated call witness and its signature/runtime result."""

    role: str
    code: str
    signature_bound: bool
    executed: bool
    success: bool
    phase: str | None = None
    error_type: str | None = None
    error_message: str | None = None
    instance_repr: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "role": self.role,
            "code": self.code,
            "signature_bound": self.signature_bound,
            "executed": self.executed,
            "success": self.success,
            "phase": self.phase,
            "error_type": self.error_type,
            "error_message": self.error_message,
            "instance_repr": self.instance_repr,
        }


@dataclass(frozen=True)
class FieldMapping:
    """A matched old/new attrs field and its init parameter names."""

    old_field: str | None
    new_field: str | None
    old_keyword: str | None
    new_keyword: str | None
    inherited: bool
    match: str
    changed: bool

    def to_dict(self) -> dict[str, Any]:
        return {
            "old_field": self.old_field,
            "new_field": self.new_field,
            "old_keyword": self.old_keyword,
            "new_keyword": self.new_keyword,
            "inherited": self.inherited,
            "match": self.match,
            "changed": self.changed,
        }


@dataclass
class CallAudit:
    """Audit result for one old call."""

    label: str
    group: str
    title: str
    tags: list[str]
    old_signature: SignatureStatus
    new_signature: SignatureStatus
    changes: list[Change]
    witnesses: list[WitnessResult]
    location: str | None = None
    expression: str | None = None
    notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "label": self.label,
            "group": self.group,
            "title": self.title,
            "tags": self.tags,
            "location": self.location,
            "expression": self.expression,
            "old_signature": self.old_signature.to_dict(),
            "new_signature": self.new_signature.to_dict(),
            "changes": [change.to_dict() for change in self.changes],
            "witnesses": [witness.to_dict() for witness in self.witnesses],
            "notes": self.notes,
        }


@dataclass
class ScanResult:
    """Calls discovered in source files and non-fatal scan errors."""

    calls: list[CallSpec]
    errors: list[str]


@dataclass
class AuditReport:
    """Complete comparison report for two attrs classes."""

    old_class: str
    new_class: str
    field_mappings: list[FieldMapping]
    audits: list[CallAudit]
    counts: dict[str, int]
    scan_errors: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "old_class": self.old_class,
            "new_class": self.new_class,
            "field_mappings": [
                mapping.to_dict() for mapping in self.field_mappings
            ],
            "counts": self.counts,
            "scan_errors": self.scan_errors,
            "calls": [audit.to_dict() for audit in self.audits],
        }


@dataclass(frozen=True)
class ParameterInfo:
    name: str
    kind: inspect.ParameterKind
    required: bool
    annotation: Any
    attribute: Any


@dataclass(frozen=True)
class ClassModel:
    cls: type
    signature: inspect.Signature
    parameters: list[ParameterInfo]
    by_name: dict[str, ParameterInfo]
    attrs: tuple[Any, ...]
    attr_by_name: dict[str, Any]
    attr_by_alias: dict[str, Any]


@dataclass(frozen=True)
class BindIssue:
    code: str
    message: str
    parameter: str | None = None
    index: int | None = None


@dataclass(frozen=True)
class Diagnosis:
    ok: bool
    issues: list[BindIssue]
    positional_targets: list[str | None]
    keyword_targets: dict[str, str]


@dataclass(frozen=True)
class CorrectionPlan:
    args: tuple[Any, ...]
    kwargs: dict[str, Any]
    changes: list[Change]
    tags: set[str]
    diagnosis: Diagnosis


def _class_name(cls: type) -> str:
    module = getattr(cls, "__module__", "")
    return f"{module}.{cls.__qualname__}" if module else cls.__qualname__


def _model_class(cls: type) -> ClassModel:
    if not attrs_has(cls):
        msg = f"{_class_name(cls)!r} is not an attrs class"
        raise TypeError(msg)

    signature = inspect.signature(cls)
    parameters: list[inspect.Parameter] = []
    for parameter in signature.parameters.values():
        if (
            not parameters
            and parameter.name in {"self", "cls"}
            and parameter.kind
            in {
                inspect.Parameter.POSITIONAL_ONLY,
                inspect.Parameter.POSITIONAL_OR_KEYWORD,
            }
        ):
            continue
        parameters.append(parameter)

    if len(parameters) != len(signature.parameters):
        signature = signature.replace(parameters=parameters)

    attrs_tuple = tuple(attrs_fields(cls))
    attr_by_name = {attribute.name: attribute for attribute in attrs_tuple}
    attr_by_alias = {
        attribute.alias: attribute
        for attribute in attrs_tuple
        if getattr(attribute, "init", True)
    }

    info_parameters = [
        ParameterInfo(
            name=parameter.name,
            kind=parameter.kind,
            required=parameter.default is inspect.Parameter.empty,
            annotation=parameter.annotation,
            attribute=attr_by_alias.get(parameter.name),
        )
        for parameter in parameters
    ]
    return ClassModel(
        cls=cls,
        signature=signature,
        parameters=info_parameters,
        by_name={parameter.name: parameter for parameter in info_parameters},
        attrs=attrs_tuple,
        attr_by_name=attr_by_name,
        attr_by_alias=attr_by_alias,
    )


def _public_name(name: str) -> str:
    return name.lstrip("_")


def _normalized_renames(
    renames: Mapping[str, str] | Sequence[tuple[str, str]] | None,
) -> list[tuple[str, str]]:
    if renames is None:
        return []
    if isinstance(renames, Mapping):
        return list(renames.items())
    return list(renames)


def _build_field_mappings(
    old_model: ClassModel,
    new_model: ClassModel,
    renames: Mapping[str, str] | Sequence[tuple[str, str]] | None,
) -> tuple[list[FieldMapping], dict[str, str], dict[str, str]]:
    pairs: list[tuple[Any, Any, str]] = []
    used_new_attributes: set[int] = set()
    explicit_old_attributes: set[int] = set()

    for old_key, new_key in _normalized_renames(renames):
        old_attribute = old_model.attr_by_name.get(old_key)
        if old_attribute is None:
            old_attribute = old_model.attr_by_alias.get(old_key)
        new_attribute = new_model.attr_by_name.get(new_key)
        if new_attribute is None:
            new_attribute = new_model.attr_by_alias.get(new_key)
        if old_attribute is None:
            msg = f"unknown old attrs field or init keyword: {old_key!r}"
            raise ValueError(msg)
        if new_attribute is None:
            msg = f"unknown new attrs field or init keyword: {new_key!r}"
            raise ValueError(msg)
        pairs.append((old_attribute, new_attribute, "explicit"))
        used_new_attributes.add(id(new_attribute))
        explicit_old_attributes.add(id(old_attribute))

    for old_attribute in old_model.attrs:
        if id(old_attribute) in explicit_old_attributes:
            continue

        best_new: Any | None = None
        best_score = 0
        best_match = "unmatched"
        for new_attribute in new_model.attrs:
            if id(new_attribute) in used_new_attributes:
                continue

            score = 0
            match = "unmatched"
            if (
                old_attribute.name == new_attribute.name
                and old_attribute.alias == new_attribute.alias
            ):
                score = 100
                match = "identity"
            elif (
                old_attribute.name.startswith("_")
                and _public_name(old_attribute.name) == new_attribute.name
            ):
                score = 85
                match = "public-field-name"
            elif old_attribute.alias == new_attribute.alias and (
                old_attribute.name != new_attribute.name
            ):
                score = 75
                match = "same-init-alias"
            elif (
                old_attribute.alias.startswith("_")
                and _public_name(old_attribute.alias) == new_attribute.alias
            ):
                score = 70
                match = "public-init-alias"
            elif (
                old_attribute.name.startswith("_")
                and _public_name(old_attribute.name) == new_attribute.alias
            ):
                score = 80
                match = "field-to-init-alias"

            if score > best_score:
                best_score = score
                best_new = new_attribute
                best_match = match

        if best_new is not None:
            pairs.append((old_attribute, best_new, best_match))
            used_new_attributes.add(id(best_new))

    mappings: list[FieldMapping] = []
    keyword_map: dict[str, str] = {}
    parameter_map: dict[str, str] = {}
    for old_attribute, new_attribute, match in pairs:
        changed = (
            old_attribute.name != new_attribute.name
            or old_attribute.alias != new_attribute.alias
        )
        mappings.append(
            FieldMapping(
                old_field=old_attribute.name,
                new_field=new_attribute.name,
                old_keyword=old_attribute.alias,
                new_keyword=new_attribute.alias,
                inherited=bool(getattr(new_attribute, "inherited", False)),
                match=match,
                changed=changed,
            )
        )
        keyword_map[old_attribute.alias] = new_attribute.alias
        parameter_map[old_attribute.alias] = new_attribute.alias

    for parameter in old_model.parameters:
        parameter_map.setdefault(parameter.name, parameter.name)

    return mappings, keyword_map, parameter_map


def diagnose_signature(
    signature: inspect.Signature,
    args: Sequence[Any],
    kwargs: Mapping[str, Any],
) -> Diagnosis:
    """Bind a call shape without invoking the class."""

    parameters = list(signature.parameters.values())
    positional_parameters = [
        parameter
        for parameter in parameters
        if parameter.kind
        in {
            inspect.Parameter.POSITIONAL_ONLY,
            inspect.Parameter.POSITIONAL_OR_KEYWORD,
        }
    ]
    parameter_by_name = {parameter.name: parameter for parameter in parameters}
    var_positional = next(
        (
            parameter
            for parameter in parameters
            if parameter.kind is inspect.Parameter.VAR_POSITIONAL
        ),
        None,
    )
    var_keyword = next(
        (
            parameter
            for parameter in parameters
            if parameter.kind is inspect.Parameter.VAR_KEYWORD
        ),
        None,
    )

    issues: list[BindIssue] = []
    positional_targets: list[str | None] = []
    used_parameters: set[str] = set()

    for index, _value in enumerate(args):
        if index < len(positional_parameters):
            target = positional_parameters[index].name
            positional_targets.append(target)
            used_parameters.add(target)
        elif var_positional is not None:
            positional_targets.append(var_positional.name)
        else:
            positional_targets.append(None)
            issues.append(
                BindIssue(
                    code="too_many_positional",
                    message=(
                        f"too many positional arguments at index {index}; "
                        "there is no positional parameter for it"
                    ),
                    index=index,
                )
            )

    keyword_targets: dict[str, str] = {}
    for keyword_name in kwargs:
        parameter = parameter_by_name.get(keyword_name)
        if parameter is None:
            if var_keyword is not None:
                keyword_targets[keyword_name] = var_keyword.name
            else:
                issues.append(
                    BindIssue(
                        code="unexpected_keyword",
                        message=f"unexpected keyword argument {keyword_name!r}",
                        parameter=keyword_name,
                    )
                )
            continue

        keyword_targets[keyword_name] = parameter.name
        if parameter.name in used_parameters:
            issues.append(
                BindIssue(
                    code="duplicate_argument",
                    message=f"multiple values for argument {parameter.name!r}",
                    parameter=parameter.name,
                )
            )
        used_parameters.add(parameter.name)

    missing_parameters = [
        parameter
        for parameter in parameters
        if (
            parameter.default is inspect.Parameter.empty
            and parameter.name not in used_parameters
            and parameter.kind
            not in {
                inspect.Parameter.VAR_POSITIONAL,
                inspect.Parameter.VAR_KEYWORD,
            }
        )
    ]
    issues.extend(
        BindIssue(
            code="missing_required",
            message=f"missing required argument {parameter.name!r}",
            parameter=parameter.name,
        )
        for parameter in missing_parameters
    )

    return Diagnosis(
        ok=not issues,
        issues=issues,
        positional_targets=positional_targets,
        keyword_targets=keyword_targets,
    )


def _canonical_bind_error(
    signature: inspect.Signature,
    args: Sequence[Any],
    kwargs: Mapping[str, Any],
) -> str | None:
    try:
        signature.bind(*args, **kwargs)
    except TypeError as exc:
        return str(exc)
    return None


def _coerce_call(
    call: (
        CallSpec
        | Mapping[str, Any]
        | Sequence[Any]
        | tuple[Sequence[Any], Mapping[str, Any]]
    ),
) -> CallSpec:
    if isinstance(call, CallSpec):
        return call
    if isinstance(call, Mapping):
        return CallSpec(kwargs=dict(call))
    if (
        isinstance(call, tuple)
        and len(call) == 2
        and isinstance(call[1], Mapping)
    ):
        args, kwargs = call
        return CallSpec(tuple(args), dict(kwargs))
    if isinstance(call, Sequence) and not isinstance(call, (str, bytes)):
        return CallSpec(tuple(call))
    msg = (
        "call must be a CallSpec, keyword mapping, (args, kwargs), "
        "or sequence of args"
    )
    raise TypeError(msg)


def _resolve_string_annotation(annotation: str, cls: type) -> Any:
    module = sys.modules.get(getattr(cls, "__module__", ""))
    globals_dict = dict(getattr(module, "__dict__", {}))
    globals_dict.setdefault("__name__", getattr(cls, "__module__", ""))
    try:
        return eval(annotation, globals_dict, {})
    except Exception:  # noqa: BLE001
        return object


def _typing_union() -> Any:
    import typing

    return typing


def _value_for_annotation(  # noqa: PLR0911
    annotation: Any, cls: type, depth: int = 0
) -> Any:
    if depth > 3:
        return object()
    if isinstance(annotation, str):
        annotation = _resolve_string_annotation(annotation, cls)
        if annotation is object:
            return object()

    if annotation is None or annotation is type(None):
        return None
    if annotation is bool:
        return True
    if annotation is int:
        return 1
    if annotation is float:
        return 1.0
    if annotation is complex:
        return 1j
    if annotation is str:
        return "witness"
    if annotation is bytes:
        return b"witness"
    if annotation is bytearray:
        return bytearray(b"witness")
    if annotation is _datetime.date:
        return _datetime.date(2026, 1, 1)
    if annotation is _datetime.datetime:
        return _datetime.datetime(2026, 1, 1, tzinfo=_datetime.timezone.utc)
    if annotation is Path:
        return Path("witness")
    if annotation is _uuid.UUID:
        return _uuid.UUID(int=0)

    origin = get_origin(annotation)
    arguments = get_args(annotation)
    union_type = getattr(types, "UnionType", None)
    typing_union_type = getattr(_typing_union(), "Union", None)

    if origin is union_type or origin is typing_union_type:
        for argument in arguments:
            if argument is not type(None):
                return _value_for_annotation(argument, cls, depth + 1)
        return None

    if origin is Any:
        return "witness"

    if origin is not None:
        if origin is list or origin is Sequence or origin is Iterable:
            return []
        if origin is dict or origin is Mapping:
            return {}
        if origin is set:
            return set()
        if origin is frozenset:
            return frozenset()
        if origin is tuple:
            return ()
        if getattr(origin, "__name__", "") == "Literal":
            return arguments[0]
        if origin is type:
            return object

    if isinstance(annotation, type):
        if issubclass(annotation, enum.Enum):
            members = list(annotation)
            return members[0] if members else object()
        if issubclass(annotation, list):
            return []
        if issubclass(annotation, dict):
            return {}
        if issubclass(annotation, set):
            return set()
        if issubclass(annotation, frozenset):
            return frozenset()
        if issubclass(annotation, tuple):
            return ()
        if attrs_has(annotation):
            return _generate_attrs_witness(annotation)
        return object()

    if arguments:
        return _value_for_annotation(arguments[0], cls, depth + 1)
    return object()


def _generate_attrs_witness(cls: type) -> Any:
    model = _model_class(cls)
    kwargs: dict[str, Any] = {}
    args: list[Any] = []
    for parameter in model.parameters:
        value = _value_for_annotation(parameter.annotation, cls)
        if parameter.kind in {
            inspect.Parameter.POSITIONAL_ONLY,
            inspect.Parameter.POSITIONAL_OR_KEYWORD,
        }:
            args.append(value)
        else:
            kwargs[parameter.name] = value
    try:
        return cls(*args, **kwargs)
    except Exception:  # noqa: BLE001
        return object()


def _witness_value(
    parameter: ParameterInfo,
    cls: type,
    value_factory: Callable[[ParameterInfo, Any], Any] | None,
) -> Any:
    if value_factory is not None:
        return value_factory(parameter, parameter.attribute)
    annotation = parameter.annotation
    if (
        annotation is inspect.Parameter.empty
        and parameter.attribute is not None
    ):
        annotation = getattr(parameter.attribute, "type", None)
    return _value_for_annotation(annotation, cls)


def _render_value(value: Any) -> str:
    if value is PLACEHOLDER:
        return "<witness-value>"
    try:
        return repr(value)
    except Exception:  # noqa: BLE001
        return f"<{type(value).__name__}>"


def render_call_code(
    class_name: str, args: Sequence[Any], kwargs: Mapping[str, Any]
) -> str:
    parts = [_render_value(value) for value in args]
    parts.extend(
        f"{name}={_render_value(value)}" for name, value in kwargs.items()
    )
    return f"{class_name}({', '.join(parts)})"


def _exception_phase(error: BaseException) -> str:
    for frame in traceback.extract_tb(error.__traceback__):
        source_line = frame.line or ""
        if "__attr_validator_" in source_line:
            return "validation"
        if frame.name == "__attrs_post_init__":
            return "post_init"
        if (
            "converter" in (frame.filename or "").lower()
            or "_convert" in source_line
        ):
            return "conversion"
    return "construction"


def run_witness(
    cls: type,
    call: CallSpec,
    role: str,
    *,
    value_factory: Callable[[ParameterInfo, Any], Any] | None = None,
) -> WitnessResult:
    """Bind and execute one small call witness on cls."""

    model = _model_class(cls)
    diagnosis = diagnose_signature(model.signature, call.args, call.kwargs)
    code = render_call_code(cls.__name__, call.args, call.kwargs)
    if not diagnosis.ok:
        error = next(iter(diagnosis.issues), None)
        return WitnessResult(
            role=role,
            code=code,
            signature_bound=False,
            executed=False,
            success=False,
            phase="signature",
            error_type="TypeError",
            error_message=error.message
            if error is not None
            else "signature binding failed",
        )

    resolved_args: list[Any] = []
    for index, argument_value in enumerate(call.args):
        if argument_value is PLACEHOLDER:
            parameter_name = diagnosis.positional_targets[index]
            parameter = (
                model.by_name.get(parameter_name) if parameter_name else None
            )
            resolved_value = (
                _witness_value(parameter, cls, value_factory)
                if parameter is not None
                else object()
            )
        else:
            resolved_value = argument_value
        resolved_args.append(resolved_value)

    resolved_kwargs: dict[str, Any] = {}
    for keyword_name, keyword_value in call.kwargs.items():
        if keyword_value is PLACEHOLDER:
            parameter_name = diagnosis.keyword_targets.get(
                keyword_name, keyword_name
            )
            parameter = model.by_name.get(parameter_name)
            resolved_keyword_value = (
                _witness_value(parameter, cls, value_factory)
                if parameter is not None
                else object()
            )
        else:
            resolved_keyword_value = keyword_value
        resolved_kwargs[keyword_name] = resolved_keyword_value

    code = render_call_code(cls.__name__, resolved_args, resolved_kwargs)
    try:
        instance = cls(*resolved_args, **resolved_kwargs)
    except Exception as error:  # noqa: BLE001
        return WitnessResult(
            role=role,
            code=code,
            signature_bound=True,
            executed=True,
            success=False,
            phase=_exception_phase(error),
            error_type=type(error).__name__,
            error_message=str(error),
        )

    return WitnessResult(
        role=role,
        code=code,
        signature_bound=True,
        executed=True,
        success=True,
        phase="completed",
        instance_repr=repr(instance),
    )


def generate_representative_calls(
    cls: type,
    *,
    value_factory: Callable[[ParameterInfo, Any], Any] | None = None,
) -> list[CallSpec]:
    """Generate minimal old-style witnesses from an attrs signature."""

    model = _model_class(cls)
    values: dict[str, Any] = {}
    for parameter in model.parameters:
        values[parameter.name] = _witness_value(parameter, cls, value_factory)

    positional_values = [
        values[parameter.name]
        for parameter in model.parameters
        if parameter.kind
        in {
            inspect.Parameter.POSITIONAL_ONLY,
            inspect.Parameter.POSITIONAL_OR_KEYWORD,
        }
    ]
    positional_code = render_call_code(cls.__name__, positional_values, {})
    keyword_code = render_call_code(cls.__name__, (), values)

    return [
        CallSpec(
            args=tuple(positional_values),
            label="generated:positional",
            expression=positional_code,
        ),
        CallSpec(
            kwargs=dict(values),
            label="generated:all-keywords",
            expression=keyword_code,
        ),
    ]


def _plan_correction(
    call: CallSpec,
    old_model: ClassModel,
    new_model: ClassModel,
    keyword_map: Mapping[str, str],
    parameter_map: Mapping[str, str],
    mapping_by_old_keyword: Mapping[str, FieldMapping],
) -> CorrectionPlan | None:
    old_diagnosis = diagnose_signature(
        old_model.signature, call.args, call.kwargs
    )
    args = list(call.args)
    kwargs = dict(call.kwargs)
    changes: list[Change] = []
    tags: set[str] = set()

    initial_new_diagnosis = diagnose_signature(
        new_model.signature, args, kwargs
    )
    tags |= _inherited_tags(new_model, initial_new_diagnosis)
    for issue in initial_new_diagnosis.issues:
        if issue.code != "unexpected_keyword" or issue.parameter is None:
            continue
        new_keyword = keyword_map.get(issue.parameter)
        if new_keyword is None or new_keyword not in new_model.by_name:
            continue
        if new_keyword in kwargs:
            continue
        kwargs[new_keyword] = kwargs.pop(issue.parameter)
        mapping = mapping_by_old_keyword.get(issue.parameter)
        inherited = mapping.inherited if mapping is not None else False
        changes.append(
            Change(
                kind="rename_keyword",
                old=issue.parameter,
                new=new_keyword,
                inherited=inherited,
            )
        )
        tags.add("renamed_keyword")
        if inherited:
            tags.add("inherited_field")

    diagnosis = diagnose_signature(new_model.signature, args, kwargs)
    moved_indices: set[int] = set()
    for index, target_name in enumerate(diagnosis.positional_targets):
        if (
            target_name is not None
            or index >= len(args)
            or index in moved_indices
        ):
            continue

        old_target = (
            old_diagnosis.positional_targets[index]
            if index < len(old_diagnosis.positional_targets)
            else None
        )
        suggested = parameter_map.get(old_target) if old_target else None
        if suggested is None and old_target in new_model.by_name:
            suggested = old_target
        if suggested not in new_model.by_name or suggested in kwargs:
            continue

        parameter = new_model.by_name[suggested]
        new_attribute = new_model.attr_by_alias.get(suggested)
        inherited = bool(getattr(new_attribute, "inherited", False))
        kwargs[suggested] = args[index]
        moved_indices.add(index)
        changes.append(
            Change(
                kind="convert_positional_to_keyword",
                old=old_target,
                new=suggested,
                index=index,
                inherited=inherited,
                keyword_only=parameter.kind is inspect.Parameter.KEYWORD_ONLY,
            )
        )
        tags.add("positional_to_keyword")
        if parameter.kind is inspect.Parameter.KEYWORD_ONLY:
            tags.add("keyword_only_parameter")
        if inherited:
            tags.add("inherited_field")

    if moved_indices:
        args = [
            value
            for index, value in enumerate(args)
            if index not in moved_indices
        ]

    final_diagnosis = diagnose_signature(new_model.signature, args, kwargs)
    if final_diagnosis.ok and changes:
        return CorrectionPlan(
            args=tuple(args),
            kwargs=kwargs,
            changes=changes,
            tags=tags,
            diagnosis=final_diagnosis,
        )
    return None


def _positional_drift_tags(
    call: CallSpec,
    old_model: ClassModel,
    new_model: ClassModel,
    parameter_map: Mapping[str, str],
    tags: list[str],
    notes: list[str],
) -> None:
    old_diagnosis = diagnose_signature(
        old_model.signature, call.args, call.kwargs
    )
    new_diagnosis = diagnose_signature(
        new_model.signature, call.args, call.kwargs
    )
    for index, old_target in enumerate(old_diagnosis.positional_targets):
        new_target = (
            new_diagnosis.positional_targets[index]
            if index < len(new_diagnosis.positional_targets)
            else None
        )
        expected = parameter_map.get(old_target) if old_target else None
        if (
            old_target is not None
            and new_target is not None
            and expected != new_target
        ):
            tags.append("positional_mapping_drift")
            notes.append(
                f"positional argument {index} maps from {old_target!r} to "
                f"{new_target!r}; expected migrated parameter {expected!r}"
            )


def _inherited_tags(model: ClassModel, diagnosis: Diagnosis) -> set[str]:
    target_names = [
        target
        for target in (
            *diagnosis.positional_targets,
            *diagnosis.keyword_targets.values(),
        )
        if target is not None
    ]
    for target_name in target_names:
        attribute = model.attr_by_alias.get(target_name)
        if bool(getattr(attribute, "inherited", False)):
            return {"inherited_field"}
    return set()


def audit_call(
    old_cls: type,
    new_cls: type,
    call: CallSpec | Sequence[Any] | tuple[Sequence[Any], Mapping[str, Any]],
    *,
    field_mappings: Sequence[FieldMapping] | None = None,
    keyword_map: Mapping[str, str] | None = None,
    parameter_map: Mapping[str, str] | None = None,
    run_witnesses: bool = True,
    run_old_witness: bool = True,
    value_factory: Callable[[ParameterInfo, Any], Any] | None = None,
) -> CallAudit:
    """Audit one old call against new_cls and optionally run witnesses."""

    old_model = _model_class(old_cls)
    new_model = _model_class(new_cls)
    call = _coerce_call(call)

    if field_mappings is None or keyword_map is None or parameter_map is None:
        mappings, inferred_keyword_map, inferred_parameter_map = (
            _build_field_mappings(old_model, new_model, None)
        )
        field_mappings = mappings
        keyword_map = inferred_keyword_map
        parameter_map = inferred_parameter_map

    mapping_by_old_keyword = {
        mapping.old_keyword: mapping
        for mapping in field_mappings
        if mapping.old_keyword is not None
    }

    old_diagnosis = diagnose_signature(
        old_model.signature, call.args, call.kwargs
    )
    new_diagnosis = diagnose_signature(
        new_model.signature, call.args, call.kwargs
    )
    old_status = SignatureStatus(
        bound=old_diagnosis.ok,
        error=(
            None
            if old_diagnosis.ok
            else _canonical_bind_error(
                old_model.signature, call.args, call.kwargs
            )
        ),
    )
    new_status = SignatureStatus(
        bound=new_diagnosis.ok,
        error=(
            None
            if new_diagnosis.ok
            else _canonical_bind_error(
                new_model.signature, call.args, call.kwargs
            )
        ),
    )

    label = call.label or call.expression or call.location or "<call>"
    tags: list[str] = []
    notes: list[str] = []
    changes: list[Change] = []
    witnesses: list[WitnessResult] = []

    if call.dynamic:
        notes.append(
            "Call contains *args or **kwargs; its exact arity cannot be "
            "checked from the source shape alone."
        )
        return CallAudit(
            label=label,
            group=Group.UNRESOLVED,
            title="Dynamic call needs a concrete witness",
            tags=["dynamic_arguments"],
            old_signature=old_status,
            new_signature=new_status,
            changes=[],
            witnesses=witnesses,
            location=call.location,
            expression=call.expression,
            notes=notes,
        )

    if not old_diagnosis.ok:
        notes.extend(issue.message for issue in old_diagnosis.issues)
        if run_witnesses:
            witnesses.append(
                run_witness(
                    old_cls, call, "old_baseline", value_factory=value_factory
                )
            )
            witnesses.append(
                run_witness(
                    new_cls, call, "new_original", value_factory=value_factory
                )
            )
        return CallAudit(
            label=label,
            group=Group.INVALID_OLD_CALL,
            title="Call does not bind to the old class",
            tags=["invalid_old_call"],
            old_signature=old_status,
            new_signature=new_status,
            changes=[],
            witnesses=witnesses,
            location=call.location,
            expression=call.expression,
            notes=notes,
        )

    if new_diagnosis.ok:
        _positional_drift_tags(
            call, old_model, new_model, parameter_map, tags, notes
        )
        tags.extend(_inherited_tags(new_model, new_diagnosis))
        if run_witnesses:
            if run_old_witness:
                witnesses.append(
                    run_witness(
                        old_cls,
                        call,
                        "old_baseline",
                        value_factory=value_factory,
                    )
                )
            witnesses.append(
                run_witness(
                    new_cls, call, "new_original", value_factory=value_factory
                )
            )
        return CallAudit(
            label=label,
            group=Group.BINDABLE,
            title="Old call still binds on the new class",
            tags=sorted(set(tags)),
            old_signature=old_status,
            new_signature=new_status,
            changes=[],
            witnesses=witnesses,
            location=call.location,
            expression=call.expression,
            notes=notes,
        )

    plan = _plan_correction(
        call,
        old_model,
        new_model,
        keyword_map,
        parameter_map,
        mapping_by_old_keyword,
    )

    if plan is not None:
        changes = plan.changes
        tags = sorted(plan.tags)
        if any(
            change.kind == "convert_positional_to_keyword"
            for change in changes
        ):
            group = Group.KEYWORD_ONLY
            title = (
                "Positional call fails because parameters are keyword-only "
                "or inherited"
            )
        else:
            group = Group.KEYWORD_RENAME
            title = "Old keyword names need to be renamed"

        if run_witnesses:
            if run_old_witness:
                witnesses.append(
                    run_witness(
                        old_cls,
                        call,
                        "old_baseline",
                        value_factory=value_factory,
                    )
                )
            witnesses.append(
                run_witness(
                    new_cls, call, "new_original", value_factory=value_factory
                )
            )
            corrected_call = CallSpec(
                args=plan.args,
                kwargs=plan.kwargs,
                label=f"{call.label} (corrected)",
                location=call.location,
                expression=call.expression,
            )
            witnesses.append(
                run_witness(
                    new_cls,
                    corrected_call,
                    "new_corrected",
                    value_factory=value_factory,
                )
            )

        return CallAudit(
            label=label,
            group=group,
            title=title,
            tags=tags,
            old_signature=old_status,
            new_signature=new_status,
            changes=changes,
            witnesses=witnesses,
            location=call.location,
            expression=call.expression,
            notes=notes,
        )

    issue_codes = sorted({issue.code for issue in new_diagnosis.issues})
    tags.extend(issue_codes)
    for issue in new_diagnosis.issues:
        if issue.parameter is not None:
            parameter = new_model.by_name.get(issue.parameter)
            attribute = new_model.attr_by_alias.get(issue.parameter)
            if (
                parameter is not None
                and parameter.kind is inspect.Parameter.KEYWORD_ONLY
            ):
                tags.append("keyword_only_parameter")
            if bool(getattr(attribute, "inherited", False)):
                tags.append("inherited_field")
        notes.append(issue.message)

    if run_witnesses:
        if run_old_witness:
            witnesses.append(
                run_witness(
                    old_cls, call, "old_baseline", value_factory=value_factory
                )
            )
        witnesses.append(
            run_witness(
                new_cls, call, "new_original", value_factory=value_factory
            )
        )

    return CallAudit(
        label=label,
        group=Group.UNRESOLVED,
        title="No deterministic keyword or positional correction found",
        tags=sorted(set(tags)),
        old_signature=old_status,
        new_signature=new_status,
        changes=[],
        witnesses=witnesses,
        location=call.location,
        expression=call.expression,
        notes=notes,
    )


def _count_report(audits: Sequence[CallAudit]) -> dict[str, int]:
    counts = {
        Group.BINDABLE: 0,
        Group.KEYWORD_RENAME: 0,
        Group.KEYWORD_ONLY: 0,
        Group.UNRESOLVED: 0,
        Group.INVALID_OLD_CALL: 0,
    }
    for audit in audits:
        counts[audit.group] = counts.get(audit.group, 0) + 1

    new_witnesses = [
        witness
        for audit in audits
        for witness in audit.witnesses
        if witness.role.startswith("new")
    ]
    counts["total_calls"] = len(audits)
    counts["new_witness_results"] = len(new_witnesses)
    counts["new_signature_bound"] = sum(
        witness.signature_bound for witness in new_witnesses
    )
    counts["new_runtime_success"] = sum(
        witness.success for witness in new_witnesses
    )
    counts["new_validation_failures"] = sum(
        witness.phase == "validation" for witness in new_witnesses
    )
    counts["new_runtime_failures"] = sum(
        witness.executed
        and not witness.success
        and witness.phase != "validation"
        for witness in new_witnesses
    )
    counts["new_signature_failures"] = sum(
        not witness.signature_bound for witness in new_witnesses
    )
    return counts


def compare_attrs_classes(
    old_cls: type,
    new_cls: type,
    calls: Sequence[CallSpec] | None = None,
    *,
    renames: Mapping[str, str] | Sequence[tuple[str, str]] | None = None,
    run_witnesses: bool = True,
    run_old_witness: bool = True,
    value_factory: Callable[[ParameterInfo, Any], Any] | None = None,
) -> AuditReport:
    """Compare calls made against old_cls with new_cls.

    When calls is omitted, two small canonical witnesses are generated from
    the old signature. Pass an empty sequence to compare only the classes and
    field mappings.
    """

    old_model = _model_class(old_cls)
    new_model = _model_class(new_cls)
    mappings, keyword_map, parameter_map = _build_field_mappings(
        old_model, new_model, renames
    )

    if calls is None:
        audit_calls = generate_representative_calls(
            old_cls, value_factory=value_factory
        )
    else:
        audit_calls = list(calls)

    audits = [
        audit_call(
            old_cls,
            new_cls,
            call,
            field_mappings=mappings,
            keyword_map=keyword_map,
            parameter_map=parameter_map,
            run_witnesses=run_witnesses,
            run_old_witness=run_old_witness,
            value_factory=value_factory,
        )
        for call in audit_calls
    ]
    return AuditReport(
        old_class=_class_name(old_cls),
        new_class=_class_name(new_cls),
        field_mappings=mappings,
        audits=audits,
        counts=_count_report(audits),
    )


_EXCLUDED_DIRECTORIES = {
    ".git",
    ".venv",
    "__pycache__",
    "node_modules",
    "build",
    "dist",
    ".tox",
    ".mypy_cache",
    ".ruff_cache",
    ".pytest_cache",
}


def _iter_python_files(path: str | Path) -> Iterable[Path]:
    root = Path(path)
    if root.is_file():
        yield root
        return
    if not root.is_dir():
        msg = f"scan path does not exist or is not a directory: {root}"
        raise FileNotFoundError(msg)
    for source_path in sorted(root.rglob("*.py")):
        if any(part in _EXCLUDED_DIRECTORIES for part in source_path.parts):
            continue
        yield source_path


class _CallSiteCollector(ast.NodeVisitor):
    def __init__(self, old_class: type, source_path: Path):
        self.target_name = old_class.__name__
        self.target_module = getattr(old_class, "__module__", "") or ""
        self.source_path = source_path
        self.direct_names = {self.target_name}
        self.module_aliases: dict[str, str] = {}
        self.calls: list[CallSpec] = []

    def visit_Import(self, node: ast.Import) -> None:
        for alias in node.names:
            if alias.asname:
                self.module_aliases[alias.asname] = alias.name
            else:
                self.module_aliases[alias.name.split(".")[0]] = (
                    alias.name.split(".")[0]
                )
        self.generic_visit(node)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        module = node.module or ""
        if node.level:
            module = "." * node.level + module
        for alias in node.names:
            local_name = alias.asname or alias.name
            if alias.name in {self.target_name, "*"}:
                self.direct_names.add(
                    local_name if alias.name != "*" else self.target_name
                )
            if alias.name != "*":
                if module and not module.startswith("."):
                    self.module_aliases[local_name] = f"{module}.{alias.name}"
                else:
                    self.module_aliases[local_name] = f"{module}{alias.name}"
        self.generic_visit(node)

    def _resolve_dotted(self, node: ast.AST) -> str | None:
        if isinstance(node, ast.Name):
            return self.module_aliases.get(node.id, node.id)
        if isinstance(node, ast.Attribute):
            base = self._resolve_dotted(node.value)
            return f"{base}.{node.attr}" if base else node.attr
        return None

    def _is_target_attribute_call(self, node: ast.Call) -> bool:
        function = node.func
        if isinstance(function, ast.Name):
            return function.id in self.direct_names
        if (
            isinstance(function, ast.Attribute)
            and function.attr == self.target_name
        ):
            resolved_receiver = self._resolve_dotted(function.value)
            return resolved_receiver == self.target_module
        return False

    def _location(self, node: ast.Call) -> str:
        return f"{self.source_path}:{node.lineno}:{node.col_offset + 1}"

    def visit_Call(self, node: ast.Call) -> None:
        if self._is_target_attribute_call(node):
            args: list[Any] = []
            kwargs: dict[str, Any] = {}
            dynamic = False
            for argument in node.args:
                if isinstance(argument, ast.Starred):
                    dynamic = True
                    args.append(PLACEHOLDER)
                else:
                    args.append(_literal_or_placeholder(argument))
            for keyword in node.keywords:
                if keyword.arg is None:
                    dynamic = True
                else:
                    kwargs[keyword.arg] = _literal_or_placeholder(
                        keyword.value
                    )
            self.calls.append(
                CallSpec(
                    args=tuple(args),
                    kwargs=kwargs,
                    label=f"{self.source_path.name}:{node.lineno}",
                    location=self._location(node),
                    expression=ast.unparse(node),
                    dynamic=dynamic,
                )
            )
        self.generic_visit(node)


def _literal_or_placeholder(node: ast.AST) -> Any:
    try:
        return ast.literal_eval(node)
    except (ValueError, SyntaxError, MemoryError, RecursionError):
        return PLACEHOLDER


def scan_paths(
    paths: str | Path | Iterable[str | Path], old_class: type
) -> ScanResult:
    """Scan files/directories for constructor calls to old_class."""

    if isinstance(paths, (str, Path)):
        path_list: list[str | Path] = [paths]
    else:
        path_list = list(paths)

    calls: list[CallSpec] = []
    errors: list[str] = []
    for path in path_list:
        try:
            files = list(_iter_python_files(path))
        except OSError as error:
            errors.append(f"{path}: {error}")
            continue
        for source_path in files:
            try:
                source = source_path.read_text(encoding="utf-8")
                tree = ast.parse(source, filename=str(source_path))
            except (OSError, SyntaxError, UnicodeDecodeError) as error:
                errors.append(f"{source_path}: {error}")
                continue
            collector = _CallSiteCollector(old_class, source_path)
            collector.visit(tree)
            calls.extend(collector.calls)
    return ScanResult(calls=calls, errors=errors)


def scan_call_sites(
    paths: str | Path | Iterable[str | Path], old_class: type
) -> list[CallSpec]:
    """Convenience wrapper returning only discovered call specifications."""

    return scan_paths(paths, old_class).calls


def audit_paths(
    old_cls: type,
    new_cls: type,
    paths: str | Path | Iterable[str | Path],
    *,
    renames: Mapping[str, str] | Sequence[tuple[str, str]] | None = None,
    run_witnesses: bool = True,
    run_old_witness: bool = True,
    value_factory: Callable[[ParameterInfo, Any], Any] | None = None,
) -> AuditReport:
    """Scan paths for old calls and compare them with new_cls."""

    scan_result = scan_paths(paths, old_cls)
    report = compare_attrs_classes(
        old_cls,
        new_cls,
        calls=scan_result.calls,
        renames=renames,
        run_witnesses=run_witnesses,
        run_old_witness=run_old_witness,
        value_factory=value_factory,
    )
    report.scan_errors = scan_result.errors
    return report


def render_text(report: AuditReport) -> str:
    lines = [
        f"attrs rename audit: {report.old_class} -> {report.new_class}",
        "",
        "Field mappings:",
    ]
    for mapping in report.field_mappings:
        state = "changed" if mapping.changed else "same"
        inherited = " inherited" if mapping.inherited else ""
        lines.append(
            f"  - {mapping.old_field} ({mapping.old_keyword}) -> "
            f"{mapping.new_field} ({mapping.new_keyword}) "
            f"[{mapping.match}; {state}{inherited}]"
        )

    counts = report.counts
    lines.extend(
        [
            "",
            "Summary:",
            f"  calls: {counts['total_calls']}",
            f"  still bindable: {counts[Group.BINDABLE]}",
            f"  keyword rename required: {counts[Group.KEYWORD_RENAME]}",
            f"  inheritance/keyword-only failure: {counts[Group.KEYWORD_ONLY]}",
            f"  unresolved: {counts[Group.UNRESOLVED]}",
            f"  invalid old call: {counts[Group.INVALID_OLD_CALL]}",
            f"  new signature bindings: "
            f"{counts['new_signature_bound']}/{counts['new_witness_results']}",
            f"  new witness successes: {counts['new_runtime_success']}",
            f"  validation failures: {counts['new_validation_failures']}",
            f"  other runtime failures: {counts['new_runtime_failures']}",
            "",
        ]
    )

    for audit in report.audits:
        heading = audit.label or audit.expression or audit.location or "<call>"
        lines.append(f"[{audit.group}] {heading}")
        if audit.location:
            lines.append(f"  location: {audit.location}")
        if audit.expression:
            lines.append(f"  call: {audit.expression}")
        lines.append(
            "  old signature: "
            + (
                "bound"
                if audit.old_signature.bound
                else audit.old_signature.error or "failed"
            )
        )
        lines.append(
            "  new signature: "
            + (
                "bound"
                if audit.new_signature.bound
                else audit.new_signature.error or "failed"
            )
        )
        if audit.tags:
            lines.append(f"  tags: {', '.join(audit.tags)}")
        for change in audit.changes:
            target = f" -> {change.new}" if change.new is not None else ""
            position = (
                f"[arg {change.index}] " if change.index is not None else ""
            )
            flags = []
            if change.inherited:
                flags.append("inherited")
            if change.keyword_only:
                flags.append("keyword-only")
            flag_text = f" ({', '.join(flags)})" if flags else ""
            lines.append(
                f"  change: {change.kind} {position}{change.old}{target}{flag_text}"
            )
        lines.extend(f"  note: {note}" for note in audit.notes)
        for witness in audit.witnesses:
            if witness.success:
                status = "OK"
            elif not witness.signature_bound:
                status = "SIGNATURE-FAIL"
            elif witness.phase == "validation":
                status = "VALIDATION-FAIL"
            else:
                status = f"RUNTIME-FAIL:{witness.phase or 'error'}"
            lines.append(f"  witness {witness.role}: {status} {witness.code}")
            if witness.error_type is not None:
                lines.append(
                    f"    {witness.error_type}: {witness.error_message or ''}"
                )
            if witness.instance_repr is not None:
                lines.append(f"    instance: {witness.instance_repr}")
        lines.append("")

    if report.scan_errors:
        lines.append("Scan errors:")
        lines.extend(f"  - {error}" for error in report.scan_errors)
        lines.append("")
    return "\n".join(lines).rstrip() + "\n"


def render_json(report: AuditReport) -> str:
    return (
        json.dumps(report.to_dict(), ensure_ascii=False, indent=2, default=str)
        + "\n"
    )


def load_attrs_class(spec: str, python_paths: Sequence[str] = ()) -> type:
    """Load an attrs class from module:Class or module.Class."""

    for python_path in python_paths:
        if python_path not in sys.path:
            sys.path.insert(0, python_path)

    if ":" in spec:
        module_name, class_name = spec.split(":", 1)
    else:
        module_name, separator, class_name = spec.rpartition(".")
        if not separator:
            msg = "class spec must be module:Class or module.Class"
            raise ValueError(msg)

    try:
        module = importlib.import_module(module_name)
    except ImportError as error:
        msg = f"cannot import module {module_name!r}: {error}"
        raise ImportError(msg) from error

    try:
        cls = getattr(module, class_name)
    except AttributeError as error:
        msg = f"module {module_name!r} has no class {class_name!r}"
        raise AttributeError(msg) from error

    if not attrs_has(cls):
        msg = f"{spec!r} is not an attrs class"
        raise TypeError(msg)
    return cls


def _load_calls_json(path: str | Path) -> list[CallSpec]:
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    if isinstance(data, Mapping):
        data = data.get("calls", [])
    calls: list[CallSpec] = []
    for index, item in enumerate(data):
        calls.append(
            CallSpec(
                args=tuple(item.get("args", ())),
                kwargs=dict(item.get("kwargs", {})),
                label=item.get("label", f"json:{index}"),
                location=item.get("location"),
                expression=item.get("expression"),
                dynamic=bool(item.get("dynamic", False)),
            )
        )
    return calls


def _parse_renames(values: Sequence[str]) -> list[tuple[str, str]]:
    renames: list[tuple[str, str]] = []
    for value in values:
        old, separator, new = value.partition("=")
        if not separator or not old or not new:
            msg = f"--rename expects old=new, got {value!r}"
            raise ValueError(msg)
        renames.append((old, new))
    return renames


def _strict_failed(report: AuditReport) -> bool:
    blocking_groups = {
        Group.KEYWORD_RENAME,
        Group.KEYWORD_ONLY,
        Group.UNRESOLVED,
        Group.INVALID_OLD_CALL,
    }
    if any(audit.group in blocking_groups for audit in report.audits):
        return True
    return any(
        witness.executed and not witness.success
        for audit in report.audits
        for witness in audit.witnesses
        if witness.role.startswith("new")
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m attrs.rename_audit",
        description=(
            "Compare old attrs constructor calls with a renamed attrs class "
            "and verify binding plus validation witnesses."
        ),
    )
    parser.add_argument(
        "--old", required=True, help="Old class as module:Class"
    )
    parser.add_argument(
        "--new", required=True, help="New class as module:Class"
    )
    parser.add_argument(
        "--scan",
        action="append",
        default=[],
        help="Python file or directory to scan; may be repeated",
    )
    parser.add_argument(
        "--calls-json", help="JSON file containing CallSpec objects"
    )
    parser.add_argument(
        "--rename",
        action="append",
        default=[],
        help="Explicit old=new field/keyword mapping; may be repeated",
    )
    parser.add_argument(
        "--python-path",
        action="append",
        default=[],
        help="Directory to add to sys.path before loading classes",
    )
    parser.add_argument(
        "--format",
        choices=("text", "json"),
        default="text",
        help="Report format (default: text)",
    )
    parser.add_argument(
        "--output", help="Write report to this file instead of stdout"
    )
    parser.add_argument(
        "--no-witnesses",
        action="store_true",
        help="Only perform signature comparison; do not execute witnesses",
    )
    parser.add_argument(
        "--no-old-witness",
        action="store_true",
        help="Do not execute the original calls against the old class",
    )
    parser.add_argument(
        "--strict",
        action="store_true",
        help="Exit status 1 when migration work or a new witness failure remains",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        old_cls = load_attrs_class(args.old, args.python_path)
        new_cls = load_attrs_class(args.new, args.python_path)
        renames = _parse_renames(args.rename)
        calls: list[CallSpec] = []
        scan_errors: list[str] = []
        if args.calls_json:
            calls.extend(_load_calls_json(args.calls_json))
        if args.scan:
            scan_result = scan_paths(args.scan, old_cls)
            calls.extend(scan_result.calls)
            scan_errors = scan_result.errors

        report = compare_attrs_classes(
            old_cls,
            new_cls,
            calls=calls or None,
            renames=renames,
            run_witnesses=not args.no_witnesses,
            run_old_witness=not args.no_old_witness,
        )
        report.scan_errors.extend(scan_errors)
        output = (
            render_json(report)
            if args.format == "json"
            else render_text(report)
        )
        if args.output:
            Path(args.output).write_text(output, encoding="utf-8")
        else:
            sys.stdout.write(output)
    except (
        ImportError,
        AttributeError,
        TypeError,
        ValueError,
        OSError,
        json.JSONDecodeError,
    ) as error:
        parser.error(str(error))
        return 2

    return 1 if args.strict and _strict_failed(report) else 0


if __name__ == "__main__":
    raise SystemExit(main())
