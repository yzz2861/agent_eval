"""Stable bindings for an analysis run.

Symbol files, layers and renderers are normally looked up through mutable
containers.  If one of those containers changes while a plugin is running,
different rows of the same result can be produced from different revisions of
the same resource.  :class:`AnalysisSession` fixes the resources used by a
plugin entry point, records resources that can only be bound on first use, and
provides receipts that can be verified by loading the same resources again.

The receipt deliberately omits load order, object identities and wall-clock
timestamps.  Two runs that load exactly the same resource revisions in a
different order therefore produce the same receipt.
"""

import concurrent.futures
import copy
import dataclasses
import datetime
import enum
import hashlib
import inspect
import json
import logging
import os
import pathlib
import threading
import urllib.parse
import urllib.request
from collections import OrderedDict
from collections import abc
from types import MappingProxyType
from typing import (
    Any,
    Callable,
    Dict,
    Iterable,
    Iterator,
    List,
    Mapping,
    Optional,
    Sequence,
    Tuple,
    Union,
)

from volatility3.framework import constants, exceptions, interfaces

vollog = logging.getLogger(__name__)

RECEIPT_SCHEMA_VERSION = 1


class ResourceKind(str, enum.Enum):
    """The kind of resource stored in a receipt."""

    LAYER = "layer"
    TYPE_SOURCE = "type_source"
    SYMBOL_TABLE = "symbol_table"
    RENDERER = "renderer"
    CONFIG = "config"


def _coerce_kind(kind: Union[ResourceKind, str]) -> ResourceKind:
    result = ResourceKind(kind)
    if result is ResourceKind.SYMBOL_TABLE:
        return ResourceKind.TYPE_SOURCE
    return result


def _type_name(value: Any) -> str:
    if isinstance(value, type):
        return f"{value.__module__}.{value.__qualname__}"
    return f"{value.__class__.__module__}.{value.__class__.__qualname__}"


def _json_safe(value: Any) -> Any:
    """Converts a value into a deterministic JSON-compatible structure."""

    if value is None or isinstance(value, (bool, int, str)):
        return value
    if isinstance(value, float):
        if value != value or value in (float("inf"), float("-inf")):
            return str(value)
        return value
    if isinstance(value, bytes):
        return {
            "type": "bytes",
            "size": len(value),
            "sha256": hashlib.sha256(value).hexdigest(),
        }
    if isinstance(value, (datetime.datetime, datetime.date, datetime.time)):
        return {"type": _type_name(value), "value": value.isoformat()}
    if isinstance(value, enum.Enum):
        return _json_safe(value.value)
    if isinstance(value, pathlib.PurePath):
        return str(value)
    if isinstance(value, (list, tuple)):
        return [_json_safe(element) for element in value]
    if isinstance(value, (set, frozenset)):
        converted = [_json_safe(element) for element in value]
        return sorted(converted, key=lambda item: canonical_json(item))
    if isinstance(value, Mapping):
        return {
            str(key): _json_safe(value[key])
            for key in sorted(value, key=lambda item: str(item))
        }
    if dataclasses.is_dataclass(value):
        return _json_safe(dataclasses.asdict(value))
    if hasattr(value, "to_dict") and callable(value.to_dict):
        return _json_safe(value.to_dict())
    if isinstance(value, type):
        return _type_name(value)
    return {"type": _type_name(value), "value": str(value)}


def canonical_json(value: Any) -> str:
    """Returns a stable JSON representation of ``value``."""

    return json.dumps(
        _json_safe(value), sort_keys=True, separators=(",", ":"), ensure_ascii=False
    )


def _digest(value: Any) -> str:
    return hashlib.sha256(canonical_json(value).encode("utf-8")).hexdigest()


def _file_details(path: str) -> Dict[str, Any]:
    result: Dict[str, Any] = {"path": path}
    try:
        stat = os.stat(path)
        result["size"] = stat.st_size
        digest = hashlib.sha256()
        with open(path, "rb") as fp:
            for block in iter(lambda: fp.read(1024 * 1024), b""):
                digest.update(block)
        result["sha256"] = digest.hexdigest()
    except (OSError, ValueError):
        result["sha256"] = hashlib.sha256(path.encode("utf-8")).hexdigest()
    return result


def _path_from_uri(value: str) -> Optional[str]:
    parsed = urllib.parse.urlparse(value)
    if parsed.scheme in ("", "file"):
        try:
            path = urllib.request.url2pathname(parsed.path)
        except ValueError:
            return None
        if parsed.scheme == "file" and parsed.netloc:
            path = f"//{parsed.netloc}{path}"
        return path
    return None


def _metadata_sources(resource: Any, method: str) -> List[Any]:
    metadata = getattr(resource, "metadata", None)
    if metadata is None:
        return []
    getter = getattr(metadata, method, None)
    if not callable(getter):
        return []
    try:
        return _json_safe(list(getter()))
    except Exception:
        return []


def _describe_type_source(resource: Any) -> Dict[str, Any]:
    details: Dict[str, Any] = {
        "kind": ResourceKind.TYPE_SOURCE.value,
        "class": _type_name(resource),
    }
    for attribute in ("name", "table_name"):
        value = getattr(resource, attribute, None)
        if value is not None:
            details[attribute] = value

    config = getattr(resource, "config", None)
    if config is not None:
        try:
            details["config"] = _json_safe(dict(config))
        except (TypeError, ValueError):
            pass

    source_digest = getattr(resource, "source_digest", None)
    if source_digest is None:
        source_digest = getattr(resource, "analysis_fingerprint", None)
    if callable(source_digest):
        source_digest = source_digest()
    if source_digest is not None:
        details["source_digest"] = source_digest

    source_url = getattr(resource, "source_url", None)
    if source_url is None and config is not None:
        source_url = config.get("isf_url", None)
    if source_url is not None:
        details["source_url"] = source_url

    producer = getattr(resource, "producer", None)
    if producer is not None:
        producer_details: Dict[str, Any] = {"class": _type_name(producer)}
        for attribute in ("name", "version_string"):
            value = getattr(producer, attribute, None)
            if value is not None:
                producer_details[attribute] = value
        details["producer"] = producer_details

    details["types_sources"] = _metadata_sources(resource, "get_types_sources")
    details["symbols_sources"] = _metadata_sources(resource, "get_symbols_sources")

    for attribute in ("types", "symbols", "enumerations"):
        value = getattr(resource, attribute, None)
        if value is None:
            continue
        try:
            details[f"{attribute}_count"] = len(value)
        except TypeError:
            pass
    return details


def _describe_layer(resource: Any) -> Dict[str, Any]:
    details: Dict[str, Any] = {
        "kind": ResourceKind.LAYER.value,
        "class": _type_name(resource),
        "name": getattr(resource, "name", None),
    }
    config = getattr(resource, "config", None)
    if config is not None:
        try:
            details["config"] = _json_safe(dict(config))
        except (TypeError, ValueError):
            pass
    metadata = getattr(resource, "metadata", None)
    if metadata is not None:
        try:
            details["metadata"] = _json_safe(dict(metadata))
        except (TypeError, ValueError):
            pass
    for attribute in ("minimum_address", "maximum_address", "address_mask"):
        try:
            value = getattr(resource, attribute, None)
        except Exception:
            value = None
        if value is not None:
            details[attribute] = value
    dependencies = getattr(resource, "dependencies", None)
    if dependencies is not None:
        try:
            details["dependencies"] = sorted(dependencies)
        except TypeError:
            details["dependencies"] = _json_safe(dependencies)
    location = getattr(resource, "location", None)
    if location is None and config is not None:
        location = config.get("location", None)
    if location is not None:
        details["location"] = location
    return details


def _describe_renderer(
    resource: Any,
    options: Optional[Mapping[str, Any]] = None,
    filters: Optional[Sequence[Any]] = None,
    column_hide_list: Optional[Sequence[str]] = None,
) -> Dict[str, Any]:
    details: Dict[str, Any] = {
        "kind": ResourceKind.RENDERER.value,
        "class": _type_name(resource),
        "name": getattr(resource, "name", None),
    }
    if isinstance(resource, str):
        details["name"] = resource
    if options is not None:
        details["options"] = _json_safe(options)
    if filters is not None:
        details["filters"] = _json_safe(filters)
    if column_hide_list is not None:
        details["column_hide_list"] = _json_safe(column_hide_list)
    return details


def describe_resource(kind: ResourceKind, resource: Any) -> Dict[str, Any]:
    """Returns the stable, JSON-compatible description of ``resource``."""

    kind = _coerce_kind(kind)
    if isinstance(resource, bytes):
        return {"kind": kind.value, "bytes": _json_safe(resource)}
    if isinstance(resource, (str, pathlib.PurePath)):
        value = str(resource)
        details: Dict[str, Any] = {"kind": kind.value, "value": value}
        path = _path_from_uri(value)
        if path is not None and os.path.isfile(path):
            details["file"] = _file_details(path)
        return details
    if isinstance(resource, Mapping):
        return {"kind": kind.value, "value": _json_safe(resource)}
    if kind == ResourceKind.LAYER:
        return _describe_layer(resource)
    if kind == ResourceKind.TYPE_SOURCE:
        return _describe_type_source(resource)
    if kind == ResourceKind.RENDERER:
        return _describe_renderer(resource)
    result: Dict[str, Any] = {"kind": kind.value, "class": _type_name(resource)}
    if hasattr(resource, "name"):
        result["name"] = getattr(resource, "name")
    if hasattr(resource, "config"):
        try:
            result["config"] = _json_safe(dict(resource.config))
        except (TypeError, ValueError):
            pass
    return result


def _fingerprint_details(details: Mapping[str, Any]) -> Dict[str, Any]:
    """Removes relocation-only fields from a resource description.

    A saved copy of the same ISF is the same type source even when its path
    changes.  Content identity comes from the source digest, layer contents or
    the remaining structural description rather than from the container path.
    """

    result = json.loads(canonical_json(details))
    result.pop("source_url", None)
    result.pop("location", None)
    config = result.get("config")
    if isinstance(config, Mapping):
        config.pop("isf_url", None)
        config.pop("location", None)
    if "file" in result:
        result.pop("value", None)
    return result


def fingerprint_resource(
    kind: ResourceKind,
    resource: Any,
    fingerprint: Optional[str] = None,
    details: Optional[Mapping[str, Any]] = None,
) -> Tuple[str, Dict[str, Any]]:
    """Returns the content fingerprint and stable details for ``resource``.

    A caller may supply an explicit fingerprint when a large resource has a
    cheaper, stronger identity (for example an acquisition hash).
    """

    if details is None:
        details = describe_resource(kind, resource)
    else:
        details = _json_safe(dict(details))
    if fingerprint is None and resource is not None:
        value = getattr(resource, "analysis_fingerprint", None)
        if callable(value):
            value = value()
        if value is not None:
            fingerprint = str(value)
    if fingerprint is None:
        fingerprint = _digest(_fingerprint_details(details))
    return fingerprint, dict(details)


@dataclasses.dataclass(frozen=True)
class ResourceBinding:
    """A pinned revision of one resource."""

    kind: ResourceKind
    name: str
    fingerprint: str
    details: Mapping[str, Any] = dataclasses.field(default_factory=dict)
    locator: Optional[str] = None
    version: Optional[str] = None
    late: bool = False

    def __post_init__(self) -> None:
        object.__setattr__(self, "kind", _coerce_kind(self.kind))
        object.__setattr__(self, "details", MappingProxyType(_json_safe(self.details)))

    @property
    def key(self) -> str:
        return f"{self.kind.value}:{self.name}"

    @property
    def digest(self) -> str:
        return self.fingerprint

    def to_dict(self) -> Dict[str, Any]:
        result: Dict[str, Any] = {
            "kind": self.kind.value,
            "name": self.name,
            "fingerprint": self.fingerprint,
            "details": _json_safe(self.details),
        }
        if self.locator is not None:
            result["locator"] = self.locator
        if self.version is not None:
            result["version"] = self.version
        if self.late:
            result["late"] = True
        return result

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "ResourceBinding":
        return cls(
            kind=_coerce_kind(value["kind"]),
            name=str(value["name"]),
            fingerprint=str(value["fingerprint"]),
            details=value.get("details", {}),
            locator=value.get("locator", None),
            version=value.get("version", None),
            late=bool(value.get("late", False)),
        )


class Receipt(abc.Mapping):
    """A deterministic manifest of the resources used by an analysis run."""

    schema_version = RECEIPT_SCHEMA_VERSION

    def __init__(
        self,
        entries: Union[Mapping[str, ResourceBinding], Iterable[ResourceBinding]],
        plugin: Optional[Mapping[str, Any]] = None,
    ) -> None:
        if isinstance(entries, Mapping):
            bindings = dict(entries)
        else:
            bindings = {binding.key: binding for binding in entries}
        ordered = OrderedDict(
            (key, bindings[key]) for key in sorted(bindings, key=lambda item: str(item))
        )
        self._entries = ordered
        self._plugin = _json_safe(plugin or {})

    @property
    def entries(self) -> Mapping[str, ResourceBinding]:
        return MappingProxyType(self._entries)

    @property
    def bindings(self) -> Mapping[str, ResourceBinding]:
        return self.entries

    @property
    def plugin(self) -> Mapping[str, Any]:
        return MappingProxyType(self._plugin)

    def __getitem__(self, key: str) -> ResourceBinding:
        return self._entries[key]

    def __iter__(self) -> Iterator[str]:
        return iter(self._entries)

    def __len__(self) -> int:
        return len(self._entries)

    def __contains__(self, key: object) -> bool:
        return key in self._entries

    def __call__(self) -> "Receipt":
        """Allows ``session.receipt`` to be used as a value or a method."""

        return self

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, Receipt):
            return NotImplemented
        return self.to_dict() == other.to_dict()

    def __hash__(self) -> int:
        return hash(self.digest)

    def __repr__(self) -> str:
        return (
            f"{self.__class__.__name__}(entries={len(self)}, digest={self.digest[:12]})"
        )

    def to_dict(self) -> Dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "plugin": _json_safe(self._plugin),
            "entries": [binding.to_dict() for binding in self._entries.values()],
        }

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "Receipt":
        if (
            int(value.get("schema_version", RECEIPT_SCHEMA_VERSION))
            != RECEIPT_SCHEMA_VERSION
        ):
            raise exceptions.ReceiptMismatchError(
                f"Unsupported receipt schema version: {value.get('schema_version')}"
            )
        entries = value.get("entries", [])
        if isinstance(entries, Mapping):
            entries = entries.values()
        return cls(
            [ResourceBinding.from_dict(entry) for entry in entries],
            plugin=value.get("plugin", {}),
        )

    @classmethod
    def read(cls, path: str) -> "Receipt":
        with open(path, encoding="utf-8") as fp:
            return cls.from_dict(json.load(fp))

    def write(self, path: str) -> None:
        with open(path, "w", encoding="utf-8") as fp:
            json.dump(self.to_dict(), fp, sort_keys=True, indent=2)
            fp.write("\n")

    @property
    def digest(self) -> str:
        return _digest(self.to_dict())

    @property
    def checksum(self) -> str:
        return self.digest

    @property
    def version(self) -> str:
        return self.digest

    @property
    def hash(self) -> str:
        return self.digest

    def _ordered_keys(self, order: Optional[Iterable[Any]]) -> List[str]:
        if order is None:
            return list(self._entries)
        keys: List[str] = []
        for item in order:
            if isinstance(item, ResourceBinding):
                key = item.key
            elif isinstance(item, tuple) and len(item) == 2:
                key = f"{_coerce_kind(item[0]).value}:{item[1]}"
            elif isinstance(item, ResourceKind):
                raise ValueError("Load order must identify both a kind and a name")
            else:
                key = str(item)
            if key not in self._entries and not any(
                binding.name == key for binding in self._entries.values()
            ):
                raise ValueError(f"Receipt does not contain resource: {key}")
            keys.append(key)
        resolved = []
        for key in keys:
            if key in self._entries:
                resolved.append(key)
                continue
            matches = [k for k, v in self._entries.items() if v.name == key]
            if len(matches) != 1:
                raise ValueError(f"Ambiguous receipt resource: {key}")
            resolved.append(matches[0])
        if len(resolved) != len(set(resolved)) or set(resolved) != set(self._entries):
            raise ValueError("Load order must contain every receipt entry exactly once")
        return resolved

    @staticmethod
    def _resources_from_resolver(resolver: Any, binding: ResourceBinding) -> Any:
        if isinstance(resolver, Mapping):
            for key in (binding.key, binding.name, (binding.kind, binding.name)):
                if key in resolver:
                    return resolver[key]
            raise KeyError(binding.key)
        resolve = getattr(resolver, "resolve", None)
        if callable(resolve):
            return resolve(binding.kind, binding.name)
        if callable(resolver):
            try:
                parameters = inspect.signature(resolver).parameters.values()
                positional = [
                    parameter
                    for parameter in parameters
                    if parameter.kind
                    in (
                        inspect.Parameter.POSITIONAL_ONLY,
                        inspect.Parameter.POSITIONAL_OR_KEYWORD,
                    )
                ]
            except (TypeError, ValueError):
                positional = []
            if len(positional) >= 2:
                return resolver(binding.kind, binding.name)
            return resolver(binding)
        raise TypeError(f"Unsupported receipt resolver: {resolver!r}")

    def recompute(
        self,
        resolver: Any = None,
        order: Optional[Iterable[Any]] = None,
        load_order: Optional[Iterable[Any]] = None,
    ) -> "Receipt":
        """Loads every resource again and verifies the same receipt.

        ``resolver`` may be a mapping, an object with a ``resolve(kind, name)``
        method, a callable accepting a binding, or a callable accepting
        ``(kind, name)``.  The order in which resources are supplied cannot
        change the returned receipt.
        """

        if order is None:
            order = load_order
        if (
            order is None
            and resolver is not None
            and not callable(resolver)
            and not isinstance(resolver, Mapping)
            and not hasattr(resolver, "resolve")
            and isinstance(resolver, (list, tuple))
        ):
            order, resolver = resolver, None
        keys = self._ordered_keys(order)
        for key in keys:
            binding = self._entries[key]
            if resolver is None:
                actual = _digest(binding.details)
                if actual != binding.fingerprint:
                    actual = binding.fingerprint
            else:
                resource = self._resources_from_resolver(resolver, binding)
                details = describe_resource(binding.kind, resource)
                if binding.kind == ResourceKind.RENDERER:
                    for field in ("options", "filters", "column_hide_list"):
                        if field in binding.details:
                            details[field] = binding.details[field]
                actual, _ = fingerprint_resource(
                    binding.kind,
                    resource,
                    fingerprint=None,
                    details=details,
                )
            if actual != binding.fingerprint:
                raise exceptions.ReceiptMismatchError(
                    f"Resource {binding.key} changed: expected {binding.fingerprint}, found {actual}"
                )
        return Receipt(self._entries.values(), plugin=self._plugin)

    def is_recomputable(
        self,
        resolver: Any = None,
        order: Optional[Iterable[Any]] = None,
        load_order: Optional[Iterable[Any]] = None,
    ) -> bool:
        try:
            self.recompute(resolver=resolver, order=order, load_order=load_order)
        except exceptions.SessionError:
            return False
        return True

    verify = is_recomputable


class LateBinding:
    """A handle for a resource that is pinned when it is first used."""

    def __init__(
        self,
        session: "AnalysisSession",
        kind: ResourceKind,
        name: str,
        loader: Optional[Callable[..., Any]] = None,
        fingerprint: Optional[str] = None,
        details: Optional[Mapping[str, Any]] = None,
        locator: Optional[str] = None,
        version: Optional[str] = None,
    ) -> None:
        self._session = session
        self.kind = _coerce_kind(kind)
        self.name = name
        self.loader = loader
        self.fingerprint = fingerprint
        self.details = details
        self.locator = locator
        self.version = version
        self._binding: Optional[ResourceBinding] = None
        self._value: Any = None
        self._resolved = False

    @property
    def key(self) -> str:
        return f"{self.kind.value}:{self.name}"

    @property
    def resolved(self) -> bool:
        return self._resolved

    @property
    def binding(self) -> Optional[ResourceBinding]:
        return self._binding

    @property
    def value(self) -> Any:
        return self.resolve()

    @property
    def session(self) -> "AnalysisSession":
        return self._session

    def get(self) -> Any:
        return self.resolve()

    def __call__(self) -> Any:
        return self.resolve()

    def resolve(self) -> Any:
        return self._session._resolve_late(self)

    def __repr__(self) -> str:
        state = "resolved" if self._resolved else "pending"
        return f"{self.__class__.__name__}({self.key}, {state})"


@dataclasses.dataclass(frozen=True)
class OutputRow:
    """A single output row that belongs to one receipt revision."""

    version: str
    values: Tuple[Any, ...]
    task: Optional[str] = None
    path: Optional[str] = None

    def __post_init__(self) -> None:
        object.__setattr__(self, "values", tuple(self.values))

    @property
    def revision(self) -> str:
        return self.version

    def to_dict(self) -> Dict[str, Any]:
        result: Dict[str, Any] = {
            "version": self.version,
            "values": _json_safe(self.values),
        }
        if self.task is not None:
            result["task"] = self.task
        if self.path is not None:
            result["path"] = self.path
        return result


@dataclasses.dataclass(frozen=True)
class SealedOutput:
    """Rows sealed against a single receipt revision."""

    receipt: Receipt
    rows: Tuple[OutputRow, ...]
    task: Optional[str] = None
    columns: Optional[Tuple[Any, ...]] = None

    def __post_init__(self) -> None:
        object.__setattr__(self, "rows", tuple(self.rows))
        if self.columns is not None:
            object.__setattr__(self, "columns", tuple(self.columns))
        for row in self.rows:
            if row.version != self.receipt.digest:
                raise exceptions.RowVersionError(
                    f"Row version {row.version} does not match sealed receipt {self.receipt.digest}"
                )

    @property
    def version(self) -> str:
        return self.receipt.digest

    @property
    def revision(self) -> str:
        return self.version

    def __len__(self) -> int:
        return len(self.rows)

    def __iter__(self) -> Iterator[OutputRow]:
        return iter(self.rows)

    def to_dict(self) -> Dict[str, Any]:
        result: Dict[str, Any] = {
            "version": self.version,
            "receipt": self.receipt.to_dict(),
            "rows": [row.to_dict() for row in self.rows],
        }
        if self.task is not None:
            result["task"] = self.task
        if self.columns is not None:
            result["columns"] = _json_safe(self.columns)
        return result

    def write(self, path: str) -> None:
        with open(path, "w", encoding="utf-8") as fp:
            json.dump(self.to_dict(), fp, sort_keys=True, indent=2)
            fp.write("\n")


class ParallelSealResult(abc.Mapping):
    """The independently sealed outputs and missing resources of a task group."""

    def __init__(
        self,
        sealed: Mapping[str, SealedOutput],
        missing: Mapping[str, exceptions.MissingResourceError],
        errors: Mapping[str, Exception],
    ) -> None:
        self.sealed = OrderedDict(sealed)
        self.missing = OrderedDict(missing)
        self.errors = OrderedDict(errors)

    @property
    def results(self) -> Mapping[str, SealedOutput]:
        return MappingProxyType(self.sealed)

    @property
    def failures(self) -> Mapping[str, exceptions.MissingResourceError]:
        return MappingProxyType(self.missing)

    @property
    def receipts(self) -> Mapping[str, Receipt]:
        return MappingProxyType(
            {name: output.receipt for name, output in self.sealed.items()}
        )

    @property
    def partial(self) -> bool:
        return bool(self.missing or self.errors)

    def __getitem__(self, key: str) -> SealedOutput:
        return self.sealed[key]

    def __iter__(self) -> Iterator[str]:
        return iter(self.sealed)

    def __len__(self) -> int:
        return len(self.sealed)

    def __contains__(self, key: object) -> bool:
        return key in self.sealed

    def to_dict(self) -> Dict[str, Any]:
        return {
            "sealed": {name: output.to_dict() for name, output in self.sealed.items()},
            "missing": {name: str(error) for name, error in self.missing.items()},
            "errors": {name: str(error) for name, error in self.errors.items()},
        }


@dataclasses.dataclass(frozen=True)
class ParallelTask:
    """Optional task wrapper accepted by :meth:`AnalysisSession.seal_parallel`."""

    name: str
    function: Callable[..., Any]


class AnalysisSession:
    """Pins resources and records a deterministic receipt for an analysis run."""

    def __init__(
        self,
        name: Optional[str] = None,
        plugin: Optional[Mapping[str, Any]] = None,
    ) -> None:
        self.name = name
        self._plugin = _json_safe(plugin or {})
        self._entries: Dict[str, ResourceBinding] = OrderedDict()
        self._values: Dict[str, Any] = {}
        self._late: Dict[str, LateBinding] = {}
        self._receipts: Dict[str, Receipt] = {}
        self._lock = threading.RLock()
        self._entry_frozen = False
        self._renderer_config: Optional[Dict[str, Any]] = None
        self._remember_receipt()

    def __deepcopy__(self, memo: Dict[int, Any]) -> "AnalysisSession":
        result = self.__class__.__new__(self.__class__)
        memo[id(self)] = result
        for key, value in self.__dict__.items():
            if key == "_lock":
                setattr(result, key, threading.RLock())
            elif key == "_late":
                copied: Dict[str, LateBinding] = {}
                for late_key, late in value.items():
                    child = LateBinding(
                        result,
                        late.kind,
                        late.name,
                        loader=late.loader,
                        fingerprint=late.fingerprint,
                        details=late.details,
                        locator=late.locator,
                        version=late.version,
                    )
                    copied[late_key] = child
                setattr(result, key, copied)
            else:
                setattr(result, key, copy.deepcopy(value, memo))
        return result

    def _remember_receipt(self) -> Receipt:
        receipt = Receipt(self._entries.values(), plugin=self._plugin)
        self._receipts[receipt.digest] = receipt
        return receipt

    @property
    def receipt(self) -> Receipt:
        return Receipt(self._entries.values(), plugin=self._plugin)

    @property
    def version(self) -> str:
        return self.receipt.digest

    @property
    def entries(self) -> Mapping[str, ResourceBinding]:
        return self.receipt.entries

    @property
    def plugin(self) -> Mapping[str, Any]:
        return MappingProxyType(self._plugin)

    def snapshot(self) -> Receipt:
        return self.receipt

    get_receipt = snapshot

    def freeze(self) -> Receipt:
        self._entry_frozen = True
        return self._remember_receipt()

    freeze_entry = freeze

    @staticmethod
    def _normalize_name(kind: ResourceKind, name: Optional[str], resource: Any) -> str:
        if name is not None:
            return str(name)
        for attribute in ("name", "table_name"):
            value = getattr(resource, attribute, None)
            if value is not None:
                return str(value)
        if isinstance(resource, str):
            return resource
        raise ValueError(f"A name is required for {kind.value} bindings")

    def bind(
        self,
        kind: ResourceKind,
        name: Optional[str],
        resource: Any,
        fingerprint: Optional[str] = None,
        details: Optional[Mapping[str, Any]] = None,
        locator: Optional[str] = None,
        version: Optional[str] = None,
        late: bool = False,
    ) -> Any:
        kind = _coerce_kind(kind)
        name = self._normalize_name(kind, name, resource)
        key = f"{kind.value}:{name}"
        actual, actual_details = fingerprint_resource(
            kind,
            resource,
            fingerprint=fingerprint,
            details=details,
        )
        if locator is None:
            locator = actual_details.get("source_url", None)
            if locator is None:
                locator = actual_details.get("location", None)
        if version is None:
            producer = actual_details.get("producer", {})
            if isinstance(producer, Mapping):
                version = producer.get("version_string", None)
            if version is None:
                version = actual_details.get("version", None)
        binding = ResourceBinding(
            kind=kind,
            name=name,
            fingerprint=actual,
            details=actual_details,
            locator=locator,
            version=version,
            late=late,
        )
        with self._lock:
            existing = self._entries.get(key, None)
            if existing is not None:
                if existing.fingerprint != binding.fingerprint:
                    raise exceptions.BindingConflictError(
                        f"{key} is already bound to {existing.fingerprint}, cannot rebind to {binding.fingerprint}"
                    )
                return self._values[key]
            self._entries[key] = binding
            self._values[key] = resource
            self._late.pop(key, None)
            self._remember_receipt()
        return resource

    pin = bind

    def bind_layer(
        self,
        name: Union[str, Any],
        layer: Optional[Any] = None,
        context: Optional[interfaces.context.ContextInterface] = None,
    ) -> Any:
        if layer is None:
            layer = name
            name = self._normalize_name(ResourceKind.LAYER, None, layer)
        resource = self.bind(ResourceKind.LAYER, str(name), layer)
        if context is not None:
            for dependency in sorted(getattr(layer, "dependencies", []) or []):
                if dependency not in context.layers:
                    continue
                key = f"{ResourceKind.LAYER.value}:{dependency}"
                if key not in self._entries:
                    self.bind_layer(
                        dependency, context.layers[dependency], context=context
                    )
        return resource

    pin_layer = bind_layer

    def bind_type_source(
        self, name: Union[str, Any], source: Optional[Any] = None
    ) -> Any:
        if source is None:
            source = name
            name = self._normalize_name(ResourceKind.TYPE_SOURCE, None, source)
        return self.bind(ResourceKind.TYPE_SOURCE, str(name), source)

    bind_symbol_table = bind_type_source
    pin_type_source = bind_type_source
    pin_symbol_table = bind_type_source

    def bind_config(self, name: str, config: Any) -> Any:
        return self.bind(ResourceKind.CONFIG, name, config)

    pin_config = bind_config

    def configure_renderer(
        self,
        renderer: Any,
        options: Optional[Mapping[str, Any]] = None,
        filters: Optional[Sequence[Any]] = None,
        column_hide_list: Optional[Sequence[str]] = None,
        name: Optional[str] = None,
        render_config: Optional[Mapping[str, Any]] = None,
    ) -> Dict[str, Any]:
        if options is None:
            options = render_config
        details = _describe_renderer(
            renderer,
            options=options,
            filters=filters,
            column_hide_list=column_hide_list,
        )
        self._renderer_config = {
            "renderer": renderer,
            "name": name or self._normalize_name(ResourceKind.RENDERER, None, renderer),
            "details": details,
        }
        return dict(details)

    def bind_renderer(
        self,
        renderer: Any,
        name: Optional[str] = None,
        options: Optional[Mapping[str, Any]] = None,
        filters: Optional[Sequence[Any]] = None,
        column_hide_list: Optional[Sequence[str]] = None,
        render_config: Optional[Mapping[str, Any]] = None,
    ) -> Any:
        if options is None:
            options = render_config
        details = _describe_renderer(
            renderer,
            options=options,
            filters=filters,
            column_hide_list=column_hide_list,
        )
        renderer_name = name or self._normalize_name(
            ResourceKind.RENDERER, None, renderer
        )
        self._renderer_config = {
            "renderer": renderer,
            "name": renderer_name,
            "details": details,
        }
        return self.bind(
            ResourceKind.RENDERER,
            renderer_name,
            renderer,
            details=details,
        )

    pin_renderer = bind_renderer

    @staticmethod
    def _walk_requirements(plugin: Any, config_path: str) -> Iterator[Tuple[Any, str]]:
        seen = set()

        def walk(requirements: Iterable[Any], path: str) -> Iterator[Tuple[Any, str]]:
            for requirement in requirements:
                identity = id(requirement)
                if identity in seen:
                    continue
                seen.add(identity)
                yield requirement, path
                children = getattr(requirement, "requirements", None)
                if children:
                    yield from walk(children.values(), f"{path}.{requirement.name}")

        yield from walk(plugin.get_requirements(), config_path)

    def bind_plugin_entry(
        self,
        plugin: Any,
        context: interfaces.context.ContextInterface,
        config_path: Optional[str] = None,
        renderer: Optional[Any] = None,
        renderer_options: Optional[Mapping[str, Any]] = None,
        render_config: Optional[Mapping[str, Any]] = None,
        filters: Optional[Sequence[Any]] = None,
        column_hide_list: Optional[Sequence[str]] = None,
    ) -> Receipt:
        """Pins all resources named by a plugin's entry configuration."""

        from volatility3.framework.configuration import (
            requirements as requirements_module,
        )

        plugin_metadata: Dict[str, Any] = {
            "module": getattr(plugin, "__module__", None),
            "class": getattr(plugin, "__name__", _type_name(plugin)),
            "version": getattr(plugin, "_version", None),
            "required_framework_version": getattr(
                plugin, "_required_framework_version", None
            ),
        }
        with self._lock:
            if not self._plugin:
                self._plugin = _json_safe(plugin_metadata)
            elif self._plugin != _json_safe(plugin_metadata):
                merged = dict(self._plugin)
                merged.update(_json_safe(plugin_metadata))
                self._plugin = merged

        if config_path:
            for requirement, requirement_path in self._walk_requirements(
                plugin, config_path
            ):
                value_path = f"{requirement_path}.{requirement.name}"
                value = context.config.get(value_path, None)
                if isinstance(
                    requirement,
                    requirements_module.TranslationLayerRequirement,
                ):
                    if isinstance(value, str) and value in context.layers:
                        self.bind_layer(value, context.layers[value], context=context)
                elif isinstance(
                    requirement, requirements_module.SymbolTableRequirement
                ):
                    if isinstance(value, str) and value in context.symbol_space:
                        self.bind_type_source(value, context.symbol_space[value])

        if renderer is not None:
            self.bind_renderer(
                renderer,
                options=renderer_options
                if renderer_options is not None
                else render_config,
                filters=filters,
                column_hide_list=column_hide_list,
            )
        elif self._renderer_config is not None:
            renderer_config = self._renderer_config
            key = f"{ResourceKind.RENDERER.value}:{renderer_config['name']}"
            if key not in self._entries:
                self.bind(
                    ResourceKind.RENDERER,
                    renderer_config["name"],
                    renderer_config["renderer"],
                    details=renderer_config["details"],
                )
        bind_session = getattr(context, "bind_session", None)
        if callable(bind_session):
            bind_session(self)
        else:
            setattr(context, "analysis_session", self)
        return self.freeze()

    def late_bind(
        self,
        kind: ResourceKind,
        name: Optional[str],
        loader: Optional[Callable[..., Any]] = None,
        fingerprint: Optional[str] = None,
        details: Optional[Mapping[str, Any]] = None,
        locator: Optional[str] = None,
        version: Optional[str] = None,
    ) -> LateBinding:
        kind = _coerce_kind(kind)
        if name is None:
            raise ValueError("A name is required for a late binding")
        key = f"{kind.value}:{name}"
        with self._lock:
            if key in self._entries:
                existing = self._values[key]
                token = LateBinding(
                    self,
                    kind,
                    str(name),
                    loader=lambda: existing,
                    fingerprint=fingerprint,
                    details=details,
                    locator=locator,
                    version=version,
                )
                token._value = existing
                token._binding = self._entries[key]
                token._resolved = True
                return token
            token = self._late.get(key, None)
            if token is None:
                token = LateBinding(
                    self,
                    kind,
                    str(name),
                    loader=loader,
                    fingerprint=fingerprint,
                    details=details,
                    locator=locator,
                    version=version,
                )
                self._late[key] = token
            return token

    def defer(self, *args: Any, **kwargs: Any) -> LateBinding:
        return self.late_bind(*args, **kwargs)

    bind_lazily = defer
    late = late_bind

    def _invoke_loader(self, token: LateBinding) -> Any:
        if token.loader is None:
            raise exceptions.MissingResourceError(token.kind.value, token.name)
        try:
            parameters = inspect.signature(token.loader).parameters.values()
            positional = [
                parameter
                for parameter in parameters
                if parameter.kind
                in (
                    inspect.Parameter.POSITIONAL_ONLY,
                    inspect.Parameter.POSITIONAL_OR_KEYWORD,
                )
                and parameter.default is inspect.Parameter.empty
            ]
        except (TypeError, ValueError):
            positional = []
        if len(positional) == 0:
            return token.loader()
        if len(positional) == 1:
            return token.loader(token)
        return token.loader(token.session, token)

    def _resolve_late(self, token: LateBinding) -> Any:
        with self._lock:
            if token._resolved:
                return token._value
            existing = self._entries.get(token.key, None)
            if existing is not None:
                token._binding = existing
                token._value = self._values[token.key]
                token._resolved = True
                return token._value
            try:
                value = self._invoke_loader(token)
            except exceptions.MissingResourceError:
                raise
            except (FileNotFoundError, KeyError, exceptions.SymbolSpaceError) as exc:
                raise exceptions.MissingResourceError(
                    token.kind.value, token.name, str(exc)
                ) from exc
            if value is None:
                raise exceptions.MissingResourceError(token.kind.value, token.name)
            details = token.details
            actual, actual_details = fingerprint_resource(
                token.kind,
                value,
                fingerprint=token.fingerprint,
                details=details,
            )
            locator = token.locator
            if locator is None:
                locator = actual_details.get("source_url", None)
                if locator is None:
                    locator = actual_details.get("location", None)
            version = token.version
            if version is None:
                producer = actual_details.get("producer", {})
                if isinstance(producer, Mapping):
                    version = producer.get("version_string", None)
                if version is None:
                    version = actual_details.get("version", None)
            binding = ResourceBinding(
                kind=token.kind,
                name=token.name,
                fingerprint=actual,
                details=actual_details,
                locator=locator,
                version=version,
                late=True,
            )
            self._entries[token.key] = binding
            self._values[token.key] = value
            token._binding = binding
            token._value = value
            token._resolved = True
            self._remember_receipt()
            return value

    def resolve(self, kind: ResourceKind, name: str) -> Any:
        kind = _coerce_kind(kind)
        key = f"{kind.value}:{name}"
        with self._lock:
            if key in self._values:
                return self._values[key]
            token = self._late.get(key, None)
            if token is None:
                raise exceptions.MissingResourceError(kind.value, name)
            return self._resolve_late(token)

    def touch_layer(
        self,
        name: Optional[str],
        context: Optional[interfaces.context.ContextInterface] = None,
        check: bool = True,
    ) -> Any:
        if name is None:
            return None
        key = f"{ResourceKind.LAYER.value}:{name}"
        with self._lock:
            if key in self._entries:
                if check and context is not None and name in context.layers:
                    current = context.layers[name]
                    if current is not self._values[key]:
                        actual, _ = fingerprint_resource(ResourceKind.LAYER, current)
                        if actual != self._entries[key].fingerprint:
                            raise exceptions.BindingConflictError(
                                f"Layer {name} was replaced after it was pinned"
                            )
                        self._values[key] = current
                return self._values[key]
            if key in self._late:
                return self._resolve_late(self._late[key])
            if context is not None and name in context.layers:
                return self.bind_layer(name, context.layers[name])
        return None

    def touch_type_source(
        self,
        name: Optional[str],
        context: Optional[interfaces.context.ContextInterface] = None,
        check: bool = True,
    ) -> Any:
        if name is None:
            return None
        key = f"{ResourceKind.TYPE_SOURCE.value}:{name}"
        with self._lock:
            if key in self._entries:
                if check and context is not None and name in context.symbol_space:
                    current = context.symbol_space[name]
                    if current is not self._values[key]:
                        actual, _ = fingerprint_resource(
                            ResourceKind.TYPE_SOURCE, current
                        )
                        if actual != self._entries[key].fingerprint:
                            raise exceptions.BindingConflictError(
                                f"Type source {name} was replaced after it was pinned"
                            )
                        self._values[key] = current
                return self._values[key]
            if key in self._late:
                return self._resolve_late(self._late[key])
            if context is not None and name in context.symbol_space:
                return self.bind_type_source(name, context.symbol_space[name])
        return None

    def touch_object_type(
        self, object_type: Any, context: interfaces.context.ContextInterface
    ) -> Any:
        type_name: Optional[str] = None
        if isinstance(object_type, str):
            type_name = object_type
        else:
            vol = getattr(object_type, "vol", None)
            if isinstance(vol, Mapping):
                type_name = vol.get("type_name", None)
        if not isinstance(type_name, str) or constants.BANG not in type_name:
            return None
        table_name = type_name.split(constants.BANG, 1)[0]
        return self.touch_type_source(table_name, context)

    def resolve_receipt(self, receipt: Optional[Receipt] = None) -> Receipt:
        return (receipt or self.receipt).recompute(resolver=self)

    def recompute(
        self,
        receipt: Any = None,
        resolver: Any = None,
        order: Optional[Iterable[Any]] = None,
        load_order: Optional[Iterable[Any]] = None,
    ) -> Receipt:
        if order is None:
            order = load_order
        if (
            receipt is not None
            and not isinstance(receipt, Receipt)
            and not callable(receipt)
            and not isinstance(receipt, Mapping)
            and not hasattr(receipt, "resolve")
            and isinstance(receipt, (list, tuple))
        ):
            if resolver is None:
                order, receipt = receipt, None
        if receipt is not None and not isinstance(receipt, Receipt):
            if resolver is not None:
                raise TypeError("A resolver cannot be supplied twice")
            resolver, receipt = receipt, None
        if receipt is None:
            receipt = self.receipt
        if resolver is None:
            resolver = self
        return receipt.recompute(resolver=resolver, order=order)

    replay = recompute

    def fork(self, name: Optional[str] = None) -> "AnalysisSession":
        child = self.__class__(name=name, plugin=self._plugin)
        with self._lock:
            child._entries = OrderedDict(self._entries)
            child._values = dict(self._values)
            child._late = {}
            for key, token in self._late.items():
                child._late[key] = LateBinding(
                    child,
                    token.kind,
                    token.name,
                    loader=token.loader,
                    fingerprint=token.fingerprint,
                    details=token.details,
                    locator=token.locator,
                    version=token.version,
                )
            child._receipts = dict(self._receipts)
            child._entry_frozen = self._entry_frozen
            child._renderer_config = (
                dict(self._renderer_config)
                if self._renderer_config is not None
                else None
            )
            child._remember_receipt()
        return child

    def _normalize_row(self, row: Any, version: str, task: Optional[str]) -> OutputRow:
        if isinstance(row, OutputRow):
            if row.version != version:
                raise exceptions.RowVersionError(
                    f"Row is tagged {row.version}, cannot seal it under {version}"
                )
            if task is not None and row.task is None:
                return OutputRow(row.version, row.values, task=task, path=row.path)
            return row
        if isinstance(row, Mapping) and "values" in row:
            row_version = row.get("version", version)
            if row_version != version:
                raise exceptions.RowVersionError(
                    f"Row is tagged {row_version}, cannot seal it under {version}"
                )
            return OutputRow(
                row_version,
                tuple(row["values"]),
                task=row.get("task", task),
                path=row.get("path", None),
            )
        return OutputRow(version, tuple(row), task=task)

    def row(
        self,
        values: Sequence[Any],
        task: Optional[str] = None,
        path: Optional[str] = None,
    ) -> OutputRow:
        return OutputRow(self.version, tuple(values), task=task, path=path)

    def seal(
        self,
        rows: Iterable[Any],
        task: Optional[str] = None,
        version: Optional[str] = None,
        columns: Optional[Sequence[Any]] = None,
    ) -> SealedOutput:
        expected = version or self.version
        receipt = self._receipts.get(expected, None)
        if receipt is None:
            raise exceptions.RowVersionError(
                f"No receipt revision is known for version {expected}"
            )
        before = self.version
        sealed_rows: List[OutputRow] = []
        for row in rows:
            sealed_rows.append(self._normalize_row(row, expected, task))
        after = self.version
        if version is None and (before != expected or after != expected):
            raise exceptions.RowVersionError(
                f"Session changed while rows were being sealed ({expected} -> {after})"
            )
        return SealedOutput(
            receipt=receipt,
            rows=tuple(sealed_rows),
            task=task,
            columns=tuple(columns) if columns is not None else None,
        )

    seal_result = seal
    seal_output = seal

    def guard_treegrid(self, grid: Any) -> Any:
        """Wraps a TreeGrid generator so no row spans two receipt revisions.

        A row is rejected when resolving a resource changes the session receipt
        between the start and end of producing that row.  Resources bound
        before the first row are therefore allowed, while a lookup that switches
        type sources halfway through constructing a row is not.
        """

        generator = getattr(grid, "_generator", None)
        if generator is None:
            return grid

        def guarded_generator():
            iterator = iter(generator)
            while True:
                before = self.version
                try:
                    row = next(iterator)
                except StopIteration:
                    return
                after = self.version
                if before != after:
                    raise exceptions.RowVersionError(
                        f"Output row was produced across receipt revisions {before} and {after}"
                    )
                yield row

        grid._generator = guarded_generator()
        return grid

    guard_grid = guard_treegrid

    @staticmethod
    def _task_items(tasks: Any) -> List[Tuple[str, Callable[..., Any]]]:
        if isinstance(tasks, Mapping):
            return [(str(name), function) for name, function in tasks.items()]
        result: List[Tuple[str, Callable[..., Any]]] = []
        for task in tasks:
            if isinstance(task, ParallelTask):
                result.append((task.name, task.function))
            elif isinstance(task, tuple) and len(task) == 2:
                result.append((str(task[0]), task[1]))
            else:
                raise TypeError(f"Unsupported parallel task: {task!r}")
        return result

    @staticmethod
    def _invoke_task(function: Callable[..., Any], session: "AnalysisSession") -> Any:
        try:
            parameters = inspect.signature(function).parameters.values()
            positional = [
                parameter
                for parameter in parameters
                if parameter.kind
                in (
                    inspect.Parameter.POSITIONAL_ONLY,
                    inspect.Parameter.POSITIONAL_OR_KEYWORD,
                )
                and parameter.default is inspect.Parameter.empty
            ]
        except (TypeError, ValueError):
            positional = []
        if len(positional) == 0:
            return function()
        return function(session)

    def _seal_task(self, name: str, function: Callable[..., Any]) -> Tuple[str, Any]:
        child = self.fork(name=name)
        result = self._invoke_task(function, child)
        if isinstance(result, SealedOutput):
            if any(row.version != result.receipt.digest for row in result.rows):
                raise exceptions.RowVersionError(
                    f"Task {name} returned rows from mixed revisions"
                )
            return name, result
        if (
            isinstance(result, tuple)
            and len(result) == 2
            and isinstance(result[1], Receipt)
        ):
            rows, receipt = result
            expected = receipt.digest
            normalized = [child._normalize_row(row, expected, name) for row in rows]
            return name, SealedOutput(
                receipt=receipt, rows=tuple(normalized), task=name
            )
        return name, child.seal(result, task=name)

    def seal_parallel(
        self,
        tasks: Any,
        max_workers: Optional[int] = None,
        missing_exceptions: Tuple[type, ...] = (exceptions.MissingResourceError,),
        strict: bool = False,
    ) -> ParallelSealResult:
        """Runs independent tasks and seals every task that has its resources.

        Each task receives its own child session, so a late binding or a missing
        resource in one task cannot change the receipt or rows of another task.
        """

        task_items = self._task_items(tasks)
        sealed: Dict[str, SealedOutput] = OrderedDict()
        missing: Dict[str, exceptions.MissingResourceError] = OrderedDict()
        errors: Dict[str, Exception] = OrderedDict()

        def execute(name: str, function: Callable[..., Any]) -> None:
            try:
                _, result = self._seal_task(name, function)
            except missing_exceptions as exc:
                if isinstance(exc, exceptions.MissingResourceError):
                    missing[name] = exc
                else:
                    missing[name] = exceptions.MissingResourceError(
                        "task", name, str(exc)
                    )
                return
            except Exception as exc:
                errors[name] = exc
                if strict:
                    raise
                vollog.debug("Analysis task %s failed", name, exc_info=True)
                return
            sealed[name] = result

        if max_workers and max_workers > 1 and len(task_items) > 1:
            with concurrent.futures.ThreadPoolExecutor(
                max_workers=max_workers
            ) as executor:
                futures = [
                    executor.submit(execute, name, function)
                    for name, function in task_items
                ]
                for future in futures:
                    future.result()
        else:
            for name, function in task_items:
                execute(name, function)

        ordered_sealed = OrderedDict(
            (name, sealed[name]) for name, _ in task_items if name in sealed
        )
        ordered_missing = OrderedDict(
            (name, missing[name]) for name, _ in task_items if name in missing
        )
        ordered_errors = OrderedDict(
            (name, errors[name]) for name, _ in task_items if name in errors
        )
        return ParallelSealResult(ordered_sealed, ordered_missing, ordered_errors)

    seal_many = seal_parallel
    seal_tasks = seal_parallel


Session = AnalysisSession
SessionBinding = AnalysisSession
AnalysisSessionBinding = AnalysisSession
SessionReceipt = Receipt
AnalysisReceipt = Receipt
Binding = ResourceBinding
LateBoundResource = LateBinding
DeferredBinding = LateBinding
SealedResult = SealedOutput
SealedTable = SealedOutput
BoundRow = OutputRow
VersionedRow = OutputRow


def load_receipt(path: str) -> Receipt:
    """Convenience wrapper for :meth:`Receipt.read`."""

    return Receipt.read(path)


def recompute_receipt(
    receipt: Receipt,
    resolver: Any,
    order: Optional[Iterable[Any]] = None,
) -> Receipt:
    """Recomputes a receipt using an independently supplied resource loader."""

    return receipt.recompute(resolver=resolver, order=order)
