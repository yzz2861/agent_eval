# Type stubs for jsonpatch.
#
# jsonpatch is a single-file module, and PEP 561 has no py.typed marker for
# those, so its types are shipped as this stub-only package in the same
# distribution. Keep it in sync with jsonpatch.py; CI runs mypy's stubtest to
# check that both agree.
#
# JSON documents are typed as Any: they can be any JSON value, and the module
# also accepts arbitrary Mapping / Sequence types, which a recursive JSON type
# would reject.

from collections.abc import Callable, Iterable, Iterator, Mapping
from types import MappingProxyType
from typing import Any, ClassVar

# Re-exported, as jsonpatch.py imports them and users rely on that, e.g. to
# catch jsonpatch.JsonPointerException. stubtest does not check these, as
# they are defined in another module.
from jsonpointer import JsonPointer as JsonPointer
from jsonpointer import JsonPointerException as JsonPointerException
from typing_extensions import Self

__author__: str
__version__: str
__website__: str
__license__: str

# A single patch operation, e.g. {'op': 'add', 'path': '/a', 'value': 1}
_Operation = Mapping[str, Any]

class JsonPatchException(Exception):
    # The failing operation: a PatchOperation, or the raw operation object if
    # none could be constructed from it, or None.
    op: Any
    def __init__(self, *args: object, op: Any = None) -> None: ...

class InvalidJsonPatch(JsonPatchException): ...
class JsonPatchConflict(JsonPatchException): ...
class JsonPatchPathNotFound(JsonPatchConflict): ...
class JsonPatchTestFailed(JsonPatchException, AssertionError): ...

def multidict(ordered_pairs: Iterable[tuple[str, Any]]) -> dict[str, Any]: ...
def apply_patch(
    doc: Any,
    patch: str | bytes | Iterable[_Operation],
    in_place: bool = False,
    pointer_cls: type[JsonPointer] = ...,
    atomic: bool = False,
) -> Any: ...
def make_patch(
    src: Any,
    dst: Any,
    pointer_cls: type[JsonPointer] = ...,
    generate_test_ops: bool = False,
) -> JsonPatch: ...
def path_split(path: str, pointer_cls: type[JsonPointer] = ...) -> tuple[str, ...]: ...
def path_join(parts: Iterable[str | int], pointer_cls: type[JsonPointer] = ...) -> str: ...

class PatchOperation:
    pointer_cls: type[JsonPointer]
    location: str
    pointer: JsonPointer
    operation: dict[str, Any]
    def __init__(self, operation: _Operation, pointer_cls: type[JsonPointer] = ...) -> None: ...
    def apply(self, obj: Any) -> Any: ...
    def __hash__(self) -> int: ...
    def __eq__(self, other: object) -> bool: ...
    @property
    def path(self) -> str: ...
    @property
    def key(self) -> int | str: ...
    @key.setter
    def key(self, value: int | str) -> None: ...
    def get_part(self, index: int) -> int | str: ...
    def set_part(self, index: int, value: int | str) -> None: ...

class RemoveOperation(PatchOperation): ...
class AddOperation(PatchOperation): ...
class ReplaceOperation(PatchOperation): ...

class MoveOperation(PatchOperation):
    @property
    def from_path(self) -> str: ...
    @property
    def from_key(self) -> int | str: ...
    @from_key.setter
    def from_key(self, value: int | str) -> None: ...
    def get_from_part(self, index: int) -> int | str: ...
    def set_from_part(self, index: int, value: int | str) -> None: ...

class TestOperation(PatchOperation): ...
class CopyOperation(PatchOperation): ...
class AppendOperation(PatchOperation): ...

class JsonPatch:
    json_dumper: ClassVar[Callable[..., str]]
    json_loader: ClassVar[Callable[..., Any]]
    operations: ClassVar[MappingProxyType[str, type[PatchOperation]]]
    pointer_cls: type[JsonPointer]
    patch: list[dict[str, Any]]
    def __init__(self, patch: Iterable[_Operation], pointer_cls: type[JsonPointer] = ...) -> None: ...
    def __bool__(self) -> bool: ...
    def __iter__(self) -> Iterator[dict[str, Any]]: ...
    def __hash__(self) -> int: ...
    def __eq__(self, other: object) -> bool: ...
    @classmethod
    def from_string(
        cls,
        patch_str: str | bytes | bytearray,
        loads: Callable[[Any], Any] | None = None,
        pointer_cls: type[JsonPointer] = ...,
    ) -> Self: ...
    @classmethod
    def from_diff(
        cls,
        src: Any,
        dst: Any,
        optimization: bool = True,
        dumps: Callable[[Any], str] | None = None,
        pointer_cls: type[JsonPointer] = ...,
        generate_test_ops: bool = False,
    ) -> Self: ...
    def to_string(self, dumps: Callable[[Any], str] | None = None) -> str: ...
    def apply(self, obj: Any, in_place: bool = False, atomic: bool = False) -> Any: ...
    def analyze_order(
        self,
        other: JsonPatch,
        document: Any = None,
        labels: Iterable[str] = ("A", "B"),
    ) -> PatchOrderReport: ...
    def merge_with(
        self,
        other: JsonPatch,
        document: Any = None,
        rewrite: bool = True,
    ) -> JsonPatch: ...

class JsonPatchWithAppend(JsonPatch): ...

class PatchOrderError(JsonPatchException): ...

class PatchOrderReport:
    patches: list[dict[str, Any]]
    labels: list[str]
    order: list[str]
    recommended_order: list[str]
    feasible_raw_orders: list[list[str]]
    raw_order_runs: list[dict[str, Any]]
    individual_valid: list[bool | None]
    commutative: bool
    rewrite: bool
    rewrite_changes: list[dict[str, Any]]
    dependencies: list[dict[str, Any]]
    order_sensitive_pairs: list[dict[str, Any]]
    non_commutative: list[dict[str, Any]]
    non_commutative_commands: list[dict[str, Any]]
    command_marks: dict[str, dict[str, Any]]
    merged: JsonPatch | None
    merged_patch: list[dict[str, Any]]
    merged_applicable: bool | None
    merge_error: str | None
    final_document: Any
    notes: list[str]
    def __init__(self, **fields: Any) -> None: ...
    def __getitem__(self, key: str) -> Any: ...
    def get(self, key: str, default: Any = ...) -> Any: ...
    def to_dict(self) -> dict[str, Any]: ...
    def to_json(self, indent: int = 2, ensure_ascii: bool = False) -> str: ...
    def apply(self, document: Any, in_place: bool = False) -> Any: ...

def analyze_patch_order(
    patches: Iterable[Any],
    document: Any = None,
    labels: Iterable[str] | None = None,
    pointer_cls: type[JsonPointer] = ...,
    rewrite: bool = True,
    order: Iterable[str | int] | None = None,
) -> PatchOrderReport: ...

query_patch_order = analyze_patch_order

def merge_patches(
    patches: Iterable[Any],
    document: Any = None,
    labels: Iterable[str] | None = None,
    pointer_cls: type[JsonPointer] = ...,
    rewrite: bool = True,
    order: Iterable[str | int] | None = None,
) -> JsonPatch: ...

def compose_ordered_patches(
    patches: Iterable[Any],
    document: Any = None,
    labels: Iterable[str] | None = None,
    pointer_cls: type[JsonPointer] = ...,
    rewrite: bool = True,
    order: Iterable[str | int] | None = None,
) -> JsonPatch: ...

# Computes the operations for JsonPatch.from_diff; mostly an implementation
# detail, so its internal methods are typed loosely.
class DiffBuilder:
    dumps: Callable[[Any], str]
    pointer_cls: type[JsonPointer]
    optimization: bool
    generate_test_ops: bool
    src_doc: Any
    dst_doc: Any
    def __init__(
        self,
        src_doc: Any,
        dst_doc: Any,
        dumps: Callable[[Any], str] = ...,
        pointer_cls: type[JsonPointer] = ...,
        optimization: bool = True,
        generate_test_ops: bool = False,
    ) -> None: ...
    def store_index(self, value: Any, index: Any, st: int) -> None: ...
    def take_index(self, value: Any, st: int) -> Any: ...
    def insert(self, op: Any) -> Any: ...
    def remove(self, index: Any) -> None: ...
    def __iter__(self) -> Iterator[Any]: ...
    def execute(self) -> Iterator[dict[str, Any]]: ...
