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
    def rebase_result(
        self,
        base: Any,
        onto: Any,
        key: str | Callable[[Any, tuple[str, ...]], Any] | None = None,
        key_paths: Mapping[str, str | Callable[[Any, tuple[str, ...]], Any]] | None = None,
        check_tests: bool = True,
    ) -> RebaseResult: ...
    def rebase(
        self,
        base: Any,
        onto: Any,
        key: str | Callable[[Any, tuple[str, ...]], Any] | None = None,
        key_paths: Mapping[str, str | Callable[[Any, tuple[str, ...]], Any]] | None = None,
        check_tests: bool = True,
    ) -> JsonPatch: ...

class JsonPatchWithAppend(JsonPatch): ...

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


# Identity-aware rebase of two patches derived from a common base document.
class OperationReference:
    side: str
    index: int
    operation: dict[str, Any]
    def __init__(self, side: str, index: int, operation: Mapping[str, Any]) -> None: ...
    @property
    def op(self) -> str | None: ...
    @property
    def path(self) -> Any: ...
    @property
    def from_path(self) -> Any: ...
    @property
    def value(self) -> Any: ...
    def to_dict(self) -> dict[str, Any]: ...
    def describe(self) -> str: ...


class RebaseConflictItem:
    kind: str
    message: str
    row_key: Any
    field_path: str | None
    rebased_path: str | None
    expected: Any
    actual: Any
    ours: OperationReference | None
    theirs: OperationReference | None
    def __init__(
        self,
        kind: str,
        message: str,
        *,
        ours: OperationReference | None = None,
        theirs: OperationReference | None = None,
        row_key: Any = None,
        field_path: str | None = None,
        rebased_path: str | None = None,
        expected: Any = None,
        actual: Any = None,
    ) -> None: ...
    def to_dict(self) -> dict[str, Any]: ...


class RebaseConflict(JsonPatchConflict):
    conflicts: list[RebaseConflictItem]
    result: RebaseResult | None
    def __init__(
        self,
        message: str | None = None,
        *,
        conflicts: Iterable[RebaseConflictItem] | None = None,
        result: RebaseResult | None = None,
        op: Any = None,
    ) -> None: ...
    @classmethod
    def from_result(cls, result: RebaseResult) -> RebaseConflict: ...


class RebaseResult:
    patch: JsonPatch
    conflicts: list[RebaseConflictItem]
    base: Any
    onto: JsonPatch
    onto_document: Any
    pointer_cls: type[JsonPointer]
    def __init__(
        self,
        patch: JsonPatch,
        conflicts: list[RebaseConflictItem],
        *,
        base: Any = None,
        onto: JsonPatch | None = None,
        onto_document: Any = None,
        pointer_cls: type[JsonPointer] = ...,
    ) -> None: ...
    @property
    def ok(self) -> bool: ...
    def conflict_dicts(self) -> list[dict[str, Any]]: ...
    def merge_document(self) -> Any: ...


class PatchRebaser:
    key: Any
    key_paths: Mapping[str, Any] | None
    pointer_cls: type[JsonPointer]
    check_tests: bool
    def __init__(
        self,
        key: Any = None,
        key_paths: Mapping[str, Any] | None = None,
        pointer_cls: type[JsonPointer] = ...,
        check_tests: bool = True,
    ) -> None: ...
    def rebase(self, base: Any, patch: Any, onto: Any) -> RebaseResult: ...
    def rebase_patch(self, base: Any, patch: Any, onto: Any) -> JsonPatch: ...


def rebase_result(
    base: Any,
    patch: Any,
    onto: Any,
    key: Any = None,
    key_paths: Mapping[str, Any] | None = None,
    pointer_cls: type[JsonPointer] = ...,
    check_tests: bool = True,
) -> RebaseResult: ...


def rebase_patch(
    base: Any,
    patch: Any,
    onto: Any,
    key: Any = None,
    key_paths: Mapping[str, Any] | None = None,
    pointer_cls: type[JsonPointer] = ...,
    check_tests: bool = True,
) -> JsonPatch: ...


def merge_patches(
    base: Any,
    patch: Any,
    onto: Any,
    key: Any = None,
    key_paths: Mapping[str, Any] | None = None,
    pointer_cls: type[JsonPointer] = ...,
    check_tests: bool = True,
) -> Any: ...


rebase_json_patch: Callable[..., JsonPatch]
rebase_two_patches: Callable[..., JsonPatch]
