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

class JsonPatchApplyResult(tuple[Any, JsonPatch]):
    def __new__(cls, result: Any, inverse_patch: JsonPatch) -> Self: ...
    @property
    def result(self) -> Any: ...
    @property
    def document(self) -> Any: ...
    @property
    def patched(self) -> Any: ...
    @property
    def inverse_patch(self) -> JsonPatch: ...
    @property
    def inverse(self) -> JsonPatch: ...
    @property
    def undo_patch(self) -> JsonPatch: ...
    @property
    def rollback_patch(self) -> JsonPatch: ...

ApplyResult = JsonPatchApplyResult
JsonPatchApplyReceipt = JsonPatchApplyResult
ApplyReceipt = JsonPatchApplyResult

def multidict(ordered_pairs: Iterable[tuple[str, Any]]) -> dict[str, Any]: ...
def apply_patch(
    doc: Any,
    patch: str | bytes | Iterable[_Operation],
    in_place: bool = False,
    pointer_cls: type[JsonPointer] = ...,
    atomic: bool = False,
    return_inverse: bool = False,
    inverse: bool = False,
    return_undo: bool = False,
    with_inverse: bool = False,
    return_receipt: bool = False,
) -> Any: ...
def apply_patch_with_inverse(
    doc: Any,
    patch: str | bytes | Iterable[_Operation],
    in_place: bool = False,
    pointer_cls: type[JsonPointer] = ...,
    atomic: bool = False,
) -> JsonPatchApplyResult: ...
apply_patch_with_undo = apply_patch_with_inverse
apply_patch_with_rollback = apply_patch_with_inverse
apply_patch_with_receipt = apply_patch_with_inverse
apply_patch_and_make_inverse_patch = apply_patch_with_inverse
apply_patch_and_make_rollback_patch = apply_patch_with_inverse
def make_patch(
    src: Any,
    dst: Any,
    pointer_cls: type[JsonPointer] = ...,
    generate_test_ops: bool = False,
) -> JsonPatch: ...
def make_inverse_patch(
    doc: Any,
    patch: str | bytes | Iterable[_Operation],
    in_place: bool = False,
    pointer_cls: type[JsonPointer] = ...,
    atomic: bool = False,
) -> JsonPatch: ...
make_undo_patch = make_inverse_patch
make_rollback_patch = make_inverse_patch
make_reverse_patch = make_inverse_patch
inverse_patch = make_inverse_patch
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
    def apply(
        self,
        obj: Any,
        in_place: bool = False,
        atomic: bool = False,
        return_inverse: bool = False,
        with_inverse: bool = False,
        inverse: bool = False,
        return_undo: bool = False,
        return_receipt: bool = False,
    ) -> Any: ...
    def apply_with_inverse(
        self, obj: Any, in_place: bool = False, atomic: bool = False
    ) -> JsonPatchApplyResult: ...
    def apply_with_undo(
        self, obj: Any, in_place: bool = False, atomic: bool = False
    ) -> JsonPatchApplyResult: ...
    def apply_with_rollback(
        self, obj: Any, in_place: bool = False, atomic: bool = False
    ) -> JsonPatchApplyResult: ...
    def apply_and_make_inverse_patch(
        self, obj: Any, in_place: bool = False, atomic: bool = False
    ) -> JsonPatchApplyResult: ...
    def make_inverse_patch(
        self, obj: Any, in_place: bool = False, atomic: bool = False
    ) -> JsonPatch: ...
    def make_undo_patch(
        self, obj: Any, in_place: bool = False, atomic: bool = False
    ) -> JsonPatch: ...
    def make_rollback_patch(
        self, obj: Any, in_place: bool = False, atomic: bool = False
    ) -> JsonPatch: ...
    def inverse_patch(
        self, obj: Any, in_place: bool = False, atomic: bool = False
    ) -> JsonPatch: ...
    def rollback_patch(
        self, obj: Any, in_place: bool = False, atomic: bool = False
    ) -> JsonPatch: ...
    def undo_patch(
        self, obj: Any, in_place: bool = False, atomic: bool = False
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
