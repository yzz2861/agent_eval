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
class SegmentDependencyConflict(JsonPatchConflict): ...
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
def apply_segmented_patch(
    doc: Any,
    segmented_patch: SegmentedJsonPatch,
    *segment_ids: Any,
) -> Any: ...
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

class PatchSegment:
    segment_id: Any
    patch_cls: type[JsonPatch]
    pointer_cls: type[JsonPointer]
    operations: list[dict[str, Any]]
    preconditions: JsonPatch
    patch: JsonPatch
    def __init__(
        self,
        segment_id: Any,
        operations: Iterable[_Operation],
        preconditions: Iterable[_Operation] = ...,
        patch_cls: type[JsonPatch] = ...,
        pointer_cls: type[JsonPointer] = ...,
    ) -> None: ...
    @classmethod
    def from_mapping(
        cls,
        data: _Operation,
        patch_cls: type[JsonPatch] = ...,
        pointer_cls: type[JsonPointer] = ...,
    ) -> Self: ...

JsonPatchSegment = PatchSegment

class SegmentedJsonPatch:
    segments: tuple[PatchSegment, ...]
    segment_by_id: dict[Any, PatchSegment]
    preconditions: JsonPatch
    accesses: dict[Any, object]
    dependencies: dict[Any, set[Any]]
    dependents: dict[Any, set[Any]]
    def __init__(
        self,
        segments: Iterable[PatchSegment],
        preconditions: Iterable[_Operation] = ...,
        patch_cls: type[JsonPatch] = ...,
        pointer_cls: type[JsonPointer] = ...,
    ) -> None: ...
    @classmethod
    def from_mapping(
        cls,
        data: _Operation,
        patch_cls: type[JsonPatch] = ...,
        pointer_cls: type[JsonPointer] = ...,
    ) -> Self: ...
    def temporary_view(self, document: Any, *segment_ids: Any) -> Any: ...
    def apply_segment(self, document: Any, *segment_ids: Any) -> Any: ...

class SegmentCommitResult:
    segment_id: Any
    status: str
    document: Any
    error: Exception | None

class SegmentCommitter:
    ADOPTED: ClassVar[str]
    ALREADY_ADOPTED: ClassVar[str]
    BLOCKED: ClassVar[str]
    FAILED: ClassVar[str]
    segmented_patch: SegmentedJsonPatch
    document: Any
    adopted_segments: frozenset[Any]
    def __init__(
        self,
        document: Any,
        segmented_patch: SegmentedJsonPatch,
        in_place: bool = False,
        adopted_segments: Iterable[Any] = ...,
    ) -> None: ...
    def commit_many(self, *segment_ids: Any) -> dict[Any, SegmentCommitResult]: ...
    def commit(self, *segment_ids: Any) -> Any: ...

JsonPatchSegmentCommitter = SegmentCommitter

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
