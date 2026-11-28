"""Plan read-only retention sets for the indirect objects of a PDF file.

The helpers in this module support archival review workflows: a document may
be cleaned up as long as specific entries (pages, attachments, evidence
objects) and everything they reference stay available. A
:class:`RetentionPlanner` walks the object graph of a
:class:`~pypdf.PdfReader` without modifying the file and computes which
indirect objects must be kept and which reference chains can safely be
released.
"""

from collections.abc import Iterable
from typing import NamedTuple

from ._reader import PdfReader
from ._utils import StreamType
from .errors import PdfReadError
from .generic import ArrayObject, DictionaryObject, IndirectObject, PdfObject

DEFAULT_RELEASABLE_KEYS = frozenset({"/Parent"})
"""Dictionary keys whose references are not followed while planning.

``/Parent``-style entries point back to a container that can be rebuilt when
the retained objects are exported, so the reference chain can safely be
released there instead of pulling every sibling object into the retention
set.
"""

_ENDOBJ_MARKER = b"endobj"
_CHUNK_SIZE = 65536


class ObjectId(NamedTuple):
    """Identify an indirect object within a PDF file."""

    idnum: int
    generation: int = 0


class ByteSpan(NamedTuple):
    """A half-open byte range ``[start, end)`` within a PDF file."""

    start: int
    end: int

    @property
    def length(self) -> int:
        """Number of bytes covered by the span."""
        return self.end - self.start


class ObjectByteRange(NamedTuple):
    """Byte range occupied by one retained indirect object."""

    idnum: int
    generation: int
    start: int
    end: int

    @property
    def length(self) -> int:
        """Number of bytes the object occupies in the file."""
        return self.end - self.start


class RetentionPlan:
    """Result of a :class:`RetentionPlanner` run.

    Attributes:
        must_keep: Objects reachable from the retained entries and the manual
            declarations. Removing any of them breaks a retained entry.
        safely_releasable: Objects that no retained entry references, even
            transitively. They can be released without breaking the retention
            set.
        byte_ranges: Byte ranges of the retained objects, sorted by offset.
            The end of a range is the first ``endobj`` marker after the object
            start, so a binary stream containing that byte sequence can extend
            its range. Objects stored inside an object stream have no range of
            their own; their bytes are covered by the containing object
            stream, which is part of ``must_keep`` instead.

    """

    def __init__(
        self,
        *,
        must_keep: frozenset[ObjectId],
        safely_releasable: frozenset[ObjectId],
        byte_ranges: tuple[ObjectByteRange, ...],
    ) -> None:
        self.must_keep = must_keep
        self.safely_releasable = safely_releasable
        self.byte_ranges = byte_ranges

    @property
    def retained_byte_count(self) -> int:
        """Total number of file bytes covered by the retained objects."""
        return sum(span.length for span in self.merged_byte_ranges())

    def is_retained(self, idnum: int, generation: int = 0) -> bool:
        """Check whether the given indirect object is part of the retention set."""
        return ObjectId(idnum, generation) in self.must_keep

    def merged_byte_ranges(self) -> tuple[ByteSpan, ...]:
        """Coalesce the retained byte ranges into disjoint, sorted spans."""
        merged: list[ByteSpan] = []
        for byte_range in self.byte_ranges:
            if merged and byte_range.start <= merged[-1].end:
                previous = merged[-1]
                merged[-1] = ByteSpan(previous.start, max(previous.end, byte_range.end))
            else:
                merged.append(ByteSpan(byte_range.start, byte_range.end))
        return tuple(merged)

    def __repr__(self) -> str:
        return (
            f"RetentionPlan(must_keep={len(self.must_keep)} objects, "
            f"safely_releasable={len(self.safely_releasable)} objects, "
            f"retained_bytes={self.retained_byte_count})"
        )


class RetentionPlanner:
    """Plan a read-only retention set for the indirect objects of a PDF.

    The planner only reads from the given reader; neither the file nor the
    reader's objects are modified.

    Args:
        reader: The reader whose objects should be classified.
        releasable_keys: Dictionary keys whose references are not followed.
            ``/Parent`` is released by default because it points back to a
            container that can be rebuilt when the retained entries are
            exported. Following it would pull every sibling object into the
            retention set.

    """

    def __init__(
        self,
        reader: PdfReader,
        releasable_keys: Iterable[str] = DEFAULT_RELEASABLE_KEYS,
    ) -> None:
        self._reader = reader
        self._releasable_keys = frozenset(releasable_keys)
        self._entries: list[PdfObject] = []
        self._declared: list[ObjectId] = []

    def keep(self, obj: PdfObject) -> "RetentionPlanner":
        """Add an entry object that must stay available.

        Args:
            obj: An :class:`~pypdf.generic.IndirectObject`, any object with an
                ``indirect_reference`` (for example a page of the reader), or
                a direct object whose indirect references should be followed.

        Returns:
            The planner, so calls can be chained.

        """
        if isinstance(obj, IndirectObject):
            self._entries.append(obj)
        else:
            indirect_reference = getattr(obj, "indirect_reference", None)
            self._entries.append(indirect_reference if indirect_reference is not None else obj)
        return self

    def keep_page(self, page_index: int) -> "RetentionPlanner":
        """Add the page with the given 0-based index to the retained entries.

        Returns:
            The planner, so calls can be chained.

        """
        return self.keep(self._reader.pages[page_index])

    def declare(self, idnum: int, generation: int = 0) -> "RetentionPlanner":
        """Manually declare an indirect object as retained.

        Manual declarations are independent of the retained entries: they add
        the object and everything it references to the retention set even if
        no entry points to it.

        Returns:
            The planner, so calls can be chained.

        """
        self._declared.append(ObjectId(idnum, generation))
        return self

    def plan(self) -> RetentionPlan:
        """Compute the retention set for the configured entries and declarations.

        Returns:
            A :class:`RetentionPlan` splitting every known indirect object
            into ``must_keep`` and ``safely_releasable`` and listing the byte
            ranges that have to be retained.

        """
        must_keep = self._collect_must_keep()
        return RetentionPlan(
            must_keep=must_keep,
            safely_releasable=self._known_object_ids() - must_keep,
            byte_ranges=self._byte_ranges(must_keep),
        )

    def _collect_must_keep(self) -> frozenset[ObjectId]:
        reader = self._reader
        visited: set[ObjectId] = set()
        stack: list[PdfObject] = list(self._entries)
        stack.extend(IndirectObject(declared.idnum, declared.generation, reader) for declared in self._declared)
        while stack:
            obj = stack.pop()
            if isinstance(obj, IndirectObject):
                object_id = ObjectId(obj.idnum, obj.generation)
                if object_id in visited:
                    continue
                visited.add(object_id)
                if obj.generation == 0 and obj.idnum in reader.xref_objStm:
                    # A compressed object can only be retained together with
                    # the object stream that stores it.
                    stream_idnum = reader.xref_objStm[obj.idnum][0]
                    stack.append(IndirectObject(stream_idnum, 0, reader))
                resolved = reader.get_object(obj)
                if resolved is not None:
                    stack.append(resolved)
            elif isinstance(obj, DictionaryObject):
                stack.extend(value for key, value in obj.items() if key not in self._releasable_keys)
            elif isinstance(obj, ArrayObject):
                stack.extend(obj)
        return frozenset(visited)

    def _known_object_ids(self) -> frozenset[ObjectId]:
        reader = self._reader
        known: set[ObjectId] = set()
        for generation, entries in reader.xref.items():
            free_entries = reader.xref_free_entry.get(generation, {})
            for idnum in entries:
                if not free_entries.get(idnum, False):
                    known.add(ObjectId(idnum, generation))
        known.update(ObjectId(idnum, 0) for idnum in reader.xref_objStm)
        return frozenset(known)

    def _byte_ranges(self, must_keep: frozenset[ObjectId]) -> tuple[ObjectByteRange, ...]:
        reader = self._reader
        stream = reader.stream
        position = stream.tell()
        try:
            ranges = []
            for object_id in must_keep:
                offset = reader.xref.get(object_id.generation, {}).get(object_id.idnum)
                if offset is None:
                    # Compressed object: its bytes are covered by the byte
                    # range of the object stream that contains it.
                    continue
                ranges.append(
                    ObjectByteRange(
                        idnum=object_id.idnum,
                        generation=object_id.generation,
                        start=offset,
                        end=_find_object_end(stream, offset),
                    )
                )
        finally:
            stream.seek(position)
        return tuple(sorted(ranges, key=lambda byte_range: (byte_range.start, byte_range.end)))


def _find_object_end(stream: StreamType, start: int) -> int:
    """Locate the ``endobj`` marker closing the object that starts at ``start``."""
    stream.seek(start)
    tail = b""
    position = start
    while True:
        chunk: bytes = stream.read(_CHUNK_SIZE)
        if not chunk:
            raise PdfReadError(f"Could not locate 'endobj' for the object starting at byte offset {start}.")
        data = tail + chunk
        index = data.find(_ENDOBJ_MARKER)
        if index != -1:
            return position - len(tail) + index + len(_ENDOBJ_MARKER)
        tail = data[-(len(_ENDOBJ_MARKER) - 1):]
        position += len(chunk)
