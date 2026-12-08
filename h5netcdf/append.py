"""Small, recoverable append state for unlimited dimensions.

The state only describes the boundary which is safe for readers and the
per-variable byte ranges written beyond that boundary.  It deliberately does
not describe the already committed data, so recovery cost depends on the
current increment rather than on the size of the archive.
"""

import json
import zlib

import numpy as np


STATE_ATTRS = ("_h5netcdf_state_a", "_h5netcdf_state_b")
MAX_STATE_BYTES = 128 * 1024
_MAGIC = "h5ncf1"


class AppendError(RuntimeError):
    """Raised when an append cannot be committed at the requested boundary."""


def _as_text(value):
    if isinstance(value, np.ndarray):
        if value.size != 1:
            raise ValueError("append state attribute must be scalar")
        value = value.reshape(-1)[0]
    if isinstance(value, np.bytes_):
        value = bytes(value)
    if isinstance(value, bytes):
        return value.decode("ascii")
    if isinstance(value, str):
        return value
    return str(value)


def _merge(spans, limit=None):
    merged = []
    for start, stop in sorted((int(start), int(stop)) for start, stop in spans):
        if stop <= start:
            continue
        if limit is not None:
            start, stop = min(start, limit), min(stop, limit)
            if stop <= start:
                continue
        if merged and start <= merged[-1][1]:
            merged[-1] = (merged[-1][0], max(merged[-1][1], stop))
        else:
            merged.append((start, stop))
    return merged


class DimensionState:
    def __init__(self, confirmed=0, allocated=0, required=(), writes=None):
        self.confirmed = int(confirmed)
        self.allocated = int(allocated)
        self.required = list(required)
        self.writes = {
            str(name): _merge(spans, self.allocated)
            for name, spans in (writes or {}).items()
        }

    def mark(self, name, start, stop):
        name = str(name)
        self.allocated = max(self.allocated, int(stop))
        self.writes.setdefault(name, [])
        self.writes[name].append((int(start), int(stop)))
        self.writes[name] = _merge(self.writes[name], self.allocated)

    def _extent(self, name):
        current = self.confirmed
        for start, stop in self.writes.get(str(name), ()):
            if stop <= current:
                continue
            if start > current:
                break
            current = max(current, stop)
        return min(current, self.allocated)

    def candidate(self, end=None):
        limit = self.allocated if end is None else min(int(end), self.allocated)
        if limit <= self.confirmed:
            return self.confirmed
        if not self.required:
            return limit
        return min(min(self._extent(name) for name in self.required), limit)

    def prune(self):
        self.writes = {
            name: _merge(spans, self.allocated)
            for name, spans in self.writes.items()
        }
        self.writes = {
            name: [
                (max(start, self.confirmed), stop)
                for start, stop in spans
                if stop > self.confirmed
            ]
            for name, spans in self.writes.items()
        }

    def to_dict(self):
        self.prune()
        return {
            "c": self.confirmed,
            "a": self.allocated,
            "r": list(self.required),
            "w": {
                name: [[start, stop] for start, stop in spans]
                for name, spans in self.writes.items()
                if spans
            },
        }

    @classmethod
    def from_dict(cls, value):
        return cls(
            value.get("c", 0),
            value.get("a", 0),
            value.get("r", ()),
            value.get("w", {}),
        )


class AppendState:
    def __init__(self, dimensions=None, sequence=0):
        self.dimensions = {
            str(name): state
            for name, state in (dimensions or {}).items()
        }
        self.sequence = int(sequence)
        self.dirty = False

    def get(self, name):
        return self.dimensions.get(str(name))

    def ensure(self, name, confirmed=0, allocated=0, required=()):
        name = str(name)
        state = self.dimensions.get(name)
        if state is None:
            state = DimensionState(confirmed, allocated, required)
            self.dimensions[name] = state
            self.dirty = True
        else:
            state.confirmed = max(state.confirmed, int(confirmed))
            state.allocated = max(state.allocated, int(allocated))
            for item in required:
                if item not in state.required:
                    state.required.append(item)
            self.dirty = True
        return state

    def to_dict(self):
        if self._encoded_size() > MAX_STATE_BYTES:
            for state in self.dimensions.values():
                state.writes = {
                    name: (
                        [(state.confirmed, max(stop for _, stop in spans))]
                        if spans
                        else []
                    )
                    for name, spans in state.writes.items()
                }
        return {
            "v": 1,
            "d": {
                name: state.to_dict()
                for name, state in self.dimensions.items()
            },
        }

    def _payload(self):
        return json.dumps(
            {
                "v": 1,
                "d": {
                    name: state.to_dict()
                    for name, state in self.dimensions.items()
                },
            },
            ensure_ascii=True,
            separators=(",", ":"),
            sort_keys=True,
        )

    def _encoded_size(self):
        return len(self._payload().encode("ascii"))

    def save(self, file):
        payload = self._payload().encode("ascii")
        if len(payload) > MAX_STATE_BYTES:
            raise AppendError("append state exceeds the 128 KiB budget")
        sequence = self.sequence + 1
        checksum = zlib.crc32(payload) & 0xFFFFFFFF
        text = f"{_MAGIC}|{sequence}|{checksum}|{payload.decode('ascii')}"
        slot = STATE_ATTRS[sequence % len(STATE_ATTRS)]
        file.attrs[slot] = np.bytes_(text.encode("ascii"))
        self.sequence = sequence
        self.dirty = False

    @classmethod
    def load(cls, file):
        candidates = []
        for slot in STATE_ATTRS:
            try:
                text = _as_text(file.attrs[slot])
            except (KeyError, ValueError, TypeError):
                continue
            try:
                magic, sequence, checksum, payload = text.split("|", 3)
                if magic != _MAGIC:
                    continue
                payload_bytes = payload.encode("ascii")
                if (zlib.crc32(payload_bytes) & 0xFFFFFFFF) != int(checksum):
                    continue
                data = json.loads(payload)
                if data.get("v") != 1:
                    continue
                candidates.append((int(sequence), data))
            except (ValueError, UnicodeError, json.JSONDecodeError):
                continue
        if not candidates:
            return cls()
        sequence, data = max(candidates, key=lambda item: item[0])
        dimensions = {
            name: DimensionState.from_dict(value)
            for name, value in data.get("d", {}).items()
        }
        return cls(dimensions, sequence)


class AppendTransaction:
    """An explicit append batch bound to one unlimited dimension."""

    def __init__(self, group, dimension, variables=None, end=None):
        self.group = group
        self.root = group._root
        self.dimension = dimension
        self.variables = variables
        self.end = end
        self._closed = False

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        if self._closed:
            return False
        if exc_type is None:
            self.commit()
        else:
            self.abort()
        return False

    def __getitem__(self, name):
        return self.group[name]

    def write(self, name, key, value):
        self.group[name][key] = value
        return self

    def commit(self, end=None):
        if self._closed:
            raise AppendError("transaction is already closed")
        result = self.root._commit_append(
            self.dimension, self.end if end is None else end
        )
        self._closed = True
        return result

    def abort(self):
        if self._closed:
            raise AppendError("transaction is already closed")
        self.root._abort_append(self.dimension)
        self._closed = True

    rollback = abort

    def __repr__(self):
        return (
            f"<h5netcdf.AppendTransaction {self.dimension!r}: "
            f"confirmed {self.root.committed_size(self.dimension)}, "
            f"allocated {self.root.physical_size(self.dimension)}>"
        )


Transaction = AppendTransaction


def _index_span(key, axis, size, ndim):
    key = np.index_exp[key]
    ellipsis = [i for i, item in enumerate(key) if item is Ellipsis]
    if ellipsis:
        position = ellipsis[0]
        missing = max(0, ndim - (len(key) - 1))
        key = (
            key[:position]
            + (slice(None),) * missing
            + key[position + 1 :]
        )
    if axis >= len(key):
        return (0, size)
    item = key[axis]
    if isinstance(item, (int, np.integer)) and not isinstance(item, bool):
        index = int(item)
        if index < 0:
            index += size
        if index < 0 or index >= size:
            return None
        return (index, index + 1)
    if isinstance(item, slice):
        start, stop, step = item.indices(size)
        if step == 1:
            return (min(start, stop), max(start, stop))
        indices = np.arange(start, stop, step, dtype=np.int64)
        if indices.size == 0:
            return None
        return (int(indices.min()), int(indices.max()) + 1)
    array = np.asanyarray(item)
    if array.dtype == bool:
        indices = np.flatnonzero(array[:size])
    else:
        indices = np.asarray(array, dtype=np.int64)
        indices[indices < 0] += size
    if indices.size == 0:
        return None
    return (int(indices.min()), int(indices.max()) + 1)


def _key_spans(key, dimensions, shape):
    spans = {}
    for axis, dimension in enumerate(dimensions):
        span = _index_span(key, axis, shape[axis], len(shape))
        if span is not None:
            spans[dimension] = span
    return spans
