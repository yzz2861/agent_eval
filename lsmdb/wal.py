"""Write-ahead log.

After the ownership header described below, a WAL segment is a sequence of
frames::

    crc32:   4 bytes   (over the record payload that follows)
    rlen:    4 bytes   (length of record payload)
    record:  rlen bytes (a logical record from record.py)

Append-only. On recovery we read frames until EOF or the first bad/short/
CRC-mismatch frame, then truncate the file there — a torn tail-write is the
expected result of a crash and is NOT an error.

Every WAL created by :class:`lsmdb.DB` starts with a fixed ownership header::

    magic:      8 bytes  (WAL_MAGIC)
    db_id:     16 bytes  (random identity of the owning database)
    crc32:      4 bytes  (over magic + db_id)

The header is what lets recovery tell *this* database's WALs apart from a WAL
that was copied in from another database.  A database directory can contain
files from before this header existed (``format='legacy'``); there is no
reliable way to prove who wrote those, so they are reported as unconfirmed and
left untouched rather than replayed.  Parsing successfully is not proof of
ownership.
"""

import os
import struct
import sys
import uuid
import zlib

_FRAME = struct.Struct("<II")  # crc32, rlen
FRAME_HEADER_SIZE = _FRAME.size  # 8

# WAL ownership header.  Bump the magic if the header layout ever changes.
WAL_MAGIC = b"LSMWAL\x02\x00"
DB_ID_SIZE = 16
_WAL_HEADER = struct.Struct("<8s16sI")  # magic, db_id, crc32(magic + db_id)
WAL_HEADER_SIZE = _WAL_HEADER.size  # 28

# Before deciding that an old-format/ambiguous segment is not ours, we may read
# at most this much of it (total, including the small header probe).  This
# keeps open() bounded even if somebody drops a multi-gigabyte log in the
# directory.
WAL_PROBE_BYTES = 4 << 10
# Friendly aliases for callers that want to tune/inspect the bound.
MAX_WAL_PROBE_BYTES = WAL_PROBE_BYTES


def _full_fsync(fd):
    """Durable fsync. On macOS plain fsync does not guarantee the data has
    reached the platter; F_FULLFSYNC does. Fall back to os.fsync elsewhere."""
    if sys.platform == "darwin":
        try:
            import fcntl

            fcntl.fcntl(fd, fcntl.F_FULLFSYNC)
            return
        except (AttributeError, OSError):
            pass
    os.fsync(fd)


# ---- database identity --------------------------------------------------
def generate_db_id():
    """Return a fresh database identity as a 32-character hex string."""
    return uuid.uuid4().hex


def normalize_db_id(value):
    """Coerce a database identity to 16 raw bytes (or None).

    Accepts bytes/bytearray of length 16, a 32-character hex string, a
    :class:`uuid.UUID`, or ``None``.
    """
    if value is None:
        return None
    if isinstance(value, uuid.UUID):
        return value.bytes
    if isinstance(value, str):
        value = value.strip()
        if len(value) == 36 and "-" in value:
            try:
                return uuid.UUID(value).bytes
            except ValueError as e:
                raise ValueError("invalid UUID database id") from e
        if len(value) != DB_ID_SIZE * 2:
            raise ValueError("database id must be 32 hex characters")
        try:
            return bytes.fromhex(value)
        except ValueError as e:
            raise ValueError("database id must be 32 hex characters") from e
    if isinstance(value, (bytes, bytearray)):
        value = bytes(value)
        if len(value) != DB_ID_SIZE:
            raise ValueError("database id must be %d bytes" % DB_ID_SIZE)
        return value
    raise TypeError("unsupported database id type: %r" % type(value).__name__)


def db_id_hex(value):
    raw = normalize_db_id(value)
    return raw.hex() if raw is not None else None


def _encode_wal_header(raw_db_id):
    crc = zlib.crc32(WAL_MAGIC + raw_db_id) & 0xFFFFFFFF
    return _WAL_HEADER.pack(WAL_MAGIC, raw_db_id, crc)


def parse_wal_header(buf):
    """Return ``(raw_db_id, header_size)`` if *buf* starts with a valid WAL
    ownership header, else ``None``."""
    if len(buf) < WAL_HEADER_SIZE:
        return None
    magic, raw_db_id, crc = _WAL_HEADER.unpack_from(buf, 0)
    if magic != WAL_MAGIC:
        return None
    if (zlib.crc32(magic + raw_db_id) & 0xFFFFFFFF) != crc:
        return None
    return raw_db_id, WAL_HEADER_SIZE


class WALInfo(str):
    """Ownership/format information about one WAL file.

    It subclasses ``str`` so a report entry behaves like the file's basename
    (``info == "wal_000001.log"``) while also carrying the classification
    fields.  This keeps the report convenient for both humans and callers that
    just want a list of names.
    """

    def __new__(cls, name, **fields):
        obj = str.__new__(cls, name)
        obj.name = name
        obj.path = fields.pop("path", None)
        obj.wal_id = fields.pop("wal_id", None)
        obj.kind = fields.pop("kind", "unconfirmed")
        obj.format = fields.pop("format", "legacy")
        obj.db_id = fields.pop("db_id", None)
        obj.parseable = bool(fields.pop("parseable", False))
        obj.frames = fields.pop("frames", 0)
        obj.good_offset = fields.pop("good_offset", 0)
        obj.bytes_read = fields.pop("bytes_read", 0)
        obj.size = fields.pop("size", 0)
        obj.records = fields.pop("records", None)
        obj.sample_records = fields.pop("sample_records", [])
        obj.sample_keys = fields.pop("sample_keys", [])
        obj.error = fields.pop("error", None)
        obj.truncated = bool(fields.pop("truncated", False))
        # any future/extra fields remain accessible
        for k, v in fields.items():
            setattr(obj, k, v)
        return obj

    @property
    def is_confirmed(self):
        return self.kind == "confirmed"

    @property
    def is_foreign(self):
        return self.kind == "foreign"

    @property
    def is_unconfirmed(self):
        return self.kind == "unconfirmed"

    @property
    def is_legacy(self):
        return self.format == "legacy"

    @property
    def is_current(self):
        return self.format == "v2"

    @property
    def ownership(self):
        return self.kind

    @property
    def filename(self):
        return self.name

    @property
    def bytes_probed(self):
        return self.bytes_read

    @property
    def read_bytes(self):
        return self.bytes_read

    @property
    def db_id_bytes(self):
        return normalize_db_id(self.db_id)

    @property
    def raw_db_id(self):
        return self.db_id_bytes

    def as_dict(self):
        return {
            "name": self.name,
            "path": self.path,
            "wal_id": self.wal_id,
            "kind": self.kind,
            "format": self.format,
            "db_id": self.db_id,
            "parseable": self.parseable,
            "frames": self.frames,
            "good_offset": self.good_offset,
            "bytes_read": self.bytes_read,
            "size": self.size,
            "records": self.records,
            "sample_records": self.sample_records,
            "sample_keys": self.sample_keys,
            "error": self.error,
            "truncated": self.truncated,
        }

    def to_dict(self):
        """JSON-safe version of :meth:`as_dict` (byte fields are hex)."""
        out = self.as_dict()
        out["sample_records"] = [
            [op, seqno, key.hex(), value.hex()]
            for op, seqno, key, value in self.sample_records
        ]
        out["sample_keys"] = [key.hex() for key in self.sample_keys]
        return out

    # -- mapping conveniences -------------------------------------------
    # Make an entry usable as either ``info.name`` / ``str(info)`` or
    # ``info["name"]`` / ``dict(info)`` without forcing one style on callers.
    def keys(self):
        return self.as_dict().keys()

    def items(self):
        return self.as_dict().items()

    def get(self, key, default=None):
        if isinstance(key, str):
            return self.as_dict().get(key, default)
        return default

    def __getitem__(self, key):
        if isinstance(key, str):
            return self.as_dict()[key]
        return str.__getitem__(self, key)

    def __contains__(self, item):
        if isinstance(item, str) and item in self.as_dict():
            return True
        try:
            return str.__contains__(self, item)
        except TypeError:
            return False

    def __repr__(self):  # pragma: no cover - debugging aid
        return "WALInfo(%r, kind=%r, format=%r, parseable=%r)" % (
            str(self), self.kind, self.format, self.parseable,
        )


def _scan_frames(data, max_records=None):
    """Best-effort scan of complete, CRC-valid records in *data*.

    Returns ``(frames, good_offset, records)`` where *records* holds at most
    ``max_records`` decoded tuples (all of them when ``max_records`` is None).
    """
    from .record import decode

    pos = 0
    frames = 0
    good_offset = 0
    records = []
    n = len(data)
    while pos < n:
        if pos + FRAME_HEADER_SIZE > n:
            break
        crc, rlen = _FRAME.unpack_from(data, pos)
        body_start = pos + FRAME_HEADER_SIZE
        body_end = body_start + rlen
        if body_end > n:
            break
        payload = data[body_start:body_end]
        if (zlib.crc32(payload) & 0xFFFFFFFF) != crc:
            break
        try:
            record = decode(payload, 0)
        except ValueError:
            break
        op, seqno, key, value, _ = record
        frames += 1
        if max_records is None or len(records) < max_records:
            records.append((op, seqno, key, value))
        good_offset = body_end
        pos = body_end
    return frames, good_offset, records


def _count_frames(data):
    """Best-effort count of complete, CRC-valid records in *data*."""
    frames, good_offset, _ = _scan_frames(data)
    return frames, good_offset


def probe_wal(path, db_id=None, max_bytes=WAL_PROBE_BYTES):
    """Classify one WAL file without replaying it.

    Returns a :class:`WALInfo` whose ``kind`` is one of:

    ``confirmed``
        The file carries a valid header whose database id matches *db_id*.
    ``foreign``
        The file carries a valid header for a *different* database.
    ``unconfirmed``
        No usable ownership header (legacy format or corrupt header).  A
        bounded prefix is inspected only to say whether it parses; ownership
        is never assumed from parseability.

    Ownership is decided from the header alone.  Only when the header is absent
    or invalid do we read further, and the total amount read is capped at
    ``max_bytes`` (4 KiB by default).
    """
    expected = normalize_db_id(db_id)
    name = os.path.basename(path)
    try:
        wal_id = int(name[4:-4]) if name.startswith("wal_") and name.endswith(".log") else None
    except ValueError:
        wal_id = None
    try:
        size = os.path.getsize(path)
    except OSError as e:
        return WALInfo(name, path=path, wal_id=wal_id, kind="unconfirmed",
                       format="missing", error=str(e))

    head_len = min(size, WAL_HEADER_SIZE, max_bytes)
    try:
        with open(path, "rb") as f:
            head = f.read(head_len)
            parsed = parse_wal_header(head)
            if parsed is not None:
                raw_db_id, header_size = parsed
                if expected is not None and raw_db_id == expected:
                    kind = "confirmed"
                elif expected is not None:
                    kind = "foreign"
                else:
                    kind = "unconfirmed"
                return WALInfo(
                    name,
                    path=path,
                    wal_id=wal_id,
                    kind=kind,
                    format="v2",
                    db_id=raw_db_id.hex(),
                    parseable=True,
                    frames=0,
                    good_offset=header_size,
                    bytes_read=len(head),
                    size=size,
                )

            # No usable header: read at most `max_bytes` in total.  We already
            # consumed `head_len`, so read only the remainder of the budget.
            extra = max(0, min(size, max_bytes) - len(head))
            data = head + (f.read(extra) if extra else b"")
    except OSError as e:
        return WALInfo(name, path=path, wal_id=wal_id, kind="unconfirmed",
                       format="unreadable", error=str(e))

    frames, good_offset, sample_records = _scan_frames(data, max_records=None)
    return WALInfo(
        name,
        path=path,
        wal_id=wal_id,
        kind="unconfirmed",
        format="legacy",
        db_id=None,
        parseable=frames > 0,
        frames=frames,
        records=frames,
        sample_records=sample_records,
        sample_keys=[r[2] for r in sample_records],
        good_offset=good_offset,
        bytes_read=len(data),
        size=size,
        truncated=size > len(data),
    )


# Descriptive aliases; all three perform the same bounded, read-only probe.
inspect_wal = probe_wal
classify_wal = probe_wal


class WALWriter:
    """Append records to a WAL segment, optionally fsync'ing each one.

    ``db_id`` is the owning database's identity.  ``DB`` always supplies it so
    new segments are self-describing; passing ``None`` keeps the historical
    headerless format (useful for low-level tests and migration tooling).
    """

    def __init__(self, path, sync=True, db_id=None):
        self.path = path
        self.sync = sync
        self.db_id = normalize_db_id(db_id)
        # Open for append; create if missing. Binary.
        self._fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o644)
        self._f = os.fdopen(self._fd, "ab", buffering=0)
        if self.db_id is not None and os.fstat(self._fd).st_size == 0:
            self._f.write(_encode_wal_header(self.db_id))
            if self.sync:
                self.flush_sync()

    def append(self, record_bytes):
        """Write one frame. Returns the number of bytes written."""
        crc = zlib.crc32(record_bytes) & 0xFFFFFFFF
        frame = _FRAME.pack(crc, len(record_bytes)) + record_bytes
        self._f.write(frame)
        if self.sync:
            self.flush_sync()
        return len(frame)

    def flush_sync(self):
        self._f.flush()
        _full_fsync(self._f.fileno())

    def close(self):
        try:
            self._f.flush()
        finally:
            self._f.close()


class WALReader:
    """Replay a WAL segment, stopping cleanly at a torn/corrupt tail.

    If ``db_id`` (or its alias ``expected_db_id``) is supplied, the reader
    refuses to replay a segment whose ownership header does not match: foreign
    segments and headerless legacy segments yield no records.  This is a
    defence-in-depth check on top of :func:`probe_wal`; recovery classifies
    first so it can report what it skipped.
    """

    def __init__(self, path, db_id=None, expected_db_id=None):
        self.path = path
        self.expected_db_id = normalize_db_id(
            db_id if db_id is not None else expected_db_id
        )
        self.db_id = None
        self.format = "legacy"
        self.header_size = 0
        self.good_offset = 0
        self.owner = "unknown"

    @classmethod
    def probe(cls, path, db_id=None, max_bytes=WAL_PROBE_BYTES):
        """Alias for :func:`probe_wal`."""
        return probe_wal(path, db_id, max_bytes)

    inspect = probe
    classify = probe

    @property
    def db_id_hex(self):
        return self.db_id.hex() if self.db_id is not None else None

    def __iter__(self):
        """Yield (op, seqno, key, value) for each good frame.

        Stops at the first short/corrupt frame. After iteration,
        ``self.good_offset`` holds the byte offset just past the last good
        frame (== where the file should be truncated).
        """
        from .record import decode

        self.good_offset = 0
        with open(self.path, "rb") as f:
            head = f.read(WAL_HEADER_SIZE)
            parsed = parse_wal_header(head)
            if parsed is not None:
                raw_db_id, header_size = parsed
                self.db_id = raw_db_id
                self.format = "v2"
                self.header_size = header_size
                self.good_offset = header_size
                if self.expected_db_id is not None:
                    if raw_db_id != self.expected_db_id:
                        # Ownership is settled from the header alone; do not
                        # read the body of another database's log at all.
                        self.owner = "foreign"
                        return
                    self.owner = "self"
                data = f.read()  # confirmed (or unconstrained) -> replay body
                pos = 0
                base = header_size
            else:
                self.format = "legacy"
                if self.expected_db_id is not None:
                    # Headerless: parseable is not the same as owned.  Do not
                    # let an old copied-in log leak into our recovered state.
                    self.owner = "unknown"
                    return
                data = head + f.read()
                pos = 0
                base = 0

        n = len(data)
        while pos < n:
            if pos + FRAME_HEADER_SIZE > n:
                break  # torn header
            crc, rlen = _FRAME.unpack_from(data, pos)
            body_start = pos + FRAME_HEADER_SIZE
            body_end = body_start + rlen
            if body_end > n:
                break  # torn body
            payload = data[body_start:body_end]
            if (zlib.crc32(payload) & 0xFFFFFFFF) != crc:
                break  # corruption / torn write that happened to be full length
            try:
                op, seqno, key, value, _ = decode(payload, 0)
            except ValueError:
                break
            self.good_offset = base + body_end
            pos = body_end
            yield op, seqno, key, value

    @staticmethod
    def truncate(path, offset):
        """Truncate a WAL segment to `offset` bytes (drop the torn tail)."""
        fd = os.open(path, os.O_RDWR)
        try:
            os.ftruncate(fd, offset)
            _full_fsync(fd)
        finally:
            os.close(fd)
