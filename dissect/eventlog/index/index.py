"""Offline, order-independent index of event-log parameter names.

Forensic hand-offs can contain evidence written by two different event
architectures (the legacy ``EVT`` format and the modern ``EVTX`` format).  Both
may surface a parameter with the same *displayed* name while the underlying
material stores it with a different on-disk encoding.  This module keeps those
concerns separate:

* the displayed name is used purely for presentation and merging;
* the original name bytes, the parsing specification and the event-architecture
  identity are preserved verbatim per piece of evidence;
* every name keeps a one-to-many link back to its physical record location(s).

The index is a single SQLite file so it can be handed over and queried offline
without access to the original evidence.
"""

from __future__ import annotations

import hashlib
import io
import json
import sqlite3
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO

from dissect.eventlog.bxml.bxml import Bxml, EvtxNameReader, parse_bxml
from dissect.eventlog.bxml.c_bxml import c_bxml
from dissect.eventlog.evt.c_evt import c_evt
from dissect.eventlog.evt.evt import EVENTLOGRECORD_SIZE, Evt, is_eof_record
from dissect.eventlog.evtx.c_evtx import c_evtx
from dissect.eventlog.exceptions import BxmlException, Error, MalformedElfChnkException

ARCH_EVT = "evt"
ARCH_EVTX = "evtx"

_EVT_MAGIC = b"LfLe"
_EVTX_MAGIC = b"ElfFile\x00"

# A BXML_NAME is preceded by an 8 byte header (uint32 unknown, uint16 hash,
# uint16 length in characters); its payload is UTF-16-LE.
_BXML_NAME_HEADER_SIZE = 8

_SCHEMA = """
CREATE TABLE IF NOT EXISTS evidence (
    evidence_id     TEXT PRIMARY KEY,
    source_path     TEXT NOT NULL,
    architecture_id TEXT NOT NULL,
    byte_size       INTEGER NOT NULL,
    sha256          TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS schema_identity (
    architecture_id TEXT PRIMARY KEY,
    parser          TEXT NOT NULL,
    format_magic    TEXT NOT NULL,
    record_unit     TEXT NOT NULL,
    specification   TEXT NOT NULL,
    parsing_spec    TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS name_variant (
    variant_id      INTEGER PRIMARY KEY AUTOINCREMENT,
    architecture_id TEXT NOT NULL,
    evidence_id     TEXT NOT NULL,
    display_name    TEXT NOT NULL,
    name_kind       TEXT NOT NULL,
    encoding        TEXT NOT NULL,
    value_type      TEXT NOT NULL,
    raw_bytes       BLOB NOT NULL,
    parsing_spec    TEXT NOT NULL,
    UNIQUE (evidence_id, architecture_id, name_kind, raw_bytes)
);

CREATE TABLE IF NOT EXISTS name_occurrence (
    occurrence_id     INTEGER PRIMARY KEY AUTOINCREMENT,
    variant_id        INTEGER NOT NULL REFERENCES name_variant(variant_id),
    evidence_id       TEXT NOT NULL,
    architecture_id   TEXT NOT NULL,
    name_kind         TEXT NOT NULL,
    record_identifier TEXT NOT NULL,
    record_offset     INTEGER NOT NULL,
    name_offset       INTEGER NOT NULL,
    UNIQUE (evidence_id, record_identifier, name_kind, name_offset)
);

CREATE INDEX IF NOT EXISTS idx_variant_display ON name_variant(display_name);
CREATE INDEX IF NOT EXISTS idx_occurrence_variant ON name_occurrence(variant_id);
"""


@dataclass(frozen=True, slots=True)
class NameVariant:
    """A distinct on-disk encoding of a parameter name within one evidence."""

    variant_id: int
    architecture_id: str
    evidence_id: str
    display_name: str
    name_kind: str
    encoding: str
    value_type: str
    raw_bytes: bytes
    parsing_spec: dict


@dataclass(frozen=True, slots=True)
class NameOccurrence:
    """One physical location where a name variant was observed."""

    occurrence_id: int
    variant_id: int
    evidence_id: str
    architecture_id: str
    name_kind: str
    record_identifier: str
    record_offset: int
    name_offset: int


def detect_architecture(fh: BinaryIO) -> str:
    """Return the event architecture embedded in a file-like object."""
    position = fh.tell()
    prefix = fh.read(8)
    fh.seek(position)

    if prefix[:4] == _EVT_MAGIC or prefix[4:8] == _EVT_MAGIC:
        return ARCH_EVT
    if prefix == _EVTX_MAGIC:
        return ARCH_EVTX
    raise Error("Unsupported event-log architecture: no EVT or EVTX signature")


def _architecture_identity(architecture_id: str) -> tuple[str, str, str, str, dict]:
    """Return the persisted identity and parsing specification of an architecture."""
    if architecture_id == ARCH_EVT:
        spec = {
            "format": "EVT",
            "specification": "[MS-EVENTLOG] EVENTLOGRECORD",
            "record_header": "EVENTLOGRECORD",
            "name_encoding": "utf-16-le",
            "name_framing": "length-prefixed UTF-16 string terminated by NUL",
            "name_value_type": "wchar",
            "record_number_field": "RecordNumber",
        }
        return (
            "dissect.eventlog.evt.Evt",
            "LfLe",
            "EVENTLOGRECORD",
            "[MS-EVENTLOG] Windows Event Log (EVT)",
            spec,
        )
    if architecture_id == ARCH_EVTX:
        spec = {
            "format": "EVTX",
            "specification": "[MS-EVEN6] EVTX_RECORD / BXML_NAME",
            "record_header": "EVTX_RECORD",
            "name_encoding": "utf-16-le",
            "name_framing": "BXML_NAME header (unknown, hash, length) followed by UTF-16",
            "name_value_type": "BXML_NAME",
            "record_number_field": "record_id",
        }
        return (
            "dissect.eventlog.evtx.Evtx",
            "ElfFile\\x00",
            "EVTX_RECORD",
            "[MS-EVEN6] Windows Event Log (EVTX)",
            spec,
        )
    raise Error(f"Unknown architecture: {architecture_id}")


@dataclass(frozen=True, slots=True)
class _RawName:
    """A name captured while walking an architecture's raw records."""

    name_kind: str
    display_name: str
    encoding: str
    value_type: str
    raw_bytes: bytes
    record_identifier: str
    record_offset: int
    name_offset: int


def _read_wchar_name(
    stream: BinaryIO, data: bytes, record_offset: int, record_identifier: str, name_kind: str
) -> _RawName:
    start = stream.tell()
    display_name = c_evt.wchar[None](stream)
    end = stream.tell()
    raw_bytes = data[start:end]
    return _RawName(
        name_kind=name_kind,
        display_name=display_name,
        encoding="utf-16-le",
        value_type="wchar",
        raw_bytes=raw_bytes,
        record_identifier=record_identifier,
        record_offset=record_offset,
        name_offset=start,
    )


def _iter_evt_names(data: bytes) -> Iterator[_RawName]:
    """Walk legacy EVT records and capture raw source/computer names."""
    # Reuse the library parser so dirty headers and the floating EOF record are
    # resolved exactly as during normal event parsing.
    parsed = Evt(io.BytesIO(data))
    fh = parsed.fh
    start_offset = parsed.start_offset
    fh.seek(start_offset)

    last_position = -1
    while True:
        position = fh.tell()
        if position == last_position or (len(data) - position) < EVENTLOGRECORD_SIZE:
            break

        record = c_evt.EVENTLOGRECORD(fh)
        if record.Length == 0 or is_eof_record(record):
            break

        next_position = position + record.Length
        if next_position > len(data):
            # A wrapped record spans the end and the beginning of the file; its
            # source/computer bytes are no longer contiguous at one offset, so
            # stop rather than record a misleading physical location.
            break
        yield _read_wchar_name(fh, data, position, str(record.RecordNumber), "source_name")
        yield _read_wchar_name(fh, data, position, str(record.RecordNumber), "computer_name")

        last_position = position
        if next_position == len(data):
            break
        fh.seek(next_position)


class _IndexingNameReader(EvtxNameReader):
    """BXML name reader that preserves the original BXML_NAME bytes and offset."""

    def __init__(self, bxml: Bxml, chunk_data: bytes, chunk_base: int, sink: list[_RawName], context: dict) -> None:
        super().__init__(bxml)
        self._chunk_data = chunk_data
        self._chunk_base = chunk_base
        self._sink = sink
        self._context = context
        self._seen_locations: set[tuple[str, int]] = set()

    def read(self) -> str:
        offset = c_bxml.uint32(self.bxml_datastream)
        if offset == self.bxml.current_offset:
            element_name = self._read_name_from_bxml_stream()
            storage = "bxml_inline"
        else:
            element_name = self._read_name_from_elf_stream(offset)
            storage = "chunk_string_table"

        name_offset = self._chunk_base + offset
        identity = (storage, name_offset)
        if identity not in self._seen_locations:
            self._seen_locations.add(identity)
            raw_bytes = self._chunk_data[offset : offset + _BXML_NAME_HEADER_SIZE + element_name.size * 2]
            self._sink.append(
                _RawName(
                    name_kind=f"bxml_name:{storage}",
                    display_name=element_name.value,
                    encoding="utf-16-le",
                    value_type="BXML_NAME",
                    raw_bytes=raw_bytes,
                    record_identifier=self._context["record_identifier"],
                    record_offset=self._context["record_offset"],
                    name_offset=name_offset,
                )
            )
        return element_name.value


def _iter_evtx_names(data: bytes) -> Iterator[_RawName]:
    """Walk EVTX chunks/records and capture every BXML name with its location."""
    stream = io.BytesIO(data)
    header = c_evtx.EVTX_HEADER(stream)
    if bytes(header.magic) != _EVTX_MAGIC:
        raise Error("Invalid EVTX signature")

    chunk_base = header.header_block_size
    stream.seek(chunk_base)

    while True:
        chunk_data = stream.read(0x10000)
        if len(chunk_data) != 0x10000:
            break

        chunk_stream = io.BytesIO(chunk_data)
        try:
            chunk = c_evtx.EVTX_CHUNK(chunk_stream)
        except EOFError:
            break
        if bytes(chunk.magic) != b"ElfChnk\x00":
            chunk_base += 0x10000
            continue

        templates: dict = {}
        while True:
            record_position = chunk_stream.tell()
            try:
                record = c_evtx.EVTX_RECORD(chunk_stream)
            except EOFError:
                break
            if record.signature != 0x2A2A:
                break
            if record.size != record.size_copy:
                continue

            bxml = Bxml(bxml_stream=io.BytesIO(record.data), elf_chunk_stream=chunk_stream)
            bxml.data_offset = record_position + 24
            bxml.templates = templates
            bxml.template = None

            captured: list[_RawName] = []
            context = {
                "record_identifier": str(record.record_id),
                "record_offset": chunk_base + record_position,
            }
            bxml.set_name_reader(_IndexingNameReader(bxml, chunk_data, chunk_base, captured, context))
            try:
                parse_bxml(bxml)
            except (BxmlException, MalformedElfChnkException):
                # A corrupt record must not poison the remaining chunk records.
                captured.clear()
            yield from captured

        chunk_base += 0x10000


class OfflineIndex:
    """SQLite-backed offline index preserving raw names, specs and provenance."""

    def __init__(self, path: str | Path | None = None) -> None:
        self._connection = sqlite3.connect(str(path) if path is not None else ":memory:")
        self._connection.row_factory = sqlite3.Row
        self._connection.execute("PRAGMA foreign_keys = ON")
        self._connection.executescript(_SCHEMA)
        self._connection.commit()
        self._ensure_identities()

    def _ensure_identities(self) -> None:
        for architecture_id in (ARCH_EVT, ARCH_EVTX):
            parser, magic, record_unit, specification, spec = _architecture_identity(architecture_id)
            self._connection.execute(
                "INSERT OR IGNORE INTO schema_identity VALUES (?, ?, ?, ?, ?, ?)",
                (
                    architecture_id,
                    parser,
                    magic,
                    record_unit,
                    specification,
                    json.dumps(spec, sort_keys=True),
                ),
            )
        self._connection.commit()

    def close(self) -> None:
        """Commit pending writes and close the underlying database."""
        self._connection.commit()
        self._connection.close()

    def __enter__(self) -> OfflineIndex:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def add_evidence(self, path: str | Path, architecture_id: str | None = None) -> str:
        """Index one evidence file and return its stable evidence identifier."""
        evidence_path = Path(path)
        data = evidence_path.read_bytes()
        return self.add_evidence_bytes(data, source_path=str(evidence_path), architecture_id=architecture_id)

    def add_evidence_bytes(
        self, data: bytes, source_path: str, architecture_id: str | None = None
    ) -> str:
        """Index evidence already held in memory; identical bytes are de-duplicated."""
        stream = io.BytesIO(data)
        resolved_architecture = architecture_id or detect_architecture(stream)
        if resolved_architecture not in (ARCH_EVT, ARCH_EVTX):
            raise Error(f"Unknown architecture: {resolved_architecture}")

        evidence_id = hashlib.sha256(data).hexdigest()
        self._connection.execute(
            "INSERT OR IGNORE INTO evidence VALUES (?, ?, ?, ?, ?)",
            (evidence_id, source_path, resolved_architecture, len(data), evidence_id),
        )

        _, _, _, _, spec = _architecture_identity(resolved_architecture)
        collector = _iter_evt_names if resolved_architecture == ARCH_EVT else _iter_evtx_names

        for raw_name in collector(data):
            self._store_name(evidence_id, resolved_architecture, raw_name, spec)

        self._connection.commit()
        return evidence_id

    def _store_name(self, evidence_id: str, architecture_id: str, raw_name: _RawName, spec: dict) -> None:
        parsing_spec = json.dumps(
            {**spec, "name_kind": raw_name.name_kind, "name_offset": raw_name.name_offset},
            sort_keys=True,
        )
        cursor = self._connection.execute(
            """
            INSERT INTO name_variant (
                architecture_id, evidence_id, display_name, name_kind, encoding,
                value_type, raw_bytes, parsing_spec
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT (evidence_id, architecture_id, name_kind, raw_bytes)
            DO UPDATE SET display_name = excluded.display_name
            RETURNING variant_id
            """,
            (
                architecture_id,
                evidence_id,
                raw_name.display_name,
                raw_name.name_kind,
                raw_name.encoding,
                raw_name.value_type,
                raw_name.raw_bytes,
                parsing_spec,
            ),
        )
        variant_id = cursor.fetchone()[0]
        self._connection.execute(
            """
            INSERT OR IGNORE INTO name_occurrence (
                variant_id, evidence_id, architecture_id, name_kind,
                record_identifier, record_offset, name_offset
            ) VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                variant_id,
                evidence_id,
                architecture_id,
                raw_name.name_kind,
                raw_name.record_identifier,
                raw_name.record_offset,
                raw_name.name_offset,
            ),
        )

    def display_names(self) -> list[str]:
        """Return the merged, presentation-ready name catalogue."""
        rows = self._connection.execute(
            "SELECT DISTINCT display_name FROM name_variant ORDER BY display_name"
        ).fetchall()
        return [row[0] for row in rows]

    def variants_for_display_name(self, display_name: str) -> list[NameVariant]:
        """Return every distinct raw encoding that renders as one displayed name."""
        rows = self._connection.execute(
            """
            SELECT variant_id, architecture_id, evidence_id, display_name, name_kind,
                   encoding, value_type, raw_bytes, parsing_spec
              FROM name_variant
             WHERE display_name = ?
             ORDER BY architecture_id, evidence_id, name_kind, variant_id
            """,
            (display_name,),
        ).fetchall()
        return [self._to_variant(row) for row in rows]

    def occurrences_for_display_name(self, display_name: str) -> list[NameOccurrence]:
        """Reverse-lookup all physical records backing a merged displayed name."""
        rows = self._connection.execute(
            """
            SELECT o.occurrence_id, o.variant_id, o.evidence_id, o.architecture_id,
                   o.name_kind, o.record_identifier, o.record_offset, o.name_offset
              FROM name_occurrence o
              JOIN name_variant v ON v.variant_id = o.variant_id
             WHERE v.display_name = ?
             ORDER BY o.evidence_id, o.record_offset, o.name_offset, o.occurrence_id
            """,
            (display_name,),
        ).fetchall()
        return [self._to_occurrence(row) for row in rows]

    def occurrences_for_variant(self, variant_id: int) -> list[NameOccurrence]:
        """Return the one-to-many physical locations of one raw name variant."""
        rows = self._connection.execute(
            """
            SELECT occurrence_id, variant_id, evidence_id, architecture_id, name_kind,
                   record_identifier, record_offset, name_offset
              FROM name_occurrence
             WHERE variant_id = ?
             ORDER BY record_offset, name_offset, occurrence_id
            """,
            (variant_id,),
        ).fetchall()
        return [self._to_occurrence(row) for row in rows]

    def evidence(self) -> list[sqlite3.Row]:
        """Return imported evidence provenance, ordered deterministically."""
        return self._connection.execute(
            "SELECT evidence_id, source_path, architecture_id, byte_size, sha256"
            "  FROM evidence ORDER BY evidence_id"
        ).fetchall()

    def architecture_identity(self, architecture_id: str) -> dict:
        """Return the parsing specification and identity of one architecture."""
        row = self._connection.execute(
            "SELECT architecture_id, parser, format_magic, record_unit, specification, parsing_spec"
            "  FROM schema_identity WHERE architecture_id = ?",
            (architecture_id,),
        ).fetchone()
        if row is None:
            raise Error(f"Unknown architecture: {architecture_id}")
        identity = dict(row)
        identity["parsing_spec"] = json.loads(identity["parsing_spec"])
        return identity

    def variant(self, variant_id: int) -> NameVariant:
        """Return one raw name variant by identifier."""
        row = self._connection.execute(
            """
            SELECT variant_id, architecture_id, evidence_id, display_name, name_kind,
                   encoding, value_type, raw_bytes, parsing_spec
              FROM name_variant WHERE variant_id = ?
            """,
            (variant_id,),
        ).fetchone()
        if row is None:
            raise Error(f"Unknown variant: {variant_id}")
        return self._to_variant(row)

    @staticmethod
    def _to_variant(row: sqlite3.Row) -> NameVariant:
        return NameVariant(
            variant_id=row["variant_id"],
            architecture_id=row["architecture_id"],
            evidence_id=row["evidence_id"],
            display_name=row["display_name"],
            name_kind=row["name_kind"],
            encoding=row["encoding"],
            value_type=row["value_type"],
            raw_bytes=row["raw_bytes"],
            parsing_spec=json.loads(row["parsing_spec"]),
        )

    @staticmethod
    def _to_occurrence(row: sqlite3.Row) -> NameOccurrence:
        return NameOccurrence(
            occurrence_id=row["occurrence_id"],
            variant_id=row["variant_id"],
            evidence_id=row["evidence_id"],
            architecture_id=row["architecture_id"],
            name_kind=row["name_kind"],
            record_identifier=row["record_identifier"],
            record_offset=row["record_offset"],
            name_offset=row["name_offset"],
        )
