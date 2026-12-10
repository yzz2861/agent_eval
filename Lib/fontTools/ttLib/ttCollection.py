from __future__ import annotations

import logging
import os
import struct
from contextlib import contextmanager
from dataclasses import dataclass
from io import BytesIO

from fontTools.misc.timeTools import timestampNow
from fontTools.ttLib import TTLibError
from fontTools.ttLib.sfnt import (
    SFNTReader,
    TTC_V1,
    TTC_V1_1,
    TTC_V2,
    TTC_V2_1,
    sfntDirectoryEntrySize,
    sfntDirectorySize,
    readTTCHeader,
    writeTTCHeader,
)
from fontTools.ttLib.tables.D_S_I_G_ import table_D_S_I_G_
from fontTools.ttLib.ttFont import TTFont

log = logging.getLogger(__name__)


class TTCError(TTLibError):
    """Base class for member-level errors found while reading a TTC."""


class TTCMemberError(TTCError):
    """A font member's own sfnt directory or header is unreadable."""

    def __init__(self, message, offset=None):
        super().__init__(message)
        self.offset = offset


class TTCSharedTableError(TTCError):
    """A table referenced by an otherwise readable font member is unavailable."""

    def __init__(self, message, tables, offsets):
        super().__init__(message)
        self.tables = tuple(tables)
        self.offsets = tuple(offsets)


class TTCTableError(TTCSharedTableError):
    pass


@dataclass(frozen=True)
class TTCMember:
    index: int
    offset: int
    sfntVersion: bytes | None = None
    numTables: int | None = None
    tableTags: tuple[str, ...] = ()
    error: Exception | None = None
    errorOffset: int | None = None

    @property
    def ok(self) -> bool:
        return self.error is None

    @property
    def missingTables(self) -> tuple[str, ...]:
        if not isinstance(self.error, TTCSharedTableError):
            return ()
        return tuple(self.error.tables)

    @property
    def tableOffset(self) -> int | None:
        if isinstance(self.error, TTCSharedTableError):
            return self.errorOffset
        return None

    @property
    def missingTableOffsets(self) -> tuple[int, ...]:
        if isinstance(self.error, TTCSharedTableError):
            return self.error.offsets
        return ()


@dataclass(frozen=True)
class _TableReference:
    tag: str
    offset: int
    length: int


class _SharedStream:
    def __init__(self, file):
        self.file = file

    def close(self):
        pass

    def __getattr__(self, name):
        return getattr(self.file, name)


class TTCollectionReader:
    """Member-level reader for TrueType and OpenType Collection files.

    Unlike :class:`TTCollection`, this reader does not instantiate every font
    when it opens a collection. It scans the font directory once so damaged
    members keep their original indices, while healthy members can be opened or
    exported independently.
    """

    def __init__(self, file, *, useLegacyFonts=False, validateTables=True):
        self._closeStream = False
        if not hasattr(file, "read"):
            file = open(file, "rb")
            self._closeStream = True
        self.file = _SharedStream(file)
        self._useLegacyFonts = useLegacyFonts
        self._validateTables = validateTables
        self.header = readTTCHeader(file)
        if useLegacyFonts or not hasattr(self.header, "offsetTable2"):
            offsets = self.header.offsetTable
        else:
            offsets = self.header.offsetTable2
        self._offsets = tuple(offsets)
        self.members = tuple(
            self._readMember(index, offset)
            for index, offset in enumerate(self._offsets)
        )

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        self.close()

    def close(self):
        if self._closeStream:
            self.file.file.close()

    def __len__(self):
        return len(self.members)

    def __iter__(self):
        return iter(self.members)

    def __getitem__(self, index):
        return self.members[index]

    def inventory(self):
        return list(self.members)

    def _fileSize(self):
        current = self.file.tell()
        self.file.seek(0, os.SEEK_END)
        size = self.file.tell()
        self.file.seek(current)
        return size

    def _readMember(self, index, offset):
        errorOffset = None
        try:
            self.file.seek(offset)
            header = self.file.read(sfntDirectorySize)
            if len(header) != sfntDirectorySize:
                failureOffset = min(self._fileSize(), offset + len(header))
                raise TTCMemberError(
                    "unexpected end of font %d header at offset %d: expected %d "
                    "bytes but got %d"
                    % (index, offset, sfntDirectorySize, len(header)),
                    offset=failureOffset,
                )
            version, numTables = struct.unpack(">4sH", header[:6])
            if version not in (b"\x00\x01\x00\x00", b"OTTO", b"true"):
                raise TTCMemberError(
                    "font %d at offset %d has bad sfnt version %r"
                    % (index, offset, version),
                    offset=offset,
                )

            directoryOffset = self.file.tell()
            directory = self.file.read(numTables * sfntDirectoryEntrySize)
            expectedDirectorySize = numTables * sfntDirectoryEntrySize
            if len(directory) != expectedDirectorySize:
                raise TTCMemberError(
                    "unexpected end of font %d table directory at offset %d: "
                    "expected %d bytes but got %d"
                    % (
                        index,
                        directoryOffset,
                        expectedDirectorySize,
                        len(directory),
                    ),
                    offset=min(self.file.tell(), directoryOffset + len(directory)),
                )

            tables = []
            tags = []
            for entryIndex in range(numTables):
                entry = directory[
                    entryIndex
                    * sfntDirectoryEntrySize : (entryIndex + 1)
                    * sfntDirectoryEntrySize
                ]
                tag, checksum, tableOffset, length = struct.unpack(">4sLLL", entry)
                tag = tag.decode("latin-1")
                tags.append(tag)
                tables.append(_TableReference(tag, tableOffset, length))

            error = None
            if self._validateTables:
                fileSize = self._fileSize()
                missing = [
                    table
                    for table in tables
                    if table.offset > fileSize or table.offset < 0
                    or table.length > fileSize - table.offset
                ]
                if missing:
                    first = missing[0]
                    error = TTCTableError(
                        "font %d references unavailable table '%s' at offset %d"
                        % (index, first.tag, first.offset),
                        tables=[table.tag for table in missing],
                        offsets=[table.offset for table in missing],
                    )
                    errorOffset = first.offset

            return TTCMember(
                index=index,
                offset=offset,
                sfntVersion=version,
                numTables=numTables,
                tableTags=tuple(tags),
                error=error,
                errorOffset=errorOffset,
            )
        except TTCError as error:
            errorOffset = error.offset if error.offset is not None else self.file.tell()
            return TTCMember(
                index=index,
                offset=offset,
                error=error,
                errorOffset=errorOffset,
            )

    def _requireMember(self, index):
        member = self.members[index]
        if member.error is not None:
            raise member.error
        return member

    def openFont(self, index, *, lazy=True, **kwargs):
        self._requireMember(index)
        return TTFont(
            self.file,
            fontNumber=index,
            lazy=lazy,
            _useLegacyTTC=self._useLegacyFonts,
            **kwargs,
        )

    def exportFont(self, index, file, *, chunkSize=1024 * 1024):
        self._requireMember(index)
        closeStream = False
        if not hasattr(file, "write"):
            file = open(file, "wb")
            closeStream = True
        reader = SFNTReader(
            self.file,
            fontNumber=index,
            _useLegacyTTC=self._useLegacyFonts,
        )
        header = struct.pack(
            ">4sHHHH",
            reader.sfntVersion.encode("latin-1")
            if isinstance(reader.sfntVersion, str)
            else reader.sfntVersion,
            len(reader.tables),
            reader.searchRange,
            reader.entrySelector,
            reader.rangeShift,
        )
        file.write(header)
        tableOffset = sfntDirectorySize + len(reader.tables) * sfntDirectoryEntrySize
        directory = []
        for tag, entry in reader.tables.items():
            directory.append(
                struct.pack(
                    ">4sLLL",
                    str(tag).encode("latin-1"),
                    entry.checkSum,
                    tableOffset,
                    entry.length,
                )
            )
            tableOffset += (entry.length + 3) & ~3
        file.write(b"".join(directory))

        for entry in reader.tables.values():
            self.file.seek(entry.offset)
            remaining = entry.length
            while remaining:
                chunk = self.file.read(min(chunkSize, remaining))
                if not chunk:
                    raise TTCError("unexpected end of font %d while exporting" % index)
                file.write(chunk)
                remaining -= len(chunk)
            padding = (-entry.length) % 4
            file.write(b"\0" * padding)
        if closeStream:
            file.close()


@contextmanager
def _sharedModifiedTimestamp(fonts):
    """Pin a single ``head.modified`` timestamp across an iterable of TTFonts.

    When several fonts are saved together with ``recalcTimestamp=True``, each
    one restamps its own ``head`` table via ``timestampNow()``, whose
    granularity is one second. If the wall clock ticks between two fonts'
    ``head.compile()`` calls they get different ``modified`` values, which
    defeats byte-identical table sharing (``shareTables=True``) and makes the
    saved size non-deterministic.

    This reads ``timestampNow()`` once (so ``SOURCE_DATE_EPOCH`` is still
    honored) and applies it to every font that would have recalculated its own
    timestamp, suppressing the per-font restamp for the duration. Each font's
    ``recalcTimestamp`` flag is restored on exit, even if the body raises; the
    pinned ``modified`` value is left in place, matching a normal recalc save.
    Fonts with ``recalcTimestamp`` falsy, or without a ``head`` table, are left
    untouched (their ``head`` is not even loaded).

    See https://github.com/fonttools/fonttools/issues/4110.
    """
    now = timestampNow()
    restore = []
    try:
        for font in fonts:
            if font.recalcTimestamp and "head" in font:
                # record the original flag *before* mutating, so the finally
                # block restores it even if loading 'head' below raises
                restore.append((font, font.recalcTimestamp))
                font["head"].modified = now
                font.recalcTimestamp = False
        yield now
    finally:
        for font, recalcTimestamp in restore:
            font.recalcTimestamp = recalcTimestamp


class TTCollection(object):
    """Object representing a TrueType Collection / OpenType Collection.
    The main API is self.fonts being a list of TTFont instances.

    For TTC versions 1.1 and 2.1, ``fonts`` contains the preferred extended
    font list and ``legacyFonts`` contains the compatibility font list. To
    write one of these versions, set both attributes; FontTools does not derive
    legacy fonts automatically.

    If shareTables is True, then different fonts in the collection
    might point to the same table object if the data for the table was
    the same in the font file.  Note, however, that this might result
    in suprises and incorrect behavior if the different fonts involved
    have different GlyphOrder.  Use only if you know what you are doing.
    """

    def __init__(self, file=None, shareTables=False, **kwargs):
        fonts = self.fonts = []
        if file is None:
            return

        assert "fontNumber" not in kwargs, kwargs

        closeStream = False
        if not hasattr(file, "read"):
            file = open(file, "rb")
            closeStream = True

        tableCache = {} if shareTables else None

        header = readTTCHeader(file)
        numFonts = getattr(header, "numFonts2", header.numFonts)
        for i in range(numFonts):
            font = TTFont(file, fontNumber=i, _tableCache=tableCache, **kwargs)
            fonts.append(font)

        if hasattr(header, "numFonts2"):
            self.legacyFonts = []
            for i in range(header.numFonts):
                font = TTFont(
                    file,
                    fontNumber=i,
                    _tableCache=tableCache,
                    _useLegacyTTC=True,
                    **kwargs,
                )
                self.legacyFonts.append(font)

        if header.Version in (TTC_V2, TTC_V2_1):
            self.dsig: table_D_S_I_G_ | None = None
            if header.ulDsigOffset != 0:
                self.dsig = table_D_S_I_G_("DSIG")
                file.seek(header.ulDsigOffset, 0)
                self.dsig.data = file.read(header.ulDsigLength)

        # don't close file if lazy=True, as the TTFont hold a reference to the original
        # file; the file will be closed once the TTFonts are closed in the
        # TTCollection.close(). We still want to close the file if lazy is None or
        # False, because in that case the TTFont no longer need the original file
        # and we want to avoid 'ResourceWarning: unclosed file'.
        if not kwargs.get("lazy") and closeStream:
            file.close()

    def __enter__(self):
        return self

    def __exit__(self, type, value, traceback):
        self.close()

    def close(self):
        for font in self.fonts:
            font.close()
        for font in getattr(self, "legacyFonts", ()):
            font.close()

    def save(self, file, shareTables=True):
        """Save the font to disk. Similarly to the constructor,
        the 'file' argument can be either a pathname or a writable
        file object.
        """
        if not hasattr(file, "write"):
            final = None
            file = open(file, "wb")
        else:
            # assume "file" is a writable file object
            # write to a temporary stream to allow saving to unseekable streams
            final = file
            file = BytesIO()

        tableCache = {} if shareTables else None

        # A V2 TTC will be saved if self.dsig is present, even if it is None.
        # The minor version is 1 when a legacy compatibility list is present.
        hasLegacyFonts = hasattr(self, "legacyFonts")
        if hasattr(self, "dsig"):
            version = TTC_V2_1 if hasLegacyFonts else TTC_V2
        else:
            version = TTC_V1_1 if hasLegacyFonts else TTC_V1
        legacyFonts = self.legacyFonts if hasLegacyFonts else []

        # Pin one 'modified' timestamp so the fonts' 'head' tables can be shared.
        with _sharedModifiedTimestamp([*legacyFonts, *self.fonts]):
            offsets_offset = writeTTCHeader(
                file,
                len(legacyFonts) if hasLegacyFonts else len(self.fonts),
                version=version,
                numFonts2=len(self.fonts),
            )
            offsets2_offset = (
                file.tell() - 4 * len(self.fonts) if hasLegacyFonts else None
            )
            legacyOffsets = []
            for font in legacyFonts:
                legacyOffsets.append(file.tell())
                font._save(file, tableCache=tableCache)
                file.seek(0, 2)
            offsets = []
            for font in self.fonts:
                offsets.append(file.tell())
                font._save(file, tableCache=tableCache)
                file.seek(0, 2)

        file.seek(offsets_offset)
        if hasLegacyFonts:
            file.write(struct.pack(">%dL" % len(legacyOffsets), *legacyOffsets))
            file.seek(offsets2_offset)
        file.write(struct.pack(">%dL" % len(offsets), *offsets))

        if version in (TTC_V2, TTC_V2_1) and self.dsig is not None:
            # Compile the DSIG if necessary
            if hasattr(self.dsig, "data"):
                data = self.dsig.data
            else:
                data = self.dsig.compile(None)
            # Write the DSIG tag, length, and offset
            # We are at the offset where the DSIG header starts
            dsig_header_fields_offset = offsets_offset + 4 * (
                len(legacyOffsets) if hasLegacyFonts else len(offsets)
            )
            # The DSIG data will be written to the end of the file, go there
            file.seek(0, 2)
            dsig_offset = file.tell()
            # Write the actual data
            file.write(data)
            # Go back to the DSIG header
            file.seek(dsig_header_fields_offset)
            # Write the tag
            file.write(b"DSIG")
            # Write the length and offset
            file.write(struct.pack(">2L", len(data), dsig_offset))

        if final:
            final.write(file.getvalue())
        file.close()

    def saveXML(self, fileOrPath, newlinestr="\n", writeVersion=True, **kwargs):
        from fontTools.misc import xmlWriter

        writer = xmlWriter.XMLWriter(fileOrPath, newlinestr=newlinestr)

        if writeVersion:
            from fontTools import version

            version = ".".join(version.split(".")[:2])
            writer.begintag("ttCollection", ttLibVersion=version)
        else:
            writer.begintag("ttCollection")
        writer.newline()
        writer.newline()

        for font in self.fonts:
            font._saveXML(writer, writeVersion=False, **kwargs)
            writer.newline()

        writer.endtag("ttCollection")
        writer.newline()

        writer.close()

    def __getitem__(self, item):
        return self.fonts[item]

    def __setitem__(self, item, value):
        self.fonts[item] = value

    def __delitem__(self, item):
        return self.fonts[item]

    def __len__(self):
        return len(self.fonts)

    def __iter__(self):
        return iter(self.fonts)
