#!/usr/bin/env python
# -*- coding: utf-8 -*-
#
# Copyright (C) 2015-2020 Richard Hughes <richard@hughsie.com>
#
# SPDX-License-Identifier: LGPL-2.1+

import datetime

from typing import Callable, Optional


def _is_ascii(text: str) -> bool:
    """Check if a string is ASCII only"""
    if not text:
        return False
    return all(ord(c) < 128 for c in text)


class CabFile:
    """An object representing a file in a Cab archive

    Any number of CabFile instances can be stored in a CabArchive.
    A new instance can be created with just the data bytes or with an additional
    ``mtime``. If the modification time is not set then the current date and time
    is used, which may be unhelpful if you require a reproducable builds.

    .. code-block:: python

        cff = CabFile(b"test123")

    """

    def __init__(
        self,
        buf: Optional[bytes] = None,
        filename: Optional[str] = None,
        mtime: Optional[datetime.datetime] = None,
    ):
        self._buf: Optional[bytes] = buf
        self._size: Optional[int] = None if buf is None else len(buf)
        self._loader: Optional[Callable[["CabFile"], bytes]] = None

        self._filename: Optional[str] = None  #: decoded/display filename
        self._raw_filename: Optional[bytes] = None  #: bytes exactly as stored
        self._filename_encoding: Optional[str] = None
        self._name_source: Optional[str] = None
        self._name_error: Optional[str] = None
        self._name_exception = None
        self._filename_dirty: bool = False

        self._entry_index: Optional[int] = None
        self._folder_index: Optional[int] = None
        self._offset: Optional[int] = None

        self.is_name_utf8: bool = False
        self.date: Optional[datetime.date]  #: date the file was created
        self.time: Optional[datetime.time]  #: time the file was created
        if mtime:
            self.date = mtime.date()
            self.time = mtime.time()
        else:
            self.date = datetime.date.today()
            self.time = datetime.datetime.now().time()
        self.is_readonly = False  #: set if file is read-only
        self.is_hidden = False  #: set if file is hidden
        self.is_system = False  #: set if file is a system file
        self.is_arch = False  #: set if file modified since last backup
        self.is_exec = False  #: set if file is executable

        if filename is not None:
            self.filename = filename

    def __len__(self) -> int:
        if self._size is not None:
            return self._size
        if not self._buf:
            return 0
        return len(self._buf)

    @property
    def buf(self) -> Optional[bytes]:
        """The file contents, loaded lazily for files parsed from an archive."""
        if self._buf is None and self._loader is not None:
            self._buf = self._loader(self)
            self._size = len(self._buf)
        return self._buf

    @buf.setter
    def buf(self, buf: Optional[bytes]) -> None:
        self._buf = buf
        self._size = None if buf is None else len(buf)

    @property
    def filename(self) -> Optional[str]:
        """The confirmed display name, or None if the stored name is corrupt."""
        return self._filename

    @filename.setter
    def filename(self, filename: Optional[str]) -> None:
        if filename:
            self.is_name_utf8 = not _is_ascii(filename)
        else:
            self.is_name_utf8 = False
        self._filename = filename
        self._raw_filename = None
        self._filename_encoding = "utf-8" if self.is_name_utf8 else "cp1252"
        self._name_source = "unicode" if self.is_name_utf8 else "legacy"
        self._name_error = None
        self._name_exception = None
        self._filename_dirty = True

    @property
    def display_name(self) -> Optional[str]:
        """Alias for :attr:`filename`."""
        return self._filename

    @property
    def name(self) -> Optional[str]:
        """Alias for :attr:`filename`."""
        return self._filename

    @property
    def raw_filename(self) -> Optional[bytes]:
        """The filename bytes exactly as stored in the CAB directory."""
        return self._raw_filename

    @raw_filename.setter
    def raw_filename(self, raw_filename: Optional[bytes]) -> None:
        self._raw_filename = raw_filename

    @property
    def original_name(self) -> Optional[bytes]:
        """Alias for :attr:`raw_filename`."""
        return self._raw_filename

    @property
    def raw_name(self) -> Optional[bytes]:
        """Alias for :attr:`raw_filename`."""
        return self._raw_filename

    @property
    def filename_raw(self) -> Optional[bytes]:
        """Alias for :attr:`raw_filename`."""
        return self._raw_filename

    @property
    def original_filename(self) -> Optional[bytes]:
        """Alias for :attr:`raw_filename`."""
        return self._raw_filename

    @property
    def name_bytes(self) -> Optional[bytes]:
        """Alias for :attr:`raw_filename`."""
        return self._raw_filename

    @property
    def filename_fallback(self) -> Optional[str]:
        """Lossless Latin-1 view of an unconfirmed raw name, if present."""
        if self._raw_filename is None:
            return None
        return self._raw_filename.decode("latin-1")

    @property
    def suggested_filename(self) -> Optional[str]:
        """Alias for :attr:`filename_fallback`."""
        return self.filename_fallback

    @property
    def filename_encoding(self) -> Optional[str]:
        """Codec used to confirm the display name, or None if it is corrupt."""
        return self._filename_encoding

    @property
    def name_encoding(self) -> Optional[str]:
        """Alias for :attr:`filename_encoding`."""
        return self._filename_encoding

    @property
    def encoding(self) -> Optional[str]:
        """Alias for :attr:`filename_encoding`."""
        return self._filename_encoding

    @property
    def name_source(self) -> Optional[str]:
        """One of ``unicode``, ``legacy`` or ``corrupt`` for parsed entries."""
        return self._name_source

    @property
    def filename_source(self) -> Optional[str]:
        """Alias for :attr:`name_source`."""
        return self._name_source

    @property
    def name_kind(self) -> Optional[str]:
        """Alias for :attr:`name_source`."""
        return self._name_source

    @property
    def filename_status(self) -> Optional[str]:
        """Alias for :attr:`name_source`."""
        return self._name_source

    @property
    def name_error(self) -> Optional[str]:
        """A human-readable reason why the display name could not be confirmed."""
        return self._name_error

    @property
    def filename_error(self) -> Optional[str]:
        """Alias for :attr:`name_error`."""
        return self._name_error

    @property
    def error(self) -> Optional[str]:
        """Alias for :attr:`name_error`."""
        return self._name_error

    @property
    def parse_error(self) -> Optional[str]:
        """Alias for :attr:`name_error`."""
        return self._name_error

    @property
    def name_exception(self):
        """The structured per-entry error for an unconfirmed name, if any."""
        return self._name_exception

    @property
    def exception(self):
        """Alias for :attr:`name_exception`."""
        return self._name_exception

    @property
    def is_name_unicode(self) -> bool:
        """True if the entry declared a UTF-8 filename (attribute bit 0x80)."""
        return self._name_source == "unicode"

    @property
    def is_name_legacy(self) -> bool:
        """True if the entry name was confirmed with a legacy code page."""
        return self._name_source == "legacy"

    @property
    def is_name_corrupt(self) -> bool:
        """True if no display name could be confirmed for this entry."""
        return self._name_source == "corrupt"

    @property
    def name_corrupt(self) -> bool:
        """Alias for :attr:`is_name_corrupt`."""
        return self.is_name_corrupt

    @property
    def name_legacy(self) -> bool:
        """Alias for :attr:`is_name_legacy`."""
        return self.is_name_legacy

    @property
    def name_unicode(self) -> bool:
        """Alias for :attr:`is_name_unicode`."""
        return self.is_name_unicode

    @property
    def is_unicode(self) -> bool:
        """Alias for :attr:`is_name_unicode`."""
        return self.is_name_unicode

    @property
    def is_legacy(self) -> bool:
        """Alias for :attr:`is_name_legacy`."""
        return self.is_name_legacy

    @property
    def is_corrupt(self) -> bool:
        """Alias for :attr:`is_name_corrupt`."""
        return self.is_name_corrupt

    @property
    def name_declared_unicode(self) -> bool:
        """True for a name confirmed through the declared UTF-8 bit."""
        return self.is_name_unicode

    @property
    def name_caller_encoding(self) -> bool:
        """True for a name confirmed through the caller's legacy code page."""
        return self.is_name_legacy

    @property
    def name_invalid(self) -> bool:
        """Alias for :attr:`is_name_corrupt`."""
        return self.is_name_corrupt

    @property
    def name_status(self) -> Optional[str]:
        """Alias for :attr:`name_source`."""
        return self._name_source

    @property
    def contents(self) -> Optional[bytes]:
        """Alias for :attr:`buf`."""
        return self.buf

    @property
    def declared_unicode(self) -> bool:
        """True if the CAB directory declares this name as UTF-8."""
        return self.is_name_utf8

    @property
    def unicode_declared(self) -> bool:
        """Alias for :attr:`declared_unicode`."""
        return self.is_name_utf8

    @property
    def filename_confirmed(self) -> bool:
        """True if :attr:`filename` is backed by a decodable raw name."""
        return self._filename is not None and self._name_source != "corrupt"

    @property
    def entry_index(self) -> Optional[int]:
        """Zero-based position of this entry in the CAB directory."""
        return self._entry_index

    @property
    def index(self) -> Optional[int]:
        """Alias for :attr:`entry_index`."""
        return self._entry_index

    @property
    def archive_key(self) -> Optional[str]:
        """The unique key used for this entry in the archive mapping."""
        return getattr(self, "_archive_key", None)

    @property
    def folder_index(self) -> Optional[int]:
        """Zero-based CFFOLDER index used by this entry."""
        return self._folder_index

    @property
    def offset(self) -> Optional[int]:
        """Uncompressed offset inside the folder."""
        return self._offset

    def _set_parsed_name(
        self,
        filename: Optional[str],
        raw_filename: bytes,
        encoding: Optional[str],
        source: str,
        error: Optional[str] = None,
    ) -> None:
        self._filename = filename
        self._raw_filename = raw_filename
        self._filename_encoding = encoding
        self._name_source = source
        self._name_error = error
        self._name_exception = None
        self._filename_dirty = False

    @property
    def _filename_win32(self) -> Optional[str]:
        if not self._filename:
            return None
        return self._filename.replace("/", "\\")

    def _filename_bytes(self, archive_encoding: Optional[str] = None) -> Optional[bytes]:
        """Return the bytes to store for the directory name."""
        if self._raw_filename is not None and not self._filename_dirty:
            return self._raw_filename
        if not self._filename:
            return self._raw_filename
        filename = self._filename.replace("/", "\\")
        if self.is_name_utf8:
            return filename.encode("utf-8")
        encoding = self._filename_encoding or archive_encoding or "cp1252"
        try:
            return filename.encode(encoding)
        except (LookupError, UnicodeEncodeError):
            return filename.encode(encoding, errors="replace")

    def _attr_encode(self) -> int:
        """Get attributes on the file"""
        attr = 0x00
        if self.is_readonly:
            attr += 0x01
        if self.is_hidden:
            attr += 0x02
        if self.is_system:
            attr += 0x04
        if self.is_arch:
            attr += 0x20
        if self.is_exec:
            attr += 0x40
        if self.is_name_utf8:
            attr += 0x80
        return attr

    def _attr_decode(self, attr: int) -> None:
        """Set attributes on the file"""
        self.is_readonly = bool(attr & 0x01)
        self.is_hidden = bool(attr & 0x02)
        self.is_system = bool(attr & 0x04)
        self.is_arch = bool(attr & 0x20)
        self.is_exec = bool(attr & 0x40)
        self.is_name_utf8 = bool(attr & 0x80)

    def _date_decode(self, val: int) -> None:
        """Decode the MSCAB 32-bit date format"""
        try:
            self.date = datetime.date(
                1980 + ((val & 0xFE00) >> 9), (val & 0x01E0) >> 5, val & 0x001F
            )
        except ValueError as _:
            self.date = None

    def _time_decode(self, val: int) -> None:
        """Decode the MSCAB 32-bit time format"""
        try:
            self.time = datetime.time(
                (val & 0xF800) >> 11, (val & 0x07E0) >> 5, (val & 0x001F) * 2
            )
        except ValueError as _:
            self.time = None

    def _date_encode(self) -> int:
        """Encode the MSCAB 32-bit date format"""
        if not self.date or self.date.year < 1980:
            return 0
        return ((self.date.year - 1980) << 9) + (self.date.month << 5) + self.date.day

    def _time_encode(self) -> int:
        """Encode the MSCAB 32-bit time format"""
        if not self.time:
            return 0
        return (
            (self.time.hour << 11) + (self.time.minute << 5) + int(self.time.second / 2)
        )

    def __repr__(self) -> str:
        return f"CabFile({self.filename}:{len(self):x})"
