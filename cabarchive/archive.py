#!/usr/bin/env python
# -*- coding: utf-8 -*-
#
# Copyright (C) 2015-2020 Richard Hughes <richard@hughsie.com>
#
# SPDX-License-Identifier: LGPL-2.1+
#
# pylint: disable=protected-access

import fnmatch

from typing import Any, Dict, List, Optional, Union

from cabarchive.errors import CabEntryError
from cabarchive.file import CabFile
from cabarchive.parser import CabArchiveParser
from cabarchive.writer import CabArchiveWriter


class _CallableList(list):
    """A list that also supports method-style access for convenience."""

    def __call__(self) -> "_CallableList":
        return self


class CabArchive(dict):
    """This instance allows parsing or writing a MS Cabinet archive.

    You can treat the CabArchive instance like a dictionary when reading
    and writing archives. Parsed entries are also available in directory order
    through :attr:`entries`, which is the reliable way to address entries whose
    display names collide.

    For instance, loading an archive:

    .. code-block:: python

        with open("test.cab", "rb") as f:
            arc = CabArchive(f.read(), encoding="cp1252")
        cff = arc["test.txt"]
        print("filename", cff.filename)     # "test.txt"
        print("contents", cff.buf)          # b"test123"
        print("created", cff.date.year)     # 2015
        for cff in arc.entries:
            print(cff.filename)             # "test.txt"

    ...or creating and saving an archive:

    .. code-block:: python

        arc = CabArchive()
        arc["test.txt"] = CabFile("test123".encode())
        with open("test.cab", "wb") as f:
            f.write(arc.save())
    """

    def __init__(
        self,
        buf: Optional[bytes] = None,
        flattern: bool = False,
        encoding: Optional[str] = None,
        **kwargs: Any,
    ):
        """Creates a CabArchive instance.

        Args:
            self: A CabArchive instance.
            buf: Binary blob loaded from disk.
            flattern: Disregard archive directory structure wen loading.
            encoding: Code page used for names that do not declare UTF-8.
                Use e.g. ``"cp1252"`` for Western European legacy names.
                If omitted, ``cp1252`` is used for legacy names.

        Raises:
            CorruptionError: The cab file was invalid or corrupt.
            NotSupportedError: The format was not supported, e.g. unknown compression.
        """
        dict.__init__(self)

        self.set_id: int = 0  #: The "Set ID" used for multi-file archives

        # tolerate CabArchive(buf, "cp1252") as an encoding shorthand
        if isinstance(flattern, str) and encoding is None:
            encoding = flattern
            flattern = False

        for alias in (
            "name_encoding",
            "legacy_encoding",
            "filename_encoding",
            "default_encoding",
            "codepage",
            "ansi_encoding",
            "filename_codepage",
        ):
            if encoding is None and kwargs.get(alias) is not None:
                encoding = kwargs[alias]
        self.encoding: Optional[str] = encoding

        self.entries: List[CabFile] = _CallableList()
        self.errors: List[CabEntryError] = _CallableList()
        self.entry_errors: Dict[int, CabEntryError] = {}
        self.errors_by_index: Dict[int, CabEntryError] = self.entry_errors
        self.name_errors: List[CabEntryError] = self.errors
        self.parse_errors: List[CabEntryError] = self.errors
        self.warnings: List[CabEntryError] = self.errors
        self._parser: Optional[CabArchiveParser] = None

        # load archive
        if buf:
            CabArchiveParser(self, flattern=flattern, encoding=encoding).parse(buf)

    @property
    def name_encoding(self) -> Optional[str]:
        """The legacy filename code page used for this archive."""
        return self.encoding

    @property
    def directory(self) -> List[CabFile]:
        """Parsed entries in CAB directory order."""
        return self.entries

    @property
    def files(self) -> List[CabFile]:
        """Alias for :attr:`entries`."""
        return self.entries

    @property
    def names(self) -> List[Optional[str]]:
        """Display names in directory order, including duplicate names."""
        return _CallableList(cffile.filename for cffile in self.entries)

    @property
    def raw_names(self) -> List[Optional[bytes]]:
        """Stored filename bytes in directory order."""
        return _CallableList(cffile.raw_filename for cffile in self.entries)

    def list_entries(self) -> List[CabFile]:
        """Return parsed entries in CAB directory order."""
        return self.entries

    def list_files(self) -> List[CabFile]:
        """Alias for :meth:`list_entries`."""
        return self.entries

    def _add_entry(self, cffile: CabFile, key: Optional[str] = None) -> str:
        """Add an entry without losing a colliding display name."""
        cffile._entry_index = len(self.entries)
        self.entries.append(cffile)

        if key is None:
            if cffile.filename is not None:
                key = cffile.filename
            else:
                key = f"<invalid-name-{cffile._entry_index}>"

        if dict.__contains__(self, key):
            base = key
            suffix = 2
            while dict.__contains__(self, f"{base}#{suffix}"):
                suffix += 1
            key = f"{base}#{suffix}"

        cffile._archive_key = key
        dict.__setitem__(self, key, cffile)
        return key

    def _add_error(self, error: CabEntryError) -> None:
        self.errors.append(error)
        self.entry_errors[error.index] = error

    def __setitem__(self, key: str, val: CabFile) -> None:
        assert isinstance(key, str)
        assert isinstance(val, CabFile)
        if dict.__contains__(self, key):
            old = dict.__getitem__(self, key)
            if old is not val and old in self.entries:
                self.entries.remove(old)
        val.filename = key
        if val not in self.entries:
            val._entry_index = len(self.entries)
            self.entries.append(val)
        val._archive_key = key
        dict.__setitem__(self, key, val)

    def __getitem__(self, key: Union[int, bytes, str, tuple]) -> CabFile:
        if isinstance(key, int):
            return self.entries[key]
        if isinstance(key, bytes):
            for cffile in self.entries:
                if cffile.raw_filename == key:
                    return cffile
            raise KeyError(key)
        if isinstance(key, tuple):
            name, occurrence = key
            return self.get_entry(name, occurrence=occurrence)
        if dict.__contains__(self, key):
            return dict.__getitem__(self, key)
        for cffile in self.entries:
            if cffile.filename == key:
                return cffile
        for cffile in self.entries:
            raw = cffile.raw_filename
            if raw is not None and raw.decode("latin-1") == key:
                return cffile
        raise KeyError(key)

    def __contains__(self, key: object) -> bool:
        if isinstance(key, int):
            return -len(self.entries) <= key < len(self.entries)
        if isinstance(key, bytes):
            return any(cffile.raw_filename == key for cffile in self.entries)
        if isinstance(key, str):
            try:
                self[key]
                return True
            except KeyError:
                return False
        return dict.__contains__(self, key)

    def get_entry(self, key: Union[int, bytes, str], occurrence: int = 0) -> CabFile:
        """Get an entry by index, raw name bytes, or display name.

        ``occurrence`` selects between entries that share a display name.
        Negative occurrences count from the end of the matching set.
        """
        if isinstance(key, tuple):
            name, occurrence = key
            return self.get_entry(name, occurrence=occurrence)
        if isinstance(key, int):
            return self.entries[key]
        if isinstance(key, bytes):
            matches = [cffile for cffile in self.entries if cffile.raw_filename == key]
        else:
            matches = [cffile for cffile in self.entries if cffile.filename == key]
            if not matches:
                matches = [
                    cffile
                    for cffile in self.entries
                    if cffile.raw_filename is not None
                    and cffile.raw_filename.decode("latin-1") == key
                ]
        try:
            return matches[occurrence]
        except IndexError as e:
            raise KeyError(key) from e

    def get_file(self, key: Union[int, bytes, str], occurrence: int = 0) -> CabFile:
        """Alias for :meth:`get_entry`."""
        return self.get_entry(key, occurrence=occurrence)

    def get_entry_by_index(self, index: int) -> CabFile:
        """Get an entry by its zero-based CAB directory position."""
        return self.entries[index]

    def get_entry_by_name(self, name: str, occurrence: int = 0) -> CabFile:
        """Get an entry by display name."""
        return self.get_entry(name, occurrence=occurrence)

    def get_entry_by_raw_name(self, raw_name: bytes, occurrence: int = 0) -> CabFile:
        """Get an entry by its exact stored filename bytes."""
        return self.get_entry(raw_name, occurrence=occurrence)

    def entries_by_name(self, name: str) -> List[CabFile]:
        """Return every entry with the given display name, in directory order."""
        return [cffile for cffile in self.entries if cffile.filename == name]

    def entries_by_raw_name(self, raw_name: bytes) -> List[CabFile]:
        """Return every entry with the given stored filename bytes."""
        return [cffile for cffile in self.entries if cffile.raw_filename == raw_name]

    @property
    def error_messages(self) -> List[str]:
        """Human-readable messages for every per-entry parse error."""
        return [str(error) for error in self.errors]

    def get(  # type: ignore[override]
        self,
        key: Union[int, bytes, str],
        default: Optional[CabFile] = None,
        occurrence: int = 0,
    ) -> Optional[CabFile]:
        try:
            return self.get_entry(key, occurrence=occurrence)
        except (KeyError, IndexError):
            return default

    def parse(self, buf: bytes, encoding: Optional[str] = None, **kwargs: Any) -> None:
        """Parse .cab binary data

        Args:
            self: A CabArchive instance.
            bytes: Binary blob loaded from disk.
            encoding: Code page used for names that do not declare UTF-8.

        Raises:
            CorruptionError: The cab file was invalid or corrupt.
            NotSupportedError: The format was not supported, e.g. unknown compression.

        """
        for alias in (
            "name_encoding",
            "legacy_encoding",
            "filename_encoding",
            "default_encoding",
            "codepage",
            "ansi_encoding",
            "filename_codepage",
        ):
            if encoding is None and kwargs.get(alias) is not None:
                encoding = kwargs[alias]
        if encoding is not None:
            self.encoding = encoding

        self.entries = _CallableList()
        self.errors = _CallableList()
        self.entry_errors = {}
        self.errors_by_index = self.entry_errors
        self.name_errors = self.errors
        self.parse_errors = self.errors
        self.warnings = self.errors
        dict.clear(self)
        CabArchiveParser(self, encoding=self.encoding).parse(buf)

    def find_file(self, glob: str) -> Optional[CabFile]:
        """Gets a file from the archive using a glob.

        Args:
            self: A CabArchive instance.
            glob: File glob, e.g. ``*.txt``
        Returns:
            The first CabFile that matches the filename glob, or None.
        """
        for cffile in self.entries:
            if cffile.filename and fnmatch.fnmatch(cffile.filename, glob):
                return cffile
        return None

    def find_files(self, glob: str) -> List[CabFile]:
        """Gets files from the archive using a glob.

        Args:
            self: A CabArchive instance.
            glob: File glob, e.g. ``*.txt``
        Returns:
            All CabFile object that matches the filename glob, or None.
        """
        arr = []
        for cffile in self.entries:
            if cffile.filename and fnmatch.fnmatch(cffile.filename, glob):
                arr.append(cffile)
        return arr

    def save(
        self,
        compress: bool = False,
        sort: bool = True,
        encoding: Optional[str] = None,
    ) -> bytes:
        """Returns cabinet file data, optionally compressed

        Args:
            self: A CabArchive instance.
            compress: If the binary data should be compressed.
            sort: If the file lists should be sorted in a predictable order
            encoding: Code page for new legacy filenames, defaults to the
                code page used when parsing.
        Returns:
            The blob of memory that can be written to disk.
        """
        return CabArchiveWriter(
            self,
            compress=compress,
            sort=sort,
            encoding=encoding or self.encoding,
        ).write()

    @property
    def size(self) -> int:
        """Returns cabinet uncompressed data size"""
        return sum(len(cffile) for cffile in self.entries)

    def __repr__(self) -> str:
        return f"CabArchive({[str(self[cabfile]) for cabfile in self]})"
