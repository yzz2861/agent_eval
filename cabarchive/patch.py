#!/usr/bin/env python
# -*- coding: utf-8 -*-

"""Atomic CAB patch overlays and stable point-in-time member views."""

from __future__ import annotations

import os
import threading
from collections.abc import Iterator, Mapping
from typing import Optional, Union

from cabarchive.archive import CabArchive
from cabarchive.file import CabFile
from cabarchive.parser import CabArchiveParser


class CabView(Mapping[str, CabFile]):
    """An immutable snapshot of the members visible at one generation."""

    def __init__(
        self,
        entries: Optional[Mapping[str, CabFile]] = None,
        *,
        generation: int = 0,
    ) -> None:
        self._entries: dict[str, CabFile] = dict(entries or {})
        self.generation: int = generation

    def __getitem__(self, key: str) -> CabFile:
        return self._entries[key]

    def __iter__(self) -> Iterator[str]:
        return iter(self._entries)

    def __len__(self) -> int:
        return len(self._entries)

    def get_file(self, name: str) -> CabFile:
        return self._entries[name]

    def read(self, name: str) -> bytes:
        buf = self._entries[name].buf
        return b"" if buf is None else bytes(buf)

    def names(self) -> tuple[str, ...]:
        return tuple(self._entries)

    def __repr__(self) -> str:
        return f"CabView(generation={self.generation}, members={len(self)})"


class CabPatchCache:
    """Apply a CAB patch as one atomic overlay over a warmed member library.

    Base members are retained as existing ``CabFile`` objects.  A failed
    patch never replaces the current view, and a ``CabView`` returned by an
    earlier publication keeps its own member references.
    """

    def __init__(
        self,
        base: Optional[Union[CabArchive, Mapping[str, CabFile]]] = None,
    ) -> None:
        self._lock = threading.RLock()
        self._view = CabView(base, generation=0)

    @property
    def view(self) -> CabView:
        with self._lock:
            return self._view

    @property
    def current(self) -> CabView:
        return self.view

    def snapshot(self) -> CabView:
        return self.view

    def apply(self, patch: Union[bytes, bytearray, memoryview, CabArchive]) -> CabView:
        if isinstance(patch, CabArchive):
            patch_archive = patch
        elif isinstance(patch, (bytes, bytearray, memoryview)):
            patch_archive = CabArchive()
            parser = CabArchiveParser(patch_archive)
            parser.parse(bytes(patch))
        else:
            raise TypeError("patch must be CAB bytes or a CabArchive")

        with self._lock:
            merged = dict(self._view)
            for filename, cabfile in patch_archive.items():
                merged[filename] = cabfile
            self._view = CabView(merged, generation=self._view.generation + 1)
            return self._view

    apply_patch = apply

    def apply_file(self, path: Union[str, os.PathLike[str]]) -> CabView:
        with open(path, "rb") as stream:
            return self.apply(stream.read())
