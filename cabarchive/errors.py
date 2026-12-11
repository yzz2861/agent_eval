#!/usr/bin/env python
# -*- coding: utf-8 -*-
#
# Copyright (C) 2015-2020 Richard Hughes <richard@hughsie.com>
#
# SPDX-License-Identifier: LGPL-2.1+

from typing import Optional


class CorruptionError(Exception):
    pass


class NotSupportedError(Exception):
    pass


class CabEntryError(CorruptionError):
    """An error that can be attributed to one specific archive entry."""

    def __init__(
        self,
        index: int,
        raw_filename: bytes = b"",
        message: str = "",
        encoding: str = "",
        offset: Optional[int] = None,
    ) -> None:
        self.index = index
        self.entry_index = index
        self.raw_filename = raw_filename
        self.raw_name = raw_filename
        self.original_name = raw_filename
        self.message = message
        self.encoding = encoding
        self.offset = offset
        raw = raw_filename.hex() if raw_filename else ""
        detail = f"entry {index}"
        if offset is not None:
            detail += f" at 0x{offset:x}"
        if raw:
            detail += f" (raw filename {raw_filename!r}, hex 0x{raw})"
        if message:
            detail += f": {message}"
        self.args = (detail,)
        super().__init__(detail)

    def __str__(self) -> str:
        return self.args[0]


# Convenient aliases for callers that describe the problem by its symptom.
CabNameError = CabEntryError
NameDecodeError = CabEntryError
InvalidFilenameError = CabEntryError
