#!/usr/bin/env python
# -*- coding: utf-8 -*-
#
# Copyright (C) 2015-2020 Richard Hughes <richard@hughsie.com>
#
# SPDX-License-Identifier: LGPL-2.1+

from cabarchive.file import CabFile
from cabarchive.archive import CabArchive
from cabarchive.errors import CorruptionError, NotSupportedError
from cabarchive.stream import (
    CabinetDelivery,
    CabinetIdentifier,
    CabinetParseError,
    CabinetSequenceReader,
    CabinetSequenceReport,
    CabinetSignatureError,
    CabinetTruncatedError,
    CabinetTruncation,
    SequentialCabError,
    iter_cabinets,
    iter_concatenated_cabinets,
    parse_cabinet_sequence,
    parse_concatenated_cabinets,
    read_cabinet_sequence,
    receive_cabinets,
)

__all__ = [
    "CabFile",
    "CabArchive",
    "CorruptionError",
    "NotSupportedError",
    "SequentialCabError",
    "CabinetSignatureError",
    "CabinetTruncatedError",
    "CabinetParseError",
    "CabinetIdentifier",
    "CabinetDelivery",
    "CabinetTruncation",
    "CabinetSequenceReport",
    "CabinetSequenceReader",
    "iter_cabinets",
    "iter_concatenated_cabinets",
    "receive_cabinets",
    "parse_cabinet_sequence",
    "parse_concatenated_cabinets",
    "read_cabinet_sequence",
]
