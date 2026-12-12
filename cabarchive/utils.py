#!/usr/bin/env python
# -*- coding: utf-8 -*-
#
# Copyright (C) 2015-2020 Richard Hughes <richard@hughsie.com>
#
# SPDX-License-Identifier: LGPL-2.1+
#
# pylint: disable=protected-access,too-few-public-methods

from typing import List, Union

FMT_CFHEADER = "<4sxxxxIxxxxIxxxxBBHHHHH"
FMT_CFHEADER_RESERVE = "<HBB"
FMT_CFFOLDER = "<IHH"
FMT_CFFILE = "<IIHHHH"
FMT_CFDATA = "<IHH"


def _chunkify(arr: bytes, size: int) -> List[memoryview]:
    """Split up a bytestream into chunks"""
    arrs = []
    arr_mv = memoryview(arr)
    for i in range(0, len(arr), size):
        arrs.append(arr_mv[i : i + size])
    return arrs


def _xor_little_endian_words(buf: Union[bytes, memoryview]) -> int:
    """XOR all 32-bit little-endian words in a length-multiple-of-4 buffer."""
    value = int.from_bytes(buf, "little")
    length = len(buf)

    # Fold adjacent word lanes with big-integer XOR operations.  Splits are
    # always rounded down to a 4-byte boundary so 32-bit lane alignment is
    # preserved; the work runs in C and avoids one Python integer per word.
    while length > 4:
        split = (length // 2 // 4) * 4
        if split == 0:
            break
        shift = split * 8
        value = (value & ((1 << shift) - 1)) ^ (value >> shift)
        length -= split
    return value & 0xFFFFFFFF


def _checksum_compute(buf: Union[bytes, memoryview], seed: int = 0) -> int:
    """Compute the MS cabinet checksum."""
    complete_bytes = (len(buf) // 4) * 4
    csum: int = seed
    if complete_bytes:
        csum ^= _xor_little_endian_words(buf[:complete_bytes])

    # tail: 1–3 bytes (spec quirk)
    tail = complete_bytes
    left = len(buf) - tail
    if left == 3:
        csum ^= (buf[tail] << 16) | (buf[tail + 1] << 8) | buf[tail + 2]
    elif left == 2:
        csum ^= (buf[tail] << 8) | buf[tail + 1]
    elif left == 1:
        csum ^= buf[tail]
    return csum & 0xFFFFFFFF
