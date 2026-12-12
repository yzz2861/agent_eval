#!/usr/bin/env python3
# -*- coding: utf-8 -*-
#
# Scenario acceptance check for sequential concatenated-CAB delivery.
#
# Builds three independent CABs, each carrying one 4 MiB MSZIP member under
# the same member name, concatenates them into one pre-allocated buffer and
# cuts the final cabinet by exactly 127 bytes.  It then verifies that the
# first two archives are delivered as independent, hash-correct cabinets,
# that the truncation is reported against archive #3 with 127 missing bytes,
# and that Python's traced heap peak while delivering the first two archives
# and determining the tail state stays at or below 10 MiB.

from __future__ import annotations

import gc
import hashlib
import os
import random
import sys
import tracemalloc

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

from cabarchive import (
    CabArchive,
    CabFile,
    CabinetTruncatedError,
    iter_cabinets,
    receive_cabinets,
)

MEMBER_SIZE = 4 * 1024 * 1024
MISSING_BYTES = 127
MEMORY_LIMIT = 10 * 1024 * 1024
MEMBER_NAME = "shared-member.bin"
SEED = 20261212


def sha256(data: bytes | bytearray | memoryview) -> str:
    return hashlib.sha256(data).hexdigest()


def build_cabinet(payload: bytes, sequence: int) -> bytes:
    archive = CabArchive()
    cab_file = CabFile(payload)
    cab_file.date = None
    cab_file.time = None
    archive[MEMBER_NAME] = cab_file
    archive.set_id = 0x1300 + sequence
    return archive.save(compress=True)


def main() -> int:
    payloads = [
        random.Random(SEED + index).randbytes(MEMBER_SIZE) for index in range(3)
    ]
    expected_hashes = [sha256(payload) for payload in payloads]

    cabinets = [build_cabinet(payloads[index], index) for index in range(3)]
    for index, cabinet in enumerate(cabinets):
        print(
            f"cabinet {index + 1}: {len(cabinet)} bytes "
            f"({len(cabinet) / 1048576:.3f} MiB), "
            f"set_id={0x1300 + index}, member={MEMBER_NAME!r}, "
            f"payload_sha256={expected_hashes[index][:16]}"
        )

    # Independently open each complete CAB with the stock single-archive API.
    for index, cabinet in enumerate(cabinets[:2]):
        standalone = CabArchive(cabinet)
        standalone_data = standalone[MEMBER_NAME].buf
        assert (
            sha256(standalone_data) == expected_hashes[index]
        ), f"standalone cabinet {index + 1} mismatch"
    print("standalone verification of cabinets 1 and 2: OK")

    truncated_third = cabinets[2][:-MISSING_BYTES]
    input_buffer = bytearray(cabinets[0] + cabinets[1] + truncated_third)
    expected_buffer_size = (
        len(cabinets[0]) + len(cabinets[1]) + len(cabinets[2]) - MISSING_BYTES
    )
    assert len(input_buffer) == expected_buffer_size
    print(
        f"pre-allocated input buffer: {len(input_buffer)} bytes "
        f"({len(input_buffer) / 1048576:.3f} MiB), "
        f"cabinet 3 shortened by {MISSING_BYTES} bytes"
    )

    # The buffer and all fixture bytes exist before tracing starts; the
    # measured window is exactly delivery of the first two archives plus
    # determination of the truncated tail state.
    gc.collect()
    tracemalloc.start(25)
    try:
        report = receive_cabinets(input_buffer, source="three-cab-sequence.bin")
        current_bytes, peak_bytes = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()

    failures: list[str] = []

    if len(report.deliveries) != 2:
        failures.append(f"expected 2 complete deliveries, got {len(report.deliveries)}")
    if report.truncation is None:
        failures.append("expected a truncation report for cabinet 3")
    else:
        truncation = report.truncation
        print(
            "truncation report: "
            f"ordinal={truncation.ordinal} index={truncation.index} "
            f"offset={truncation.offset} declared={truncation.declared_size} "
            f"available={truncation.available_size} "
            f"missing={truncation.missing_bytes} stage={truncation.stage}"
        )
        if truncation.ordinal != 3 or truncation.index != 2:
            failures.append(
                f"truncation attributed to ordinal={truncation.ordinal} "
                f"index={truncation.index}, expected 3/2"
            )
        if truncation.missing_bytes != MISSING_BYTES:
            failures.append(
                f"missing bytes={truncation.missing_bytes}, "
                f"expected {MISSING_BYTES}"
            )
        if truncation.declared_size != len(cabinets[2]):
            failures.append("truncation declared size does not match cabinet 3")
        if truncation.offset != len(cabinets[0]) + len(cabinets[1]):
            failures.append("truncation offset does not point at cabinet 3")

    for index, delivery in enumerate(report.deliveries):
        names = delivery.names
        if names != [MEMBER_NAME]:
            failures.append(f"delivery {index + 1} names={names!r}")
        if delivery.identifier.ordinal != index + 1:
            failures.append(f"delivery {index + 1} ordinal mismatch")
        if delivery.identifier.set_id != 0x1300 + index:
            failures.append(f"delivery {index + 1} set_id not preserved")
        content = delivery.archive[MEMBER_NAME].buf
        actual_hash = sha256(content)
        print(
            f"delivered cabinet {delivery.ordinal}: {names} "
            f"content_type={type(content).__name__} "
            f"size={len(content)} sha256={actual_hash[:16]}"
        )
        if actual_hash != expected_hashes[index]:
            failures.append(f"delivered cabinet {index + 1} content hash mismatch")

    peak_mib = peak_bytes / 1048576
    current_mib = current_bytes / 1048576
    print(
        f"tracemalloc heap during delivery+tail check: "
        f"peak={peak_mib:.3f} MiB current={current_mib:.3f} MiB "
        f"limit={MEMORY_LIMIT / 1048576:.1f} MiB"
    )
    if peak_bytes > MEMORY_LIMIT:
        failures.append(f"Python heap peak {peak_bytes} bytes exceeds {MEMORY_LIMIT}")

    # Pull-iterator contract: the first two are yielded, then the structured
    # truncation error names archive #3.
    yielded: list[int] = []
    iterator_error: CabinetTruncatedError | None = None
    try:
        for delivery in iter_cabinets(input_buffer):
            yielded.append(delivery.ordinal)
            assert (
                sha256(delivery.archive[MEMBER_NAME].buf)
                == expected_hashes[delivery.index]
            )
    except CabinetTruncatedError as exc:
        iterator_error = exc
    if yielded != [1, 2]:
        failures.append(f"iterator yielded ordinals {yielded}, expected [1, 2]")
    if iterator_error is None:
        failures.append("iterator did not raise CabinetTruncatedError")
    elif iterator_error.ordinal != 3 or iterator_error.missing_bytes != MISSING_BYTES:
        failures.append(
            f"iterator truncation error ordinal={iterator_error.ordinal} "
            f"missing={iterator_error.missing_bytes}"
        )
    print(
        f"iterator mode: yielded {yielded}, then "
        f"{type(iterator_error).__name__ if iterator_error else None} "
        f"ordinal={iterator_error.ordinal if iterator_error else '-'} "
        f"missing={iterator_error.missing_bytes if iterator_error else '-'}"
    )

    if failures:
        print("\nSCENARIO CHECK FAILED:")
        for failure in failures:
            print(f"  - {failure}")
        return 1
    print("\nSCENARIO CHECK PASSED")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
