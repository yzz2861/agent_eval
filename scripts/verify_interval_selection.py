#!/usr/bin/env python3
"""
End-to-end verification for interval selection in ijson's object
construction entry point (ijson.items with the select argument).

The scenario comes from a review service ingesting millions of JSON records:
the review side only wants the first two elements of every array plus every
10000th element. The checks performed here are:

1. The same generated JSON is parsed by two ijson backends (the pure-Python
   python backend and the ctypes yajl2 backend; a bundled minimal
   yajl-ABI-compatible C parser is built automatically when no real libyajl
   is available, so the genuine ijson yajl2 backend code still runs).
2. IntervalSelection(head=2, step=10000) keeps exactly indices
   0, 1, 10000, 20000, ... per array instance; the number of objects that
   ijson actually constructs is measured and compared to the expected count.
3. Several arrays sharing the same prefix string (the rows arrays nested
   under repeated batches levels) are counted independently.
4. Skipped values are still fully syntax validated: a syntax error planted
   inside a non-selected element makes both backends raise ijson.JSONError,
   even when the selector rejects every element.
5. On an unknown-length chunked stream the document is consumed in a single
   pass (no double scan, no seeking).

Generated data and build artifacts live under the system temporary directory.
The script exits non-zero if any check fails.
"""

import argparse
import ctypes.util
import os
import platform
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "src"))


CHECKS = []


def check(name, condition, detail=""):
    CHECKS.append((name, bool(condition), detail))
    mark = "PASS" if condition else "FAIL"
    print(f"[CHECK {mark}] {name}" + (f" -- {detail}" if detail else ""))
    return bool(condition)


def find_system_yajl():
    env_dll = os.environ.get("YAJL_DLL")
    if env_dll and Path(env_dll).exists():
        return env_dll, "YAJL_DLL environment variable"
    candidates = [
        "/opt/homebrew/lib/libyajl.dylib",
        "/usr/local/lib/libyajl.dylib",
        "/usr/lib/libyajl.dylib",
        "/usr/lib/x86_64-linux-gnu/libyajl.so.2",
        "/usr/lib/x86_64-linux-gnu/libyajl.so",
        "/usr/lib64/libyajl.so.2",
        "/usr/lib64/libyajl.so",
    ]
    for candidate in candidates:
        if Path(candidate).exists():
            return candidate, "system library at " + candidate
    try:
        found = ctypes.util.find_library("yajl")
    except Exception:
        found = None
    if found:
        return found, "ctypes.util.find_library"
    return None, None


def build_yajl_shim(workdir):
    source = REPO_ROOT / "scripts" / "yajl_abi_shim.c"
    cc = os.environ.get("CC") or shutil.which("cc") or shutil.which("clang") or shutil.which("gcc")
    if not cc:
        raise RuntimeError("no C compiler (cc/clang/gcc) available to build the yajl ABI shim")
    if platform.system() == "Darwin":
        library = workdir / "libyajl_abi_shim.dylib"
        flags = ["-O2", "-Wall", "-Wextra", "-dynamiclib"]
    else:
        library = workdir / "libyajl_abi_shim.so"
        flags = ["-O2", "-Wall", "-Wextra", "-shared", "-fPIC"]
    command = [cc, *flags, "-o", str(library), str(source)]
    print("[setup] building yajl ABI shim:", " ".join(command))
    result = subprocess.run(command, capture_output=True, text=True)
    if result.returncode != 0:
        raise RuntimeError("shim build failed:\n" + result.stderr)
    return library


def prepare_yajl_dll(workdir):
    """Return (dll_path, provenance) and set YAJL_DLL before importing ijson."""
    dll, provenance = find_system_yajl()
    if dll:
        return dll, "real yajl (" + provenance + ")"
    shim = build_yajl_shim(workdir)
    os.environ["YAJL_DLL"] = str(shim)
    return str(shim), "bundled yajl ABI shim (no system libyajl; real ijson yajl2 ctypes backend)"


def selected_indices(length, head, step):
    return [i for i in range(length) if i < head or i % step == 0]


def write_normal_document(path, record_count, batch_count, batch_rows):
    """Write the deterministic review document in a single streaming pass."""
    with open(path, "wb") as out:
        out.write(b'{"service":"backtracking-review","selection":{"head":2,"step":10000},')
        out.write(b'"records":[')
        for index in range(record_count):
            if index:
                out.write(b",")
            out.write(('{"id":%d,"seq":%d}' % (index, index)).encode("ascii"))
        out.write(b'],"batches":[')
        for batch in range(batch_count):
            if batch:
                out.write(b",")
            out.write(('{"batch":%d,"rows":[' % batch).encode("ascii"))
            for row in range(batch_rows):
                if row:
                    out.write(b",")
                key = batch * batch_rows + row
                out.write(('{"batch":%d,"idx":%d,"key":%d}' % (batch, row, key)).encode("ascii"))
            out.write(b"]}")
        out.write(b'],"tail":{"ok":true}}\n')


def write_broken_document(path, record_count, bad_index):
    """Same records shape, but a syntax error is planted at bad_index."""
    with open(path, "wb") as out:
        out.write(b'{"records":[')
        for index in range(record_count):
            if index:
                out.write(b",")
            if index == bad_index:
                # Missing value after the key: invalid JSON, and this index
                # is not selected by IntervalSelection(head=2, step=10000).
                out.write(('{"id":%d,"broken":}' % index).encode("ascii"))
            else:
                out.write(('{"id":%d}' % index).encode("ascii"))
        out.write(b"]}\n")


class CountingReader:
    """Binary file wrapper counting bytes/read calls and refusing seeks."""

    def __init__(self, path):
        self._file = open(path, "rb")
        self.bytes_read = 0
        self.read_calls = 0

    def read(self, size=-1):
        data = self._file.read(size)
        self.read_calls += 1
        self.bytes_read += len(data)
        return data

    def close(self):
        self._file.close()


def chunked_bytes(path, chunk_size):
    with open(path, "rb") as source:
        while True:
            chunk = source.read(chunk_size)
            if not chunk:
                break
            yield chunk


def run_items(backend, source, prefix, selector):
    started = time.perf_counter()
    objects = list(backend.items(source, prefix, select=selector))
    elapsed = time.perf_counter() - started
    return objects, elapsed


def mb_per_second(num_bytes, elapsed):
    return (num_bytes / (1024 * 1024)) / elapsed if elapsed > 0 else float("inf")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--records", type=int, default=1_000_000,
                        help="number of rows in the top-level records array")
    parser.add_argument("--batches", type=int, default=5,
                        help="number of repeated batch objects each holding a rows array")
    parser.add_argument("--batch-rows", type=int, default=20_000,
                        help="number of rows in each batch rows array")
    parser.add_argument("--head", type=int, default=2)
    parser.add_argument("--step", type=int, default=10_000)
    parser.add_argument("--broken-records", type=int, default=25_000)
    parser.add_argument("--bad-index", type=int, default=12_345)
    parser.add_argument("--chunk-size", type=int, default=8192)
    args = parser.parse_args()

    if not (0 <= args.bad_index < args.broken_records):
        parser.error("--bad-index must be within [0, --broken-records)")
    broken_selected = selected_indices(args.broken_records, args.head, args.step)
    if args.bad_index in broken_selected:
        parser.error("--bad-index must point at a NON-selected element; "
                     f"index {args.bad_index} is selected by the policy")

    workdir = Path(tempfile.mkdtemp(prefix="ijson-selection-"))
    print("=" * 78)
    print("ijson interval-selection end-to-end verification")
    print("python:", sys.version.split()[0], "| platform:", platform.platform())
    print("workdir:", workdir)

    yajl_dll, yajl_provenance = prepare_yajl_dll(workdir)
    print("second backend yajl2 provided by:", yajl_provenance)

    import ijson
    print("ijson:", ijson.__version__, "from", Path(ijson.__file__).resolve())
    print("default ijson backend:", ijson.backend_name)

    normal_path = workdir / "normal.json"
    broken_path = workdir / "broken.json"

    print("-" * 78)
    print(f"Generating normal document: records={args.records}, "
          f"batches={args.batches} x batch_rows={args.batch_rows} ...")
    gen_started = time.perf_counter()
    write_normal_document(normal_path, args.records, args.batches, args.batch_rows)
    normal_size = normal_path.stat().st_size
    print(f"normal.json: {normal_size / 1024 / 1024:.2f} MiB written in "
          f"{time.perf_counter() - gen_started:.1f}s")

    print(f"Generating broken document: records={args.broken_records}, "
          f"syntax error at skipped index {args.bad_index} ...")
    write_broken_document(broken_path, args.broken_records, args.bad_index)
    broken_size = broken_path.stat().st_size
    print(f"broken.json: {broken_size / 1024 / 1024:.2f} MiB")

    selector = ijson.IntervalSelection(head=args.head, step=args.step)

    def rows_only_selector(array_prefix, index):
        # The uniform policy above applies to every array. For the repeated
        # batches[*].rows structure we additionally scope the sampling to the
        # arrays that actually hold review rows (prefix ending in .rows);
        # wrapper arrays such as batches pass every element through, so each
        # repeated rows array keeps its own counter.
        if array_prefix == "rows" or array_prefix.endswith(".rows"):
            return selector(array_prefix, index)
        return True

    expected_record_indices = selected_indices(args.records, args.head, args.step)
    expected_batch_indices = selected_indices(args.batch_rows, args.head, args.step)
    expected_record_count = len(expected_record_indices)
    expected_batch_total = args.batches * len(expected_batch_indices)
    print("-" * 78)
    print(f"Policy: first {args.head} elements + indices i with i % {args.step} == 0 "
          f"(zero-based).")
    print(f"Expected constructed record objects: {expected_record_count} "
          f"(indices {expected_record_indices[:5]} ... {expected_record_indices[-3:]})")
    print(f"Expected batch-row objects: {expected_batch_total} "
          f"({len(expected_batch_indices)} per each of {args.batches} arrays; "
          f"local indices {expected_batch_indices})")
    if args.bad_index in expected_record_indices:
        print("WARNING: bad index is selected; choose a skipped index for the corruption test")

    backends = []
    backends.append(("python", ijson.get_backend("python")))
    try:
        backends.append(("yajl2", ijson.get_backend("yajl2")))
    except Exception as exc:
        print("[setup] yajl2 backend unavailable:", type(exc).__name__, exc)
    try:
        backends.append(("yajl2_c", ijson.get_backend("yajl2_c")))
    except Exception:
        pass

    check("at least two ijson backends are run", len(backends) >= 2,
          "backends=" + ",".join(name for name, _ in backends))

    results_by_backend = {}
    for backend_name, backend in backends:
        print("-" * 78)
        print(f"Backend: {backend_name} ({getattr(backend, 'backend_name', backend_name)})")
        backend_results = {}

        reader = CountingReader(normal_path)
        try:
            records, record_dt = run_items(
                backend, reader, "records.item", selector)
        finally:
            reader.close()
        record_ids = [row["id"] for row in records]
        print(f"  records.item: constructed {len(records)} objects in {record_dt:.2f}s "
              f"({mb_per_second(reader.bytes_read, record_dt):.2f} MiB/s, "
              f"{reader.read_calls} reads, {reader.bytes_read} bytes)")
        check(f"{backend_name}: record object count matches policy",
              len(records) == expected_record_count,
              f"actual={len(records)} expected={expected_record_count}")
        check(f"{backend_name}: selected record indices are exact",
              record_ids == expected_record_indices,
              f"first={record_ids[:5]} last={record_ids[-3:]}")
        check(f"{backend_name}: stream read exactly once to EOF",
              reader.bytes_read == normal_size,
              f"read={reader.bytes_read} file={normal_size}")
        backend_results["record_ids"] = record_ids
        backend_results["record_count"] = len(records)

        with open(normal_path, "rb") as stream:
            batch_rows, batch_dt = run_items(
                backend, stream, "batches.item.rows.item", rows_only_selector)
        batch_keys = [row["key"] for row in batch_rows]
        per_batch = {}
        for row in batch_rows:
            per_batch.setdefault(row["batch"], []).append(row["idx"])
        expected_flat_keys = [b * args.batch_rows + j
                              for b in range(args.batches)
                              for j in expected_batch_indices]
        print(f"  batches.item.rows.item: constructed {len(batch_rows)} objects "
              f"in {batch_dt:.2f}s ({mb_per_second(normal_size, batch_dt):.2f} MiB/s)")
        for batch in range(args.batches):
            print(f"    batch {batch}: selected local indices {per_batch.get(batch)}")
        check(f"{backend_name}: repeated-prefix arrays counted independently",
              len(batch_rows) == expected_batch_total and
              all(per_batch.get(b) == expected_batch_indices for b in range(args.batches)),
              f"total={len(batch_rows)} expected={expected_batch_total}")
        check(f"{backend_name}: repeated-prefix selected keys are exact",
              batch_keys == expected_flat_keys,
              f"first={batch_keys[:6]}")
        backend_results["batch_keys"] = batch_keys
        backend_results["batch_count"] = len(batch_rows)
        results_by_backend[backend_name] = backend_results

        chunk_reader = ijson.from_iter(chunked_bytes(normal_path, args.chunk_size))
        chunked_records, chunk_dt = run_items(
            backend, chunk_reader, "records.item", selector)
        chunked_ids = [row["id"] for row in chunked_records]
        print(f"  unknown-length chunked stream ({args.chunk_size}B chunks): "
              f"{len(chunked_records)} objects in {chunk_dt:.2f}s")
        check(f"{backend_name}: unknown-length chunked stream yields same selection",
              chunked_ids == expected_record_indices,
              f"count={len(chunked_records)}")

    if len(results_by_backend) >= 2:
        names = list(results_by_backend)
        base = results_by_backend[names[0]]
        for name in names[1:]:
            other = results_by_backend[name]
            check(f"cross-backend record selection identical ({names[0]} vs {name})",
                  other["record_ids"] == base["record_ids"])
            check(f"cross-backend batch selection identical ({names[0]} vs {name})",
                  other["batch_keys"] == base["batch_keys"])

    print("-" * 78)
    print(f"Corruption phase: syntax error inside a NON-selected element "
          f"(index {args.bad_index}) ...")
    corruption_ok = True
    for backend_name, backend in backends:
        for label, selector_to_use in (
            ("policy skips the bad element", selector),
            ("selector rejects every element", lambda prefix, index: False),
        ):
            try:
                with open(broken_path, "rb") as stream:
                    list(backend.items(stream, "records.item", select=selector_to_use))
            except ijson.JSONError as exc:
                print(f"  [{backend_name}] {label}: raised {type(exc).__name__}: "
                      f"{str(exc)[:160]}")
                check(f"{backend_name}: syntax error in skipped element is reported "
                      f"({label})", True)
            except Exception as exc:
                corruption_ok = False
                print(f"  [{backend_name}] {label}: UNEXPECTED {type(exc).__name__}: {exc}")
                check(f"{backend_name}: syntax error in skipped element is reported "
                      f"({label})", False, f"unexpected {type(exc).__name__}")
            else:
                corruption_ok = False
                check(f"{backend_name}: syntax error in skipped element is reported "
                      f"({label})", False, "no exception raised")

    print("=" * 78)
    passed = sum(1 for _, ok, _ in CHECKS if ok)
    failed = len(CHECKS) - passed
    print(f"SUMMARY: {passed} checks passed, {failed} failed")
    print("Normal-input constructed object counts per backend: "
          + ", ".join(f"{name}={results['record_count']} records + "
                      f"{results['batch_count']} batch-rows"
                      for name, results in results_by_backend.items()))
    print(f"Artifacts retained under: {workdir}")
    if failed:
        print("VERIFICATION FAILED")
        return 1
    print("VERIFICATION PASSED")
    return 0 if corruption_ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
