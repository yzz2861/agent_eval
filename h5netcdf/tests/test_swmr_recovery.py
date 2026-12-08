from __future__ import annotations

import json
import multiprocessing as mp
import os
import subprocess
import sys

import numpy as np
import pytest

h5py = pytest.importorskip("h5py")

import h5netcdf
from h5netcdf.swmr_recovery import (
    SCHEMA_VERSION,
    STATUS_ACTIVE,
    STATUS_STALE,
    ActiveSWMRWriterError,
    _atomic_json,
    _state_path,
    inspect_swmr,
    recover_archive,
    recover_swmr,
)

EIGHT_RAIN = list(range(100, 108))
SIXTY_FOUR_MIB = 64 * 1024 * 1024


def write_eight_item_archive(path, *, bulk_records=0):
    with h5netcdf.File(path, "w", libver="latest") as archive:
        if bulk_records:
            bulk = archive._h5file.create_dataset(
                "long_archive",
                shape=(bulk_records,),
                dtype=np.int32,
                chunks=(65536,),
            )
            bulk[:] = np.arange(bulk_records, dtype=np.int32)

        archive.dimensions["time"] = None
        time_variable = archive.create_variable(
            "time", ("time",), np.int32, chunks=(8,), fillvalue=-1
        )
        rain = archive.create_variable(
            "rain", ("time",), np.int32, chunks=(8,), fillvalue=-1
        )
        archive.resize_dimension("time", 8)
        time_variable[:] = np.arange(8, dtype=np.int32)
        rain[:] = np.asarray(EIGHT_RAIN, dtype=np.int32)
        archive._h5file.flush()
    return path


def fork_pair(target, path):
    context = mp.get_context("fork")
    ready = context.Event()
    release = context.Event()
    process = context.Process(
        target=target, args=(str(path), ready, release), daemon=True
    )
    process.start()
    if not ready.wait(15):
        process.join(5)
        raise AssertionError(f"worker did not become ready: exit={process.exitcode}")
    return process, ready, release


def raw_swmr_crash_worker(path, ready, release):
    with h5netcdf.File(path, "a", libver="latest") as writer:
        writer._h5file.swmr_mode = True
        writer.resize_dimension("time", 16)
        writer["time"][8:16] = np.arange(8, 16, dtype=np.int32)
        ready.set()
        release.wait(15)


def old_reader_window_worker(path, pipe):
    with h5netcdf.File(path, "r", swmr=True) as reader:
        pipe.send(("ready", reader["rain"][:8].tolist()))
        while True:
            command = pipe.recv()
            if command == "read":
                pipe.send(("values", reader["rain"][:8].tolist()))
            elif command == "stop":
                break


def managed_pending_batch_worker(path, ready, release):
    with recover_swmr(path) as writer:
        writer.begin_batch("batch-pending-001", {"time": 16, "rain": 16})
        writer.file.resize_dimension("time", 16)
        writer.file["time"][8:16] = np.arange(8, 16, dtype=np.int32)
        writer.file["rain"][8:12] = np.asarray([108, 109, 110, 111], dtype=np.int32)
        writer.flush()
        ready.set()
        release.wait(15)


def live_managed_writer_worker(path, ready, release):
    with recover_swmr(path) as writer:
        writer.begin_batch("live-batch", {"rain": 8})
        ready.set()
        release.wait(15)


def test_raw_stale_swmr_recovery_keeps_old_reader_window(tmp_path):
    path = write_eight_item_archive(tmp_path / "sampler.nc")

    process, _, release = fork_pair(raw_swmr_crash_worker, path)
    process.kill()
    process.join(10)
    assert process.exitcode == -9

    assert not process.is_alive()
    with pytest.raises(OSError, match=r"already open for write/SWMR"):
        with h5netcdf.File(path, "a") as blocked:
            blocked.dimensions["time"].size

    context = mp.get_context("fork")
    reader_parent, reader_child = context.Pipe(duplex=True)
    reader_process = context.Process(
        target=old_reader_window_worker,
        args=(str(path), reader_child),
        daemon=True,
    )
    reader_process.start()
    reader_child.close()
    assert reader_parent.recv() == ("ready", EIGHT_RAIN)

    report = inspect_swmr(path)
    assert report.status == STATUS_STALE
    assert report.recoverable is True
    assert report.verification_cycles == 1
    assert report.extra_bytes_read <= 512 * 1024

    reader_parent.send("read")
    assert reader_parent.recv() == ("values", EIGHT_RAIN)

    with recover_swmr(path) as recovered:
        assert recovered.report.verification_cycles == 1
        assert recovered.report.extra_bytes_read <= 512 * 1024

        recovered.file.resize_dimension("time", 16)
        recovered.file["time"][8:16] = np.arange(8, 16, dtype=np.int32)
        recovered.file["rain"][8:16] = np.asarray(range(108, 116), dtype=np.int32)
        recovered.publish_commit(
            "batch-recovered-001", {"time": 16, "rain": 16}, records=8
        )

    reader_parent.send("read")
    assert reader_parent.recv() == ("values", EIGHT_RAIN)
    reader_parent.send("stop")
    reader_process.join(10)
    assert reader_process.exitcode == 0
    reader_parent.close()

    with h5netcdf.File(path, "r") as reopened:
        assert reopened.dimensions["time"].size == 16
        assert reopened["time"][:].tolist() == list(range(16))
        assert reopened["rain"][:].tolist() == list(range(100, 116))


def test_64mib_archive_and_unfinished_batch_budget(tmp_path):
    path = write_eight_item_archive(
        tmp_path / "long-term.nc", bulk_records=SIXTY_FOUR_MIB // 4
    )
    assert path.stat().st_size >= SIXTY_FOUR_MIB

    assert path.stat().st_size <= SIXTY_FOUR_MIB + 2 * 1024 * 1024

    _atomic_json(
        _state_path(path),
        {
            "schema": SCHEMA_VERSION,
            "generation": 1,
            "status": "committed",
            "committed": {
                "batch_id": "batch-eight",
                "watermark": {"time": 8, "rain": 8, "long_archive": 16_777_216},
            },
            "pending": None,
        },
    )

    process, _, release = fork_pair(managed_pending_batch_worker, path)
    process.kill()
    process.join(10)
    assert process.exitcode == -9

    report = inspect_swmr(path)
    assert report.status == STATUS_STALE
    assert report.committed is not None
    assert report.committed["watermark"]["rain"] == 8
    assert report.pending is not None
    assert report.pending["batch_id"] == "batch-pending-001"
    assert report.extra_bytes_read <= 512 * 1024
    assert path.stat().st_size >= SIXTY_FOUR_MIB

    with recover_swmr(path) as writer:
        assert writer.report.committed["watermark"]["rain"] == 8
        assert writer.report.extra_bytes_read <= 512 * 1024
        writer.begin_batch("batch-recovered-64mib", {"time": 16, "rain": 16})
        writer.file["time"][8:16] = np.arange(8, 16, dtype=np.int32)
        writer.file["rain"][8:16] = np.asarray(range(108, 116), dtype=np.int32)
        writer.publish_commit(
            "batch-recovered-64mib",
            {"time": 16, "rain": 16, "long_archive": 16_777_216},
            records=8,
        )

    with h5netcdf.File(path, "r") as reopened:
        assert reopened["rain"][:].tolist() == list(range(100, 116))
    with h5py.File(path, "r") as archive:
        bulk = archive["long_archive"]
        assert bulk.shape == (16_777_216,)
        assert int(bulk[0]) == 0
        assert int(bulk[-1]) == 16_777_215


def test_live_writer_is_not_admitted_twice(tmp_path):
    path = write_eight_item_archive(tmp_path / "live.nc")
    process, _, release = fork_pair(live_managed_writer_worker, path)
    try:
        report = inspect_swmr(path)
        assert report.status == STATUS_ACTIVE
        assert report.recoverable is False
        assert report.reasons

        with pytest.raises(ActiveSWMRWriterError):
            recover_swmr(path)

        with pytest.raises(OSError, match=r"already open for write/SWMR"):
            with h5netcdf.File(path, "a"):
                pass
    finally:
        release.set()
        process.join(15)
        if process.is_alive():
            process.kill()
            process.join(10)

    assert process.exitcode == 0
    report = inspect_swmr(path)
    assert report.status == "healthy"

    with recover_swmr(path) as writer:
        writer.file.resize_dimension("time", 16)
        writer.file["time"][8:16] = np.arange(8, 16, dtype=np.int32)
        writer.file["rain"][8:16] = np.asarray(range(108, 116), dtype=np.int32)
        writer.publish_commit("after-live-exit", {"time": 16, "rain": 16}, records=8)

    with h5netcdf.File(path, "r") as reopened:
        assert reopened["rain"][:].tolist() == list(range(100, 116))


def test_live_raw_swmr_writer_is_detected_without_sidecar_lock(tmp_path):
    path = write_eight_item_archive(tmp_path / "raw-live.nc")
    process, _, release = fork_pair(raw_swmr_crash_worker, path)
    try:
        report = inspect_swmr(path)
        assert report.status == STATUS_ACTIVE
        assert report.holders

        with pytest.raises(ActiveSWMRWriterError):
            recover_archive(path)

        with pytest.raises(OSError, match=r"already open for write/SWMR"):
            with h5netcdf.File(path, "a"):
                pass
    finally:
        release.set()
        process.join(15)
        if process.is_alive():
            process.kill()
            process.join(10)

    assert process.exitcode == 0


def test_cli_recover_emits_machine_report(tmp_path):
    path = write_eight_item_archive(tmp_path / "cli.nc")
    process, _, release = fork_pair(raw_swmr_crash_worker, path)
    process.kill()
    process.join(10)

    environment = os.environ.copy()
    result = subprocess.run(
        [
            sys.executable,
            "-m",
            "h5netcdf.swmr_recovery",
            str(path),
            "--recover",
            "--json",
        ],
        capture_output=True,
        text=True,
        timeout=30,
        env=environment,
        cwd=str(tmp_path),
    )
    assert result.returncode == 0, result.stderr
    payload = json.loads(result.stdout)
    assert payload["ok"] is True
    assert payload["status"] == "recovered"
    assert payload["verification_cycles"] == 1
    assert payload["extra_bytes_read"] <= 512 * 1024
    assert payload["details"]["flag_clear"]["changed"] is True

    with h5netcdf.File(path, "a") as writer:
        assert writer.mode in {"r+", "a"}
