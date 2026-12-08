import multiprocessing as mp
import os
import pathlib
import sys

import pytest

from zict import File
from zict.tests import utils_test


def _wait(barrier: mp.Barrier) -> None:
    barrier.wait()


def _same_key_worker(directory: str, barrier: mp.Barrier) -> None:
    with File(directory) as view:
        assert view["key"] == b"105"
        _wait(barrier)
        _wait(barrier)
        assert view["key"] == b"105"


def _different_keys_worker(directory: str, barrier: mp.Barrier) -> None:
    with File(directory) as view:
        assert view["a"] == b"0"
        _wait(barrier)
        _wait(barrier)
        assert view["a"] == b"0"
        assert view["b"] == b"0"


def _terminate_after_commit(directory: str) -> None:
    view = File(directory)
    view["key"] = b"106"
    os._exit(0)


def _repeat_same_key_updates(directory: str) -> None:
    view = File(directory)
    for i in range(1000):
        view["same"] = str(1000 + i).encode()
    view.close()


def _repeat_different_key_updates(directory: str) -> None:
    view = File(directory)
    for i in range(1000):
        view[f"key-{i}"] = str(i).encode()
    view.close()


def _spill_files(directory: pathlib.Path) -> set[str]:
    return {fn for fn in os.listdir(directory) if not fn.startswith(".")}


def test_mapping(tmp_path, check_fd_leaks):
    """
    Test mapping interface for File().
    """
    with File(tmp_path) as z:
        utils_test.check_mapping(z)


@pytest.mark.parametrize("dirtype", [str, pathlib.Path, lambda x: x])
def test_implementation(tmp_path, check_fd_leaks, dirtype):
    with File(dirtype(tmp_path)) as z:
        assert not z

        z["x"] = b"123"
        assert [fn for fn in os.listdir(tmp_path) if not fn.startswith(".")] == ["x#0"]
        with open(tmp_path / "x#0", "rb") as f:
            assert f.read() == b"123"

        assert "x" in z
        out = z["x"]
        assert isinstance(out, bytearray)
        assert out == b"123"


def test_memmap_implementation(tmp_path, check_fd_leaks):
    with File(tmp_path, memmap=True) as z:
        assert not z
        mv = memoryview(b"123")
        assert "x" not in z
        z["x"] = mv
        assert [fn for fn in os.listdir(tmp_path) if not fn.startswith(".")] == ["x#0"]
        assert "x" in z
        mv2 = z["x"]
        assert mv2 == b"123"
        # Buffer is writeable
        mv2[0] = mv2[1]
        assert mv2 == b"223"


def test_str(tmp_path, check_fd_leaks):
    with File(tmp_path) as z:
        assert str(z) == repr(z) == f"<File: {tmp_path}, 0 elements>"


def test_setitem_typeerror(tmp_path, check_fd_leaks):
    with File(tmp_path) as z:
        with pytest.raises(TypeError):
            z["x"] = 123


def test_contextmanager(tmp_path, check_fd_leaks):
    with File(tmp_path) as z:
        z["x"] = b"123"

    with open(tmp_path / "x#0", "rb") as fh:
        assert fh.read() == b"123"


def test_delitem(tmp_path, check_fd_leaks):
    with File(tmp_path) as z:
        z["x"] = b"123"
        assert [fn for fn in os.listdir(tmp_path) if not fn.startswith(".")] == ["x#0"]
        del z["x"]
        z.gc()
        assert [fn for fn in os.listdir(tmp_path) if not fn.startswith(".")] == []
        # File name is never repeated
        z["x"] = b"123"
        assert [fn for fn in os.listdir(tmp_path) if not fn.startswith(".")] == ["x#1"]
        # __setitem__ deletes the previous file
        z["x"] = b"123"
        z.gc()
        assert [fn for fn in os.listdir(tmp_path) if not fn.startswith(".")] == ["x#2"]


def test_missing_key(tmp_path, check_fd_leaks):
    with File(tmp_path) as z:
        with pytest.raises(KeyError):
            z["x"]


def test_arbitrary_chars(tmp_path, check_fd_leaks):
    with File(tmp_path) as z:
        # Avoid hitting the Windows max filename length
        chunk = 16
        for i in range(1, 128, chunk):
            key = "".join(["foo_"] + [chr(i) for i in range(i, min(128, i + chunk))])
            with pytest.raises(KeyError):
                z[key]
            z[key] = b"foo"
            assert z[key] == b"foo"
            assert list(z) == [key]
            assert list(z.keys()) == [key]
            assert list(z.items()) == [(key, b"foo")]
            assert list(z.values()) == [b"foo"]

            with File(tmp_path) as zz:
                assert zz[key] == b"foo"
                assert list(zz) == [key]
                assert list(zz.keys()) == [key]
                assert list(zz.items()) == [(key, b"foo")]
                assert list(zz.values()) == [b"foo"]

            del z[key]
            with pytest.raises(KeyError):
                z[key]


def test_write_list_of_bytes(tmp_path, check_fd_leaks):
    with File(tmp_path) as z:
        z["x"] = [b"123", b"4567"]
        assert z["x"] == b"1234567"


def test_bad_types(tmp_path, check_fd_leaks):
    with File(tmp_path) as z:
        utils_test.check_bad_key_types(z)
        utils_test.check_bad_value_types(z)


def test_same_key_snapshot_isolation_across_processes(tmp_path):
    ctx = mp.get_context("spawn")
    barrier = ctx.Barrier(2)
    with File(tmp_path) as first:
        first["key"] = b"105"
        process = ctx.Process(target=_same_key_worker, args=(str(tmp_path), barrier))
        process.start()
        barrier.wait()

        first["key"] = b"106"
        with File(tmp_path) as second:
            assert second["key"] == b"106"
        barrier.wait()
        process.join()
        assert process.exitcode == 0

    with File(tmp_path) as reopened:
        assert reopened["key"] == b"106"


def test_unrelated_keys_keep_independent_snapshots(tmp_path):
    ctx = mp.get_context("spawn")
    barrier = ctx.Barrier(2)
    with File(tmp_path) as first:
        first["a"] = b"0"
        first["b"] = b"0"
        process = ctx.Process(
            target=_different_keys_worker, args=(str(tmp_path), barrier)
        )
        process.start()
        barrier.wait()

        first["b"] = b"1"
        with File(tmp_path) as second:
            assert second["a"] == b"0"
            assert second["b"] == b"1"
        barrier.wait()
        process.join()
        assert process.exitcode == 0


def test_multiple_views_in_one_process_are_independent(tmp_path):
    first = File(tmp_path)
    first["key"] = b"105"
    second = File(tmp_path)
    first["key"] = b"106"
    second.close()
    try:
        assert first["key"] == b"106"
    finally:
        first.close()


def test_repeated_cross_process_updates_retain_then_reclaim(tmp_path):
    ctx = mp.get_context("spawn")
    with File(tmp_path) as retained:
        retained["same"] = b"0"
        for target in (
            _repeat_same_key_updates,
            _repeat_different_key_updates,
        ):
            process = ctx.Process(target=target, args=(str(tmp_path),))
        process.start()
        process.join()
        assert process.exitcode == 0

        assert retained["same"] == b"0"
        first_count = len(_spill_files(tmp_path))
        extra_views = [File(tmp_path) for _ in range(3)]
        try:
            for i in range(3):
                retained[f"growth-{i}"] = str(i).encode()
            assert len(_spill_files(tmp_path)) > first_count
        finally:
            for view in extra_views:
                view.close()

    with File(tmp_path) as active:
        active.gc()
        active_count = len(active)
        assert len(_spill_files(tmp_path)) <= active_count * 2


def test_reopen_chooses_last_committed_state_after_termination(tmp_path):
    ctx = mp.get_context("spawn")
    with File(tmp_path) as first:
        first["key"] = b"105"
        process = ctx.Process(target=_terminate_after_commit, args=(str(tmp_path),))
        process.start()
        process.join()

    reopened = File(tmp_path)
    reopened.gc()
    try:
        assert reopened["key"] == b"106"
    finally:
        reopened.close()


@pytest.mark.stress
@pytest.mark.repeat(utils_test.REPEAT_STRESS_TESTS)
def test_stress_different_keys_threadsafe(tmp_path):
    with File(tmp_path) as z:
        utils_test.check_different_keys_threadsafe(z)
        utils_test.check_mapping(z)


@pytest.mark.stress
@pytest.mark.repeat(utils_test.REPEAT_STRESS_TESTS)
@pytest.mark.skipif(sys.platform == "win32", reason="Can't delete file with open fd")
def test_stress_same_key_threadsafe(tmp_path):
    with File(tmp_path) as z:
        utils_test.check_same_key_threadsafe(z)
        utils_test.check_mapping(z)
