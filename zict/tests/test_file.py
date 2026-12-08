import os
import pathlib
import sys

import pytest

from zict import File, FileReadSession
from zict.tests import utils_test


def test_mapping(tmp_path, check_fd_leaks):
    """
    Test mapping interface for File().
    """
    z = File(tmp_path)
    utils_test.check_mapping(z)


@pytest.mark.parametrize("dirtype", [str, pathlib.Path, lambda x: x])
def test_implementation(tmp_path, check_fd_leaks, dirtype):
    z = File(dirtype(tmp_path))
    assert not z

    z["x"] = b"123"
    assert os.listdir(tmp_path) == ["x#0"]
    with open(tmp_path / "x#0", "rb") as f:
        assert f.read() == b"123"

    assert "x" in z
    out = z["x"]
    assert isinstance(out, bytearray)
    assert out == b"123"


def test_memmap_implementation(tmp_path, check_fd_leaks):
    z = File(tmp_path, memmap=True)
    assert not z

    mv = memoryview(b"123")
    assert "x" not in z
    z["x"] = mv
    assert os.listdir(tmp_path) == ["x#0"]
    assert "x" in z
    mv2 = z["x"]
    assert mv2 == b"123"
    # Buffer is writeable
    mv2[0] = mv2[1]
    assert mv2 == b"223"


def test_versioned_read_session_is_consistent(tmp_path):
    z = File(tmp_path, versioned=True)
    for i in range(32):
        z[str(i)] = bytes([i])

    with z.read_session() as session:
        expected = {str(i): bytes([i]) for i in range(32)}
        assert dict(session.items()) == expected

        for i in range(16, 32):
            z[str(i)] = bytes([i + 100])

        assert dict(session.items()) == expected
        assert [session[str(i)] for i in range(32)] == list(expected.values())
        latest = z.read_session()
        assert latest.version == session.version + 16
        latest.close()

    reopened = File(tmp_path)
    assert [reopened[str(i)] for i in range(16, 32)] == [
        bytes([i + 100]) for i in range(16, 32)
    ]
    reopened.close()
    z.close()


def test_versioned_read_session_can_reopen_specific_version(tmp_path):
    z = File(tmp_path, versioned=True)
    z["x"] = b"v1"
    old_session = z.read_session()
    version = old_session.version
    z["x"] = b"v2"

    session = z.read_session(version)
    assert session.version == version
    assert session["x"] == b"v1"
    assert old_session["x"] == b"v1"

    session.close()
    assert old_session["x"] == b"v1"
    old_session.close()
    with pytest.raises(KeyError):
        z.read_session(version + 100)
    z.close()


def test_versioned_read_session_retains_deleted_values(tmp_path):
    z = File(tmp_path, versioned=True)
    z["x"] = b"old"
    session = z.read_session()
    z["x"] = b"new"

    assert session["x"] == b"old"
    assert z["x"] == b"new"
    object_files = [
        name for name in os.listdir(tmp_path) if not name.startswith(".zict-")
    ]
    assert len(object_files) == 2

    session.close()
    object_files = [
        name for name in os.listdir(tmp_path) if not name.startswith(".zict-")
    ]
    assert object_files == [z.filenames["x"]]
    z.close()


def test_versioned_session_retains_deleted_key_until_closed(tmp_path):
    z = File(tmp_path, versioned=True)
    z["x"] = b"old"
    old_filename = z.filenames["x"]
    session = z.read_session()

    del z["x"]
    assert "x" not in z
    assert session["x"] == b"old"
    assert old_filename in os.listdir(tmp_path)

    session.close()
    assert old_filename not in os.listdir(tmp_path)
    z.close()


def test_versioned_writes_without_sessions_keep_only_live_values(tmp_path):
    z = File(tmp_path, versioned=True)
    for i in range(32):
        z[str(i)] = bytes([i])
    for i in range(16, 32):
        z[str(i)] = bytes([i + 100])

    object_files = [
        name for name in os.listdir(tmp_path) if not name.startswith(".zict-")
    ]
    assert len(object_files) == 32
    assert sorted(z.filenames.values()) == sorted(object_files)
    z.close()


def test_versioned_session_disk_usage_tracks_modified_objects(tmp_path):
    z = File(tmp_path, versioned=True)
    for i in range(32):
        z[str(i)] = bytes([i])

    session = z.read_session()
    for i in range(16, 32):
        z[str(i)] = bytes([i + 100])

    object_files = [
        name for name in os.listdir(tmp_path) if not name.startswith(".zict-")
    ]
    assert len(object_files) == 48

    session.close()
    object_files = [
        name for name in os.listdir(tmp_path) if not name.startswith(".zict-")
    ]
    assert len(object_files) == 32
    z.close()


def test_versioned_directory_reopens_and_discards_unreferenced_old_files(tmp_path):
    z = File(tmp_path, versioned=True)
    z["x"] = b"old"
    old_filename = z.filenames["x"]
    session = z.read_session()
    z["x"] = b"new"
    assert old_filename in os.listdir(tmp_path)
    session.close()

    reopened = File(tmp_path)
    assert reopened.versioned
    assert reopened["x"] == b"new"
    assert old_filename not in os.listdir(tmp_path)
    reopened.close()
    z.close()


def test_versioned_recovery_removes_temporary_files(tmp_path):
    z = File(tmp_path, versioned=True)
    z["x"] = b"old"
    tmp_filename = ".zict-tmp-manifest-crashed"
    (tmp_path / tmp_filename).write_bytes(b"incomplete")

    reopened = File(tmp_path)
    assert reopened["x"] == b"old"
    assert tmp_filename not in os.listdir(tmp_path)
    reopened.close()
    z.close()


def test_versioned_recovery_keeps_persisted_session(tmp_path):
    z = File(tmp_path, versioned=True)
    z["x"] = b"old"
    session = z.read_session()
    old_filename = z.filenames["x"]
    z["x"] = b"new"

    reopened = File(tmp_path)
    assert reopened["x"] == b"new"
    assert old_filename in os.listdir(tmp_path)
    reopened.close()

    File(tmp_path).close()
    assert old_filename in os.listdir(tmp_path)
    session.close()

    reopened = File(tmp_path)
    assert reopened["x"] == b"new"
    assert old_filename not in os.listdir(tmp_path)
    reopened.close()
    z.close()


def test_versioned_read_session_is_read_only_and_closeable_twice(tmp_path):
    z = File(tmp_path, versioned=True)
    z["x"] = b"old"
    session = z.read_session()

    with pytest.raises(TypeError):
        session["x"] = b"new"
    with pytest.raises(TypeError):
        del session["x"]

    session.close()
    session.close()
    with pytest.raises(ValueError):
        session["x"]
    z.close()


def test_read_session_requires_versioned_directory(tmp_path):
    with pytest.raises(ValueError):
        File(tmp_path).read_session()


def test_file_read_session_is_exported_type(tmp_path):
    z = File(tmp_path, versioned=True)
    session = z.read_session()
    assert isinstance(session, FileReadSession)
    session.close()
    z.close()


def test_str(tmp_path, check_fd_leaks):
    z = File(tmp_path)
    assert str(z) == repr(z) == f"<File: {tmp_path}, 0 elements>"


def test_setitem_typeerror(tmp_path, check_fd_leaks):
    z = File(tmp_path)
    with pytest.raises(TypeError):
        z["x"] = 123


def test_contextmanager(tmp_path, check_fd_leaks):
    with File(tmp_path) as z:
        z["x"] = b"123"

    with open(tmp_path / "x#0", "rb") as fh:
        assert fh.read() == b"123"


def test_delitem(tmp_path, check_fd_leaks):
    z = File(tmp_path)

    z["x"] = b"123"
    assert os.listdir(tmp_path) == ["x#0"]
    del z["x"]
    assert os.listdir(tmp_path) == []
    # File name is never repeated
    z["x"] = b"123"
    assert os.listdir(tmp_path) == ["x#1"]
    # __setitem__ deletes the previous file
    z["x"] = b"123"
    assert os.listdir(tmp_path) == ["x#2"]


def test_missing_key(tmp_path, check_fd_leaks):
    z = File(tmp_path)

    with pytest.raises(KeyError):
        z["x"]


def test_arbitrary_chars(tmp_path, check_fd_leaks):
    z = File(tmp_path)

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

        zz = File(tmp_path)
        assert zz[key] == b"foo"
        assert list(zz) == [key]
        assert list(zz.keys()) == [key]
        assert list(zz.items()) == [(key, b"foo")]
        assert list(zz.values()) == [b"foo"]
        del zz

        del z[key]
        with pytest.raises(KeyError):
            z[key]


def test_write_list_of_bytes(tmp_path, check_fd_leaks):
    z = File(tmp_path)

    z["x"] = [b"123", b"4567"]
    assert z["x"] == b"1234567"


def test_bad_types(tmp_path, check_fd_leaks):
    z = File(tmp_path)
    utils_test.check_bad_key_types(z)
    utils_test.check_bad_value_types(z)


@pytest.mark.stress
@pytest.mark.repeat(utils_test.REPEAT_STRESS_TESTS)
def test_stress_different_keys_threadsafe(tmp_path):
    z = File(tmp_path)
    utils_test.check_different_keys_threadsafe(z)
    utils_test.check_mapping(z)


@pytest.mark.stress
@pytest.mark.repeat(utils_test.REPEAT_STRESS_TESTS)
@pytest.mark.skipif(sys.platform == "win32", reason="Can't delete file with open fd")
def test_stress_same_key_threadsafe(tmp_path):
    z = File(tmp_path)
    utils_test.check_same_key_threadsafe(z)
    utils_test.check_mapping(z)
