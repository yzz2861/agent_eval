from __future__ import annotations

import csv
import hashlib
import os
import stat
import sys
import tracemalloc
from io import StringIO
from pathlib import Path
from zipfile import ZIP_DEFLATED, ZipFile

import pytest
from pytest import MonkeyPatch, TempPathFactory

from wheel.wheelfile import WheelError, WheelFile, urlsafe_b64decode


@pytest.fixture
def wheel_path(tmp_path: Path) -> Path:
    return tmp_path.joinpath("test-1.0-py2.py3-none-any.whl")


@pytest.mark.parametrize(
    "filename",
    [
        "foo-2-py3-none-any.whl",
        "foo-2-py2.py3-none-manylinux_2_17_x86_64.manylinux2014_x86_64.whl",
    ],
)
def test_wheelfile_re(filename: str, tmp_path: Path) -> None:
    # Regression test for #208 and #485
    path = tmp_path / filename
    with WheelFile(path, "w") as wf:
        assert wf.parsed_filename.group("namever") == "foo-2"


@pytest.mark.parametrize(
    "filename",
    [
        "test.whl",
        "test-1.0.whl",
        "test-1.0-py2.whl",
        "test-1.0-py2-none.whl",
        "test-1.0-py2-none-any",
        "test-1.0-py 2-none-any.whl",
    ],
)
def test_bad_wheel_filename(filename: str) -> None:
    exc = pytest.raises(WheelError, WheelFile, filename)
    exc.match(f"^Bad wheel filename {filename!r}$")


def test_missing_record(wheel_path: Path) -> None:
    with ZipFile(wheel_path, "w") as zf:
        zf.writestr("hello/héllö.py", 'print("Héllö, w0rld!")\n')

    exc = pytest.raises(WheelError, WheelFile, wheel_path)
    exc.match("^Missing test-1.0.dist-info/RECORD file$")


def test_mixed_case_dist_info(tmp_path: Path) -> None:
    """Regression test: wheel filename has uppercase but .dist-info dir is lowercase.

    A wheel named ``Django-3.2.5.whl`` may contain ``django-3.2.5.dist-info/``
    inside (normalized). WheelFile should find RECORD case-insensitively.
    See `#411 <https://github.com/pypa/wheel/issues/411>`_.
    """
    wheel_path = tmp_path / "MixedCase-1.0-py3-none-any.whl"
    with ZipFile(wheel_path, "w", ZIP_DEFLATED) as zf:
        zf.writestr("mixedcase/__init__.py", "")
        # Use lowercase dist-info (as pip/build tools produce)
        zf.writestr("mixedcase-1.0.dist-info/WHEEL", "Wheel-Version: 1.0\n")
        zf.writestr(
            "mixedcase-1.0.dist-info/METADATA",
            "Metadata-Version: 2.1\nName: MixedCase\nVersion: 1.0\n",
        )
        zf.writestr(
            "mixedcase-1.0.dist-info/RECORD",
            "mixedcase/__init__.py,,\n",
        )

    # Should not raise — this is the fix
    with WheelFile(wheel_path) as wf:
        assert wf.dist_info_path == "mixedcase-1.0.dist-info"
        assert wf.record_path == "mixedcase-1.0.dist-info/RECORD"


def test_unsupported_hash_algorithm(wheel_path: Path) -> None:
    with ZipFile(wheel_path, "w") as zf:
        zf.writestr("hello/héllö.py", 'print("Héllö, w0rld!")\n')
        zf.writestr(
            "test-1.0.dist-info/RECORD",
            "hello/héllö.py,sha000=bv-QV3RciQC2v3zL8Uvhd_arp40J5A9xmyubN34OVwo,25",
        )

    exc = pytest.raises(WheelError, WheelFile, wheel_path)
    exc.match("^Unsupported hash algorithm: sha000$")


@pytest.mark.parametrize(
    "algorithm, digest",
    [
        pytest.param("md5", "4J-scNa2qvSgy07rS4at-Q", id="md5"),
        pytest.param("sha1", "QjCnGu5Qucb6-vir1a6BVptvOA4", id="sha1"),
    ],
)
def test_weak_hash_algorithm(wheel_path: Path, algorithm: str, digest: str) -> None:
    hash_string = f"{algorithm}={digest}"
    with ZipFile(wheel_path, "w") as zf:
        zf.writestr("hello/héllö.py", 'print("Héllö, w0rld!")\n')
        zf.writestr("test-1.0.dist-info/RECORD", f"hello/héllö.py,{hash_string},25")

    exc = pytest.raises(WheelError, WheelFile, wheel_path)
    exc.match(rf"^Weak hash algorithm \({algorithm}\) is not permitted by PEP 427$")


@pytest.mark.parametrize(
    "algorithm, digest",
    [
        pytest.param(
            "sha256", "bv-QV3RciQC2v3zL8Uvhd_arp40J5A9xmyubN34OVwo", id="sha256"
        ),
        pytest.param(
            "sha384",
            "cDXriAy_7i02kBeDkN0m2RIDz85w6pwuHkt2PZ4VmT2PQc1TZs8Ebvf6eKDFcD_S",
            id="sha384",
        ),
        pytest.param(
            "sha512",
            "kdX9CQlwNt4FfOpOKO_X0pn_v1opQuksE40SrWtMyP1NqooWVWpzCE3myZTfpy8g2azZON_"
            "iLNpWVxTwuDWqBQ",
            id="sha512",
        ),
    ],
)
def test_testzip(wheel_path: Path, algorithm: str, digest: str) -> None:
    hash_string = f"{algorithm}={digest}"
    with ZipFile(wheel_path, "w") as zf:
        zf.writestr("hello/héllö.py", 'print("Héllö, world!")\n')
        zf.writestr("test-1.0.dist-info/RECORD", f"hello/héllö.py,{hash_string},25")

    with WheelFile(wheel_path) as wf:
        wf.testzip()


def test_testzip_missing_hash(wheel_path: Path) -> None:
    with ZipFile(wheel_path, "w") as zf:
        zf.writestr("hello/héllö.py", 'print("Héllö, world!")\n')
        zf.writestr("test-1.0.dist-info/RECORD", "")

    with WheelFile(wheel_path) as wf:
        exc = pytest.raises(WheelError, wf.testzip)
        exc.match("^No hash found for file 'hello/héllö.py'$")


def test_testzip_bad_hash(wheel_path: Path) -> None:
    with ZipFile(wheel_path, "w") as zf:
        zf.writestr("hello/héllö.py", 'print("Héllö, w0rld!")\n')
        zf.writestr(
            "test-1.0.dist-info/RECORD",
            "hello/héllö.py,sha256=bv-QV3RciQC2v3zL8Uvhd_arp40J5A9xmyubN34OVwo,25",
        )

    with WheelFile(wheel_path) as wf:
        exc = pytest.raises(WheelError, wf.testzip)
        exc.match("^Hash mismatch for file 'hello/héllö.py'$")


def test_write_str(wheel_path: Path) -> None:
    with WheelFile(wheel_path, "w") as wf:
        wf.writestr("hello/héllö.py", 'print("Héllö, world!")\n')
        wf.writestr("hello/h,ll,.py", 'print("Héllö, world!")\n')

    with ZipFile(wheel_path, "r") as zf:
        infolist = zf.infolist()
        assert len(infolist) == 3
        assert infolist[0].filename == "hello/héllö.py"
        assert infolist[0].file_size == 25
        assert infolist[1].filename == "hello/h,ll,.py"
        assert infolist[1].file_size == 25
        assert infolist[2].filename == "test-1.0.dist-info/RECORD"

        record = zf.read("test-1.0.dist-info/RECORD")
        assert record.decode("utf-8") == (
            "hello/héllö.py,sha256=bv-QV3RciQC2v3zL8Uvhd_arp40J5A9xmyubN34OVwo,25\n"
            '"hello/h,ll,.py",sha256=bv-QV3RciQC2v3zL8Uvhd_arp40J5A9xmyubN34OVwo,25\n'
            "test-1.0.dist-info/RECORD,,\n"
        )


def test_timestamp(
    tmp_path_factory: TempPathFactory, wheel_path: Path, monkeypatch: MonkeyPatch
) -> None:
    # An environment variable can be used to influence the timestamp on
    # TarInfo objects inside the zip.  See issue #143.
    build_dir = tmp_path_factory.mktemp("build")
    for filename in ("one", "two", "three"):
        build_dir.joinpath(filename).write_text(filename + "\n", encoding="utf-8")

    # The earliest date representable in TarInfos, 1980-01-01
    monkeypatch.setenv("SOURCE_DATE_EPOCH", "315576060")

    with WheelFile(wheel_path, "w") as wf:
        wf.write_files(str(build_dir))

    with ZipFile(wheel_path, "r") as zf:
        for info in zf.infolist():
            assert info.date_time[:3] == (1980, 1, 1)
            assert info.compress_type == ZIP_DEFLATED


@pytest.mark.skipif(
    sys.platform == "win32", reason="Windows does not support UNIX-like permissions"
)
def test_attributes(tmp_path_factory: TempPathFactory, wheel_path: Path) -> None:
    # With the change from ZipFile.write() to .writestr(), we need to manually
    # set member attributes.
    build_dir = tmp_path_factory.mktemp("build")
    files = (("foo", 0o644), ("bar", 0o755))
    for filename, mode in files:
        path = build_dir.joinpath(filename)
        path.write_text(filename + "\n", encoding="utf-8")
        path.chmod(mode)

    with WheelFile(wheel_path, "w") as wf:
        wf.write_files(str(build_dir))

    with ZipFile(wheel_path, "r") as zf:
        for filename, mode in files:
            info = zf.getinfo(filename)
            assert info.external_attr == (mode | stat.S_IFREG) << 16
            assert info.compress_type == ZIP_DEFLATED

        info = zf.getinfo("test-1.0.dist-info/RECORD")
        assert info.external_attr == (0o664 | stat.S_IFREG) << 16


def test_streaming_wheel_matches_one_shot_wheel(
    tmp_path: Path, wheel_path: Path
) -> None:
    large_data = bytes((index * 7 + 13) & 0xFF for index in range(4 * 1024 * 1024))
    attachments = (b"a" * 1024, b"b" * 1024)
    expected_files = {
        "large.bin": large_data,
        "attachments/one.bin": attachments[0],
        "attachments/two.bin": attachments[1],
    }

    tracemalloc.start()
    _, baseline_peak = tracemalloc.get_traced_memory()
    with WheelFile(wheel_path, "w") as wf:
        with wf.open("large.bin", "w") as member:
            half = len(large_data) // 2
            member.write(memoryview(large_data)[:half])
            member.write(memoryview(large_data)[half:])
            member.write(b"")

        wf.writestr("attachments/one.bin", attachments[0])
        wf.writestr("attachments/two.bin", attachments[1])
        _, build_peak = tracemalloc.get_traced_memory()

    tracemalloc.stop()
    assert build_peak - baseline_peak <= 512 * 1024

    direct_path = tmp_path / "direct-1.0-py3-none-any.whl"
    with WheelFile(direct_path, "w") as wf:
        for name, data in expected_files.items():
            wf.writestr(name, data)

    with ZipFile(wheel_path) as zf:
        streamed_record = zf.read("test-1.0.dist-info/RECORD").decode("utf-8")
        for name, data in expected_files.items():
            assert zf.read(name) == data

    with ZipFile(direct_path) as zf:
        direct_record = zf.read("direct-1.0.dist-info/RECORD").decode("utf-8")

    streamed_rows = [
        row for row in csv.reader(StringIO(streamed_record)) if row[1]
    ]
    direct_rows = [row for row in csv.reader(StringIO(direct_record)) if row[1]]
    assert [row[0] for row in streamed_rows] == [row[0] for row in direct_rows]
    for streamed_row, direct_row in zip(streamed_rows, direct_rows, strict=True):
        if streamed_row[1]:
            assert streamed_row[1:] == direct_row[1:]

    with WheelFile(wheel_path) as wf:
        record_rows = {
            row[0]: row
            for row in csv.reader(StringIO(wf.read(wf.record_path).decode("utf-8")))
        }
        for name, data in expected_files.items():
            info = wf.getinfo(name)
            assert info.file_size == len(data)
            assert wf.read(name) == data

            row = record_rows[name]
            assert int(row[2]) == len(data)
            algorithm, digest = row[1].split("=", 1)
            digest_bytes = urlsafe_b64decode(digest.encode("ascii"))
            assert hashlib.new(algorithm, data).digest() == digest_bytes


def test_write_streams_large_file_without_buffering(
    tmp_path: Path, wheel_path: Path
) -> None:
    source_path = tmp_path / "large.bin"
    data = bytes(index & 0xFF for index in range(4 * 1024 * 1024))
    source_path.write_bytes(data)

    tracemalloc.start()
    _, baseline_peak = tracemalloc.get_traced_memory()
    with WheelFile(wheel_path, "w") as wf:
        wf.write(str(source_path), "large.bin")
        _, build_peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()

    assert build_peak - baseline_peak <= 512 * 1024
    with WheelFile(wheel_path) as wf:
        assert wf.getinfo("large.bin").file_size == len(data)
        assert wf.read("large.bin") == data


def test_failed_streaming_wheel_keeps_existing_output(
    tmp_path: Path, wheel_path: Path, monkeypatch: MonkeyPatch
) -> None:
    original_data = b"published wheel\n"
    with WheelFile(wheel_path, "w") as wf:
        wf.writestr("package/existing.py", original_data)

    with pytest.raises(OSError, match="interrupted"):
        with WheelFile(wheel_path, "w") as wf:
            with wf.open("package/new.py", "w") as member:
                member.write(b"first chunk\n")

                def fail_write(data: object) -> int:
                    raise OSError("interrupted")

                monkeypatch.setattr(member._write_file, "write", fail_write)
                member.write(b"second chunk\n")

    assert wheel_path.exists()
    assert not list(tmp_path.glob(".*.tmp"))
    with WheelFile(wheel_path) as wf:
        assert wf.namelist() == [
            "package/existing.py",
            "test-1.0.dist-info/RECORD",
        ]
        assert wf.read("package/existing.py") == original_data


def test_legacy_wheel_remains_readable() -> None:
    root = Path(os.environ.get("WHEEL_PROJECT_ROOT", Path(__file__).parents[1]))
    wheel_path = root.joinpath(
        "tests", "testdata", "test-1.0-py2.py3-none-any.whl"
    )
    with WheelFile(wheel_path) as wf:
        record_rows = csv.reader(StringIO(wf.read(wf.record_path).decode("utf-8")))
        declared_sizes = {}
        for row in record_rows:
            if row[2]:
                declared_sizes[row[0]] = int(row[2])
        for info in wf.infolist():
            if not info.is_dir() and info.filename in declared_sizes:
                assert info.file_size == declared_sizes[info.filename]
                assert len(wf.read(info.filename)) == info.file_size
