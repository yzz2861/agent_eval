from __future__ import annotations

import bz2
import io
import json
import struct
import tarfile
import zipfile
from pathlib import Path
from types import SimpleNamespace

import pytest

from conda_package_streaming import audit as audit_api
from conda_package_streaming import package_streaming as ps

STEM = "metadata-mirror-audit-1.0-0"
INFO_NAME = f"info-{STEM}.tar.zst"
PKG_NAME = f"pkg-{STEM}.tar.zst"
LARGE_DATA_SIZE = 16 * 1024 * 1024


def make_tar(files: dict[str, bytes]) -> bytes:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w", format=tarfile.USTAR_FORMAT) as tar:
        for name, data in files.items():
            info = tarfile.TarInfo(name=name)
            info.size = len(data)
            info.mode = 0o644
            tar.addfile(info, io.BytesIO(data))
    return buffer.getvalue()


def defective_info_parts() -> SimpleNamespace:
    index_bytes = json.dumps(
        {"name": "metadata-mirror", "version": "1.0", "build": "0"},
        separators=(",", ":"),
    ).encode()
    late_bytes = (
        b'{"name":"late-index-record","seq":2,"payload":"' + b"L" * 4096 + b'"}'
    )

    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w", format=tarfile.USTAR_FORMAT) as tar:
        index_info = tarfile.TarInfo("info/index.json")
        index_info.size = len(index_bytes)
        index_info.mode = 0o644
        tar.addfile(index_info, io.BytesIO(index_bytes))

        late_info = tarfile.TarInfo("info/late-index.json")
        late_info.size = len(late_bytes)
        late_info.mode = 0o644
        tar.addfile(late_info, io.BytesIO(late_bytes))

    full_tar = buffer.getvalue()
    late_header_offset = full_tar.index(b"info/late-index.json")
    truncated_tar = full_tar[: late_header_offset + 512 + 300]
    return SimpleNamespace(
        index_bytes=index_bytes,
        late_bytes=late_bytes,
        truncated_tar=truncated_tar,
    )


def read_tar_error(source: bytes | Path) -> tuple[type[Exception], str] | None:
    if isinstance(source, Path):
        tar_context = tarfile.open(source, mode="r|")
    else:
        tar_context = tarfile.open(fileobj=io.BytesIO(source), mode="r|")

    try:
        with tar_context as tar:
            for member in tar:
                reader = tar.extractfile(member)
                if reader is not None:
                    while reader.read(65536):
                        pass
    except Exception as exc:
        return type(exc), str(exc)
    return None


class ReadRangeTracker:
    def __init__(self, path: Path):
        self._file = path.open("rb")
        self.ranges: list[tuple[int, int]] = []

    def seek(self, offset: int, whence: int = 0) -> int:
        return self._file.seek(offset, whence)

    def tell(self) -> int:
        return self._file.tell()

    def read(self, size: int = -1) -> bytes:
        start = self._file.tell()
        data = self._file.read(size)
        end = self._file.tell()
        self.ranges.append((start, end))
        return data

    def readinto(self, buffer: object) -> int:
        start = self._file.tell()
        count = self._file.readinto(buffer)  # type: ignore[arg-type]
        end = self._file.tell()
        self.ranges.append((start, end))
        return count

    def close(self) -> None:
        self._file.close()

    def __getattr__(self, name: str) -> object:
        return getattr(self._file, name)


def local_data_interval(path: Path, entry: zipfile.ZipInfo) -> tuple[int, int]:
    with path.open("rb") as archive:
        archive.seek(entry.header_offset)
        local_header = archive.read(30)

    values = struct.unpack("<IHHHHHIIIHH", local_header)
    compressed_size = values[7]
    name_length = values[9]
    extra_length = values[10]
    data_start = entry.header_offset + 30 + name_length + extra_length
    return data_start, data_start + compressed_size


@pytest.fixture(scope="module")
def mirror_package(tmp_path_factory: pytest.TempPathFactory) -> SimpleNamespace:
    if ps.zstd is None:
        pytest.skip("zstd support is required for real .conda fixtures")

    directory = tmp_path_factory.mktemp("metadata-mirror")
    parts = defective_info_parts()
    info_component = ps.zstd.compress(parts.truncated_tar)
    pkg_tar = make_tar({"data.bin": b"P" * LARGE_DATA_SIZE})
    pkg_component = ps.zstd.compress(pkg_tar)
    package = directory / f"{STEM}.conda"
    defective_info_file = directory / "defective-info.tar"
    defective_info_file.write_bytes(parts.truncated_tar)

    with zipfile.ZipFile(package, mode="w", compression=zipfile.ZIP_STORED) as zf:
        zf.writestr(
            "metadata.json",
            json.dumps({"conda_pkg_format_version": 2}).encode(),
        )
        zf.writestr(INFO_NAME, info_component)
        zf.writestr(PKG_NAME, pkg_component)

    return SimpleNamespace(
        package=package,
        defective_info_file=defective_info_file,
        index_bytes=parts.index_bytes,
    )


def test_audit_distinguishes_confirmed_member_and_tail_failure(
    mirror_package: SimpleNamespace,
) -> None:
    stream = ps.stream_conda_component_audit(
        mirror_package.package,
        component=ps.CondaComponent.info,
    )

    try:
        with pytest.raises(tarfile.ReadError, match="unexpected end of data"):
            for tar, member in stream:
                if member.name == "info/index.json":
                    index = json.load(tar.extractfile(member))
                    assert index["name"] == "metadata-mirror"
                elif member.name == "info/late-index.json":
                    reader = tar.extractfile(member)
                    assert reader is not None
                    while reader.read(4096):
                        pass
    finally:
        stream.close()

    audit = stream.audit
    assert audit.status == ps.ComponentStatus.TAIL_FAILED
    assert audit.ok is False
    assert audit.error_type == "ReadError"
    assert audit.failure_stage == "member_body"

    first = audit.members[0]
    assert first.name == "info/index.json"
    assert first.status == ps.MemberStatus.CONFIRMED
    assert first.read_bytes == len(mirror_package.index_bytes)
    assert audit.first_confirmed_member is first

    second = audit.members[1]
    assert second.name == "info/late-index.json"
    assert second.status == ps.MemberStatus.FAILED
    assert second.error_type == "ReadError"
    assert audit.confirmed_members == [first]
    assert audit.failed_members == [second]

    file_error = read_tar_error(mirror_package.defective_info_file)
    assert file_error is not None
    assert audit.error_type == file_error[0].__name__
    assert audit.error_message == file_error[1]

    assert audit_api.ComponentAudit is ps.ComponentAudit
    assert audit_api.audit_metadata_mirror is ps.audit_metadata_mirror


def test_info_audit_does_not_read_unrequested_large_pkg_body(
    mirror_package: SimpleNamespace,
) -> None:
    with zipfile.ZipFile(mirror_package.package) as zf:
        pkg_entry = zf.getinfo(PKG_NAME)
    pkg_start, pkg_end = local_data_interval(mirror_package.package, pkg_entry)

    tracker = ReadRangeTracker(mirror_package.package)
    try:
        audit = ps.audit_conda_component(
            mirror_package.package,
            fileobj=tracker,
            component="info",
        )
    finally:
        tracker.close()

    assert audit.status == ps.ComponentStatus.TAIL_FAILED
    assert audit.first_confirmed_member is not None
    assert tracker.ranges
    overlapping = [
        (start, end)
        for start, end in tracker.ranges
        if end > pkg_start and start < pkg_end
    ]
    assert overlapping == []


def test_failed_info_cannot_publish_but_healthy_pkg_continues(
    mirror_package: SimpleNamespace,
) -> None:
    report = ps.audit_conda_package(
        mirror_package.package,
        components=(ps.CondaComponent.info, ps.CondaComponent.pkg),
    )

    assert isinstance(report, ps.PackageAudit)
    assert report.ok is False
    assert report.publishable is False
    assert report.status == ps.ComponentStatus.FAILED
    serialized = json.dumps(report.to_dict(), sort_keys=True)
    assert "tail_failed" in serialized
    assert "info/index.json" in serialized

    info = report.get("info")
    pkg = report.get("pkg")
    assert info is not None
    assert pkg is not None
    assert info.is_failed
    assert info.first_confirmed_member is not None

    assert pkg.ok
    assert pkg.read_bytes == LARGE_DATA_SIZE
    assert pkg.members[0].name == "data.bin"
    assert pkg.members[0].read_bytes == LARGE_DATA_SIZE
    assert pkg.first_confirmed_member is pkg.members[0]

    standalone_pkg = ps.audit_conda_component(
        mirror_package.package,
        component=ps.CondaComponent.pkg,
    )
    assert standalone_pkg.ok
    assert standalone_pkg.read_bytes == LARGE_DATA_SIZE


def test_stream_conda_info_forwards_shared_zip_file(
    mirror_package: SimpleNamespace,
) -> None:
    with zipfile.ZipFile(mirror_package.package) as zf:
        stream = ps.stream_conda_info(mirror_package.package, zf=zf)
        try:
            for tar, member in stream:
                if member.name == "info/index.json":
                    index = json.load(tar.extractfile(member))
                    assert index["name"] == "metadata-mirror"
                    stream.close()
                    break
        finally:
            stream.close()

        info_entry = ps._select_conda_component(
            zf, ps.CondaComponent.info, STEM, mirror_package.package
        )
        pkg_entry = ps._select_conda_component(
            zf, ps.CondaComponent.pkg, STEM, mirror_package.package
        )

    assert info_entry.filename == INFO_NAME
    assert pkg_entry.filename == PKG_NAME


def test_early_exit_retains_first_confirmed_diagnostic_and_reopens(
    mirror_package: SimpleNamespace,
) -> None:
    stream = ps.stream_conda_component_audit(
        mirror_package.package,
        component="info",
    )
    index = None

    try:
        for tar, member in stream:
            if member.name == "info/index.json":
                index = json.load(tar.extractfile(member))
                break
    finally:
        stream.close()

    assert index == {"name": "metadata-mirror", "version": "1.0", "build": "0"}
    audit = stream.audit
    diagnostic = audit.first_confirmed_member

    assert diagnostic is not None
    assert diagnostic.name == "info/index.json"
    assert diagnostic.status == ps.MemberStatus.CONFIRMED
    assert diagnostic.read_bytes == len(mirror_package.index_bytes)
    assert audit.status == ps.ComponentStatus.TEMPORARY
    assert audit.closed is True
    assert audit.ok is False
    assert audit.diagnostics()[0] is diagnostic

    reopened = iter(ps.stream_conda_info(mirror_package.package))
    try:
        for tar, member in reopened:
            if member.name == "info/index.json":
                assert json.load(tar.extractfile(member)) == index
                reopened.close()
                break
        else:  # pragma: no cover
            pytest.fail("first confirmed index was not readable again")
    finally:
        close = getattr(reopened, "close", None)
        if callable(close):
            close()


def test_bz2_truncated_inner_tar_matches_file_behavior(tmp_path: Path) -> None:
    parts = defective_info_parts()
    package = tmp_path / "defective.tar.bz2"
    package.write_bytes(bz2.compress(parts.truncated_tar))

    audit = ps.audit_conda_component(package, component="info")
    assert audit.status == ps.ComponentStatus.TAIL_FAILED
    assert audit.error_type == "ReadError"
    assert audit.first_confirmed_member.name == "info/index.json"
    assert audit.first_confirmed_member.status == ps.MemberStatus.CONFIRMED

    file_error = read_tar_error(parts.truncated_tar)
    assert file_error is not None
    assert audit.error_type == file_error[0].__name__
    assert audit.error_message == file_error[1]


class ChunkedRawReader(io.RawIOBase):
    def __init__(self, data: bytes, chunk_size: int) -> None:
        super().__init__()
        self._data = data
        self._position = 0
        self._chunk_size = chunk_size

    def readable(self) -> bool:
        return True

    def readinto(self, buffer: object) -> int:
        if self._position >= len(self._data):
            return 0
        memory = memoryview(buffer)  # type: ignore[arg-type]
        count = min(
            len(memory),
            self._chunk_size,
            len(self._data) - self._position,
        )
        memory[:count] = self._data[self._position : self._position + count]
        self._position += count
        return count


@pytest.mark.parametrize("chunk_size", [1, 7, 4096])
def test_truncated_zstd_chunking_matches_file_read(
    mirror_package: SimpleNamespace, chunk_size: int
) -> None:
    if ps.zstd is None:
        pytest.skip("zstd support is required for real .conda fixtures")

    with zipfile.ZipFile(mirror_package.package) as zf:
        compressed_info = zf.read(INFO_NAME)

    expected = read_tar_error(mirror_package.defective_info_file)
    assert expected is not None

    actual: tuple[type[Exception], str] | None = None
    try:
        zstd_reader = ps.zstd.open(ChunkedRawReader(compressed_info, chunk_size), "rb")
        with tarfile.open(fileobj=zstd_reader, mode="r|") as tar:
            for member in tar:
                reader = tar.extractfile(member)
                if reader is not None:
                    while reader.read(65536):
                        pass
    except Exception as exc:
        actual = (type(exc), str(exc))

    assert actual == expected


class PassthroughZstd:
    @staticmethod
    def open(fileobj: object, *args: object, **kwargs: object) -> io.BytesIO:
        return io.BytesIO(fileobj.read())  # type: ignore[attr-defined]


def test_exact_component_identity_ignores_prefix_attachments(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(ps, "zstd", PassthroughZstd)
    stem = "identity-sample-1.0-0"
    package = tmp_path / f"{stem}.conda"
    info_tar = make_tar({"info/index.json": b'{"ok": true}'})

    with zipfile.ZipFile(package, mode="w") as zf:
        for index in range(64):
            zf.writestr(f"info-{stem}.README-{index:02d}.txt", b"supplementary note")
        zf.writestr(f"info-{stem}.tar.zst", info_tar)

    audit = ps.audit_conda_component(package, component="info")
    assert audit.ok
    assert audit.first_confirmed_member.name == "info/index.json"

    duplicate_directory = tmp_path / "duplicate"
    duplicate_directory.mkdir()
    duplicate_package = duplicate_directory / f"{stem}.conda"
    duplicate_name = f"info-{stem}.tar.zst"
    with zipfile.ZipFile(duplicate_package, mode="w") as zf:
        zf.writestr(duplicate_name, info_tar)
        zf.writestr(duplicate_name, info_tar)

    with pytest.raises(LookupError, match="duplicate") as exc_info:
        ps.stream_conda_info(duplicate_package)

    message = str(exc_info.value)
    assert "central directory entry 0" in message
    assert "central directory entry 1" in message
