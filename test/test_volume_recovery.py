"""Retryable reads when a multi-volume archive part is unavailable."""

import hashlib
import shutil
from pathlib import Path

import pytest

import rarfile


VOLS = ("part1", "part2", "part3")
BOUNDARY = 98486
NAMES = ["rar5-vols.%s.rar" % part for part in VOLS]
MEMBER = "vols/bigfile.txt"
OTHER = "vols/smallfile.txt"


def _copy_archive(tmp_path: Path) -> tuple[Path, dict[str, Path]]:
    src = Path("test/files")
    paths = {}
    for name in NAMES:
        dst = tmp_path / name
        shutil.copyfile(src / name, dst)
        paths[name] = dst
    return paths[NAMES[0]], paths


def _expected(path: Path, member: str = MEMBER) -> bytes:
    with rarfile.RarFile(path) as rf:
        return rf.read(member)


def test_missing_volume_recovers_at_delivered_offset(tmp_path: Path) -> None:
    first, paths = _copy_archive(tmp_path)
    expected = _expected(first)
    with rarfile.RarFile(first) as rf:
        with rf.open(MEMBER) as f:
            head = f.read(BOUNDARY)
            missing = paths[NAMES[1]]
            hidden = missing.with_suffix(".hidden")
            shutil.move(missing, hidden)
            try:
                with pytest.raises(rarfile.VolumeUnavailable):
                    f.read(12)
                assert f.tell() == BOUNDARY
            finally:
                shutil.move(hidden, missing)

            middle = f.read(12)
            tail = f.read()

    data = head + middle + tail
    assert len(data) == len(expected)
    assert hashlib.sha256(data).digest() == hashlib.sha256(expected).digest()
    assert data == expected


@pytest.mark.parametrize("wrong_part", [0, 2])
def test_wrong_same_name_volume_can_be_replaced(tmp_path: Path, wrong_part: int) -> None:
    first, paths = _copy_archive(tmp_path)
    expected = _expected(first)
    with rarfile.RarFile(first) as rf:
        with rf.open(MEMBER) as f:
            head = f.read(BOUNDARY)
            missing = paths[NAMES[1]]
            saved = missing.with_suffix(".saved")
            shutil.move(missing, saved)
            shutil.copyfile(paths[NAMES[wrong_part]], missing)
            try:
                with pytest.raises(rarfile.BadRarFile):
                    f.read(12)
                assert f.tell() == BOUNDARY
            finally:
                missing.unlink()
                shutil.move(saved, missing)

            middle = f.read(12)
            tail = f.read()

    assert head + middle + tail == expected


def test_corrupt_last_volume_is_reported(tmp_path: Path) -> None:
    first, paths = _copy_archive(tmp_path)
    last = paths[NAMES[2]]
    payload = bytearray(last.read_bytes())
    payload[176] ^= 0xFF
    last.write_bytes(payload)

    with rarfile.RarFile(first) as rf:
        with rf.open(MEMBER) as f:
            f.read(BOUNDARY)
            f.read(98491)
            with pytest.raises(rarfile.BadRarFile):
                f.read()


def test_open_with_missing_volume_uses_final_checksum(tmp_path: Path) -> None:
    first, paths = _copy_archive(tmp_path)
    missing = paths[NAMES[1]]
    hidden = missing.with_suffix(".hidden")
    shutil.move(missing, hidden)
    try:
        # The initial parse cannot see the rest of the member.
        rf = rarfile.RarFile(first)
        assert rf.strerror() is not None
        with rf.open(MEMBER) as f:
            head = f.read(BOUNDARY)
            with pytest.raises(rarfile.VolumeUnavailable):
                f.read(12)
            shutil.move(hidden, missing)
            middle = f.read(12)
            tail = f.read()
        expected = _expected(first)
        assert head + middle + tail == expected
        assert rf.read(OTHER) == _expected(first, OTHER)
    finally:
        if hidden.exists():
            shutil.move(hidden, missing)


def test_other_member_readable_after_retry(tmp_path: Path) -> None:
    first, paths = _copy_archive(tmp_path)
    with rarfile.RarFile(first) as rf:
        expected_other = rf.read(OTHER)
        with rf.open(MEMBER) as f:
            f.read(BOUNDARY)
            missing = paths[NAMES[1]]
            hidden = missing.with_suffix(".hidden")
            shutil.move(missing, hidden)
            try:
                with pytest.raises(rarfile.VolumeUnavailable):
                    f.read(12)
            finally:
                shutil.move(hidden, missing)
            f.read(12)
            f.read()

        assert rf.read(OTHER) == expected_other
