"""Bounded, verifiable recovery for interrupted HDF5 SWMR writers.

The recovery protocol uses three small sidecar records next to the NetCDF
file:

* ``<file>.swmr.lock`` is an advisory ``flock`` held by a live managed writer;
* ``<file>.swmr-lease.json`` identifies the writer generation and PID;
* ``<file>.swmr-state.json`` records the last published watermark and any
  unfinished batch.

The verification cycle only reads the HDF5 superblock prefix and those small
metadata records.  It never traverses or reads the array payload of a large
archive.  A stale SWMR consistency flag is cleared with a metadata-only
superblock update (or ``h5clear -s`` when available), after an independent
check that no write holder is still alive.
"""

from __future__ import annotations

import ctypes
import dataclasses
import errno
import json
import os
import shutil
import socket
import struct
import subprocess
import sys
import time
import uuid
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

try:
    import fcntl
except ImportError:  # pragma: no cover - POSIX-only locking
    fcntl = None  # type: ignore[assignment]


SCHEMA_VERSION = "h5netcdf.swmr-recovery/1"
DEFAULT_MAX_EXTRA_READ_BYTES = 512 * 1024
SUPERBLOCK_PROBE_BYTES = 1024
STATE_MAX_BYTES = 64 * 1024
LEASE_MAX_BYTES = 16 * 1024

STATUS_HEALTHY = "healthy"
STATUS_STALE = "stale_writer"
STATUS_ACTIVE = "active_writer"
STATUS_RECOVERED = "recovered"
STATUS_UNVERIFIABLE = "unverifiable"


class SWMRRecoveryError(RuntimeError):
    """Base class for SWMR recovery failures."""


class ActiveSWMRWriterError(SWMRRecoveryError):
    """A live writer or write holder still owns the archive."""


class SWMRVerificationError(SWMRRecoveryError):
    """The available evidence is insufficient to approve recovery."""


class SWMRReadBudgetExceeded(SWMRRecoveryError):
    """Verification attempted to read more than the bounded metadata budget."""


@dataclasses.dataclass
class ReadBudget:
    """Account for explicit recovery reads outside the HDF5 library."""

    limit: int
    bytes_read: int = 0
    read_calls: int = 0

    def add(self, byte_count: int) -> None:
        if byte_count < 0:
            raise ValueError("byte_count must be non-negative")
        self.bytes_read += byte_count
        self.read_calls += 1
        if self.bytes_read > self.limit:
            raise SWMRReadBudgetExceeded(
                f"recovery verification read {self.bytes_read} bytes, "
                f"exceeding the {self.limit}-byte extra-read limit"
            )


@dataclasses.dataclass
class RecoveryReport:
    """Machine-checkable result of one recovery verification cycle."""

    path: str
    status: str
    recoverable: bool
    verification_cycles: int = 1
    extra_bytes_read: int = 0
    read_calls: int = 0
    max_extra_read_bytes: int = DEFAULT_MAX_EXTRA_READ_BYTES
    generation: int | None = None
    hdf5_superblock: dict[str, Any] = dataclasses.field(default_factory=dict)
    holders: dict[str, dict[str, Any]] = dataclasses.field(default_factory=dict)
    lease: dict[str, Any] | None = None
    state: dict[str, Any] | None = None
    committed: dict[str, Any] | None = None
    pending: dict[str, Any] | None = None
    reasons: list[str] = dataclasses.field(default_factory=list)
    checked_at: float = dataclasses.field(default_factory=time.time)
    details: dict[str, Any] = dataclasses.field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return dataclasses.asdict(self)


@dataclasses.dataclass
class FlagClearResult:
    """Result of clearing a stale HDF5 consistency status."""

    changed: bool
    method: str
    bytes_written: int = 0
    message: str = ""

    def to_dict(self) -> dict[str, Any]:
        return dataclasses.asdict(self)


def _state_path(path: os.PathLike[str] | str) -> Path:
    return Path(str(path) + ".swmr-state.json")


def _lease_path(path: os.PathLike[str] | str) -> Path:
    return Path(str(path) + ".swmr-lease.json")


def _lock_path(path: os.PathLike[str] | str) -> Path:
    return Path(str(path) + ".swmr.lock")


def _recovery_marker_path(path: os.PathLike[str] | str) -> Path:
    return Path(str(path) + ".swmr-recovery.json")


def _atomic_json(path: Path, payload: Mapping[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(f".{path.name}.{os.getpid()}.{uuid.uuid4().hex[:8]}.tmp")
    try:
        with open(temporary, "w", encoding="utf-8") as handle:
            json.dump(payload, handle, ensure_ascii=False, sort_keys=True)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, path)
        try:
            directory_fd = os.open(path.parent, os.O_RDONLY)
            try:
                os.fsync(directory_fd)
            finally:
                os.close(directory_fd)
        except OSError:
            # Directory fsync is best effort on platforms that do not support it.
            pass
    finally:
        try:
            temporary.unlink()
        except FileNotFoundError:
            pass


def _read_json_sidecar(
    path: Path, budget: ReadBudget, max_bytes: int
) -> dict[str, Any] | None:
    if not path.is_file():
        return None
    with open(path, "rb") as handle:
        data = handle.read(max_bytes + 1)
    budget.add(len(data))
    if len(data) > max_bytes:
        raise SWMRVerificationError(
            f"sidecar metadata {path} exceeds the {max_bytes}-byte bound"
        )
    try:
        value = json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise SWMRVerificationError(
            f"invalid recovery metadata in {path}: {exc}"
        ) from exc
    if not isinstance(value, dict):
        raise SWMRVerificationError(f"recovery metadata in {path} is not a JSON object")
    return value


def _read_prefix(path: Path, budget: ReadBudget, size: int) -> bytes:
    with open(path, "rb") as handle:
        data = handle.read(size)
    budget.add(len(data))
    return data


_LOOKUP3_FUNCTION: Any | None = None


def _hdf5_lookup3(data: bytes) -> int:
    """Compute HDF5's metadata checksum using the loaded HDF5 library."""
    global _LOOKUP3_FUNCTION
    if _LOOKUP3_FUNCTION is None:
        library: ctypes.CDLL | None = None
        try:
            library = ctypes.CDLL(None)
            getattr(library, "H5_checksum_lookup3")
        except (AttributeError, OSError):
            library = None

        if library is None:
            import h5py

            h5py_directory = Path(h5py.__file__).parent
            candidates = list(h5py_directory.glob(".dylibs/libhdf5*.dylib"))
            candidates.extend(h5py_directory.glob(".libs/libhdf5*.so"))
            candidates.extend(h5py_directory.glob("libhdf5*.so*"))
            for candidate in candidates:
                try:
                    candidate_library = ctypes.CDLL(str(candidate))
                    getattr(candidate_library, "H5_checksum_lookup3")
                    library = candidate_library
                    break
                except (AttributeError, OSError):
                    continue

        if library is None:
            raise SWMRRecoveryError("HDF5 lookup3 checksum symbol is unavailable")
        function = library.H5_checksum_lookup3
        function.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_uint32]
        function.restype = ctypes.c_uint32
        _LOOKUP3_FUNCTION = function
    buffer = ctypes.create_string_buffer(bytes(data))
    return int(_LOOKUP3_FUNCTION(ctypes.cast(buffer, ctypes.c_void_p), len(data), 0))


def _parse_superblock(data: bytes) -> dict[str, Any]:
    signature = b"\x89HDF\r\n\x1a\n"
    if data[:8] != signature:
        raise SWMRVerificationError("path is not an HDF5/NetCDF file")

    info: dict[str, Any] = {"signature_valid": True, "version": data[8]}
    version = data[8]

    if version == 3 and len(data) >= 48:
        checksum = struct.unpack_from("<I", data, 44)[0]
        info.update(
            {
                "flag_offset": 11,
                "flag_width": 1,
                "status": data[11],
                "offset_size": data[9],
                "length_size": data[10],
                "checksum_offset": 44,
                "checksum": checksum,
                "checksum_valid": _hdf5_lookup3(data[:44]) == checksum,
            }
        )
    elif version in (0, 1) and len(data) >= 24:
        flags = struct.unpack_from("<I", data, 20)[0]
        info.update(
            {
                "flag_offset": 20,
                "flag_width": 4,
                "status": flags,
                "offset_size": data[13],
                "length_size": data[14],
            }
        )
    elif version == 2 and len(data) >= 60:
        offset_size = data[13] or 8
        checksum_offset = 24 + 4 * offset_size
        flags = struct.unpack_from("<I", data, 20)[0]
        checksum = struct.unpack_from("<I", data, checksum_offset)[0]
        info.update(
            {
                "flag_offset": 20,
                "flag_width": 4,
                "status": flags,
                "offset_size": offset_size,
                "length_size": data[14],
                "checksum_offset": checksum_offset,
                "checksum": checksum,
                "checksum_valid": _hdf5_lookup3(data[:checksum_offset]) == checksum,
            }
        )
    else:
        info["layout_supported"] = False
        return info

    info["layout_supported"] = True
    info["stale_status_present"] = bool(info["status"])
    return info


class _FileLock:
    def __init__(self, path: Path):
        self.path = path
        self.fd: int | None = None

    def acquire(self, blocking: bool = True) -> _FileLock:
        if fcntl is None:
            raise SWMRRecoveryError("advisory file locking requires POSIX")
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.fd = os.open(self.path, os.O_RDWR | os.O_CREAT, 0o600)
        flags = fcntl.LOCK_EX
        if not blocking:
            flags |= fcntl.LOCK_NB
        try:
            fcntl.flock(self.fd, flags)
        except OSError as exc:
            os.close(self.fd)
            self.fd = None
            if exc.errno in (errno.EAGAIN, errno.EACCES):
                raise ActiveSWMRWriterError(
                    f"another managed SWMR writer holds {self.path}"
                ) from exc
            raise
        return self

    def release(self) -> None:
        if self.fd is None:
            return
        try:
            if fcntl is not None:
                fcntl.flock(self.fd, fcntl.LOCK_UN)
        finally:
            os.close(self.fd)
            self.fd = None

    def __enter__(self) -> _FileLock:
        return self.acquire(True)

    def __exit__(self, exc_type: Any, exc: Any, traceback: Any) -> None:
        self.release()


def _managed_lock_held(path: Path) -> bool:
    lock_path = _lock_path(path)
    if not lock_path.is_file():
        return False
    lock = _FileLock(lock_path)
    try:
        lock.acquire(blocking=False)
    except ActiveSWMRWriterError:
        return True
    else:
        lock.release()
        return False


def _pid_is_alive(pid: int) -> bool:
    if pid <= 0:
        return False
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError:
        return False
    return True


def _same_file_path(link_target: str, target: Path) -> bool:
    try:
        return Path(link_target).resolve(strict=False) == target
    except OSError:
        return Path(link_target) == target


def _linux_fd_access(pid: int, fd_name: str) -> int | None:
    fdinfo = Path(f"/proc/{pid}/fdinfo/{fd_name}")
    try:
        text = fdinfo.read_text(encoding="utf-8")
    except OSError:
        return None
    for line in text.splitlines():
        if line.startswith("flags:"):
            try:
                return int(line.split(":", 1)[1].strip(), 16) & 3
            except ValueError:
                return None
    return None


def _find_linux_write_holders(target: Path) -> dict[str, dict[str, Any]]:
    holders: dict[str, dict[str, Any]] = {}
    try:
        proc_entries = list(os.scandir("/proc"))
    except OSError:
        return holders
    current_pid = os.getpid()
    for proc_entry in proc_entries:
        if not proc_entry.name.isdigit():
            continue
        pid = int(proc_entry.name)
        if pid == current_pid:
            continue
        fd_directory = Path(proc_entry.path) / "fd"
        try:
            fd_entries = list(os.scandir(fd_directory))
        except OSError:
            continue
        for fd_entry in fd_entries:
            try:
                link_target = os.readlink(fd_entry.path)
            except OSError:
                continue
            if not _same_file_path(link_target, target):
                continue
            access = _linux_fd_access(pid, fd_entry.name)
            if access == os.O_RDONLY:
                continue
            holders[str(pid)] = {
                "pid": pid,
                "fd": fd_entry.name,
                "access": "write" if access in (os.O_WRONLY, os.O_RDWR) else "unknown",
                "method": "/proc/fd",
            }
    return holders


def _find_lsof_write_holders(path: Path) -> dict[str, dict[str, Any]]:
    lsof = shutil.which("lsof")
    if lsof is None and Path("/usr/sbin/lsof").is_file():
        lsof = "/usr/sbin/lsof"
    if lsof is None:
        return {}
    try:
        process = subprocess.run(
            [lsof, "-F", "pfan", "--", str(path)],
            check=False,
            capture_output=True,
            text=True,
            timeout=2.0,
        )
    except (OSError, subprocess.SubprocessError):
        return {}

    holders: dict[str, dict[str, Any]] = {}
    pid: int | None = None
    fd: str | None = None
    access = ""
    for line in process.stdout.splitlines():
        if not line:
            continue
        field, value = line[0], line[1:]
        if field == "p":
            pid = int(value)
            fd = None
            access = ""
        elif field == "f":
            fd = value
        elif field == "a":
            access = value
        elif field == "n" and pid is not None:
            if not access.startswith(("w", "u")):
                continue
            try:
                matches = Path(value).resolve(strict=False) == path
            except OSError:
                matches = value == str(path)
            if matches:
                holders[str(pid)] = {
                    "pid": pid,
                    "fd": fd,
                    "access": access,
                    "method": "lsof",
                }
    return holders


def _find_write_holders(path: Path) -> dict[str, dict[str, Any]]:
    if sys.platform.startswith("linux"):
        return _find_linux_write_holders(path.resolve(strict=False))
    return _find_lsof_write_holders(path.resolve(strict=False))


def inspect_swmr(
    path: os.PathLike[str] | str,
    *,
    max_extra_read_bytes: int = DEFAULT_MAX_EXTRA_READ_BYTES,
) -> RecoveryReport:
    """Run exactly one bounded verification cycle without modifying the file."""
    archive = Path(path).expanduser()
    if not archive.is_file():
        raise FileNotFoundError(f"NetCDF/HDF5 archive does not exist: {archive}")

    budget = ReadBudget(max_extra_read_bytes)
    reasons: list[str] = []
    try:
        header = _read_prefix(archive, budget, SUPERBLOCK_PROBE_BYTES)
        superblock = _parse_superblock(header)
    except SWMRRecoveryError as exc:
        return RecoveryReport(
            path=str(archive),
            status=STATUS_UNVERIFIABLE,
            recoverable=False,
            extra_bytes_read=budget.bytes_read,
            read_calls=budget.read_calls,
            max_extra_read_bytes=max_extra_read_bytes,
            reasons=[str(exc)],
        )

    state = _read_json_sidecar(_state_path(archive), budget, STATE_MAX_BYTES)
    lease = _read_json_sidecar(_lease_path(archive), budget, LEASE_MAX_BYTES)
    lock_held = _managed_lock_held(archive)
    holders = _find_write_holders(archive)

    if lock_held:
        reasons.append("managed SWMR writer lock is held")
    for holder in holders.values():
        reasons.append(f"live write holder pid={holder['pid']} via {holder['method']}")

    committed = state.get("committed") if isinstance(state, dict) else None
    pending = state.get("pending") if isinstance(state, dict) else None
    generation = state.get("generation") if isinstance(state, dict) else None
    if not isinstance(generation, int):
        generation = lease.get("generation") if isinstance(lease, dict) else None
    if not isinstance(generation, int):
        generation = None

    active = bool(lock_held or holders)
    stale_status = bool(superblock.get("stale_status_present"))
    supported = bool(superblock.get("layout_supported"))

    if active:
        status = STATUS_ACTIVE
        recoverable = False
    elif stale_status:
        status = STATUS_STALE
        recoverable = supported or bool(shutil.which("h5clear"))
        if not recoverable:
            reasons.append("unsupported superblock layout and h5clear is unavailable")
    elif state and state.get("status") == "recovered":
        status = STATUS_RECOVERED
        recoverable = True
    else:
        status = STATUS_HEALTHY
        recoverable = True

    if lease and lease.get("status") in {"active", "starting"}:
        lease_pid = lease.get("pid")
        if isinstance(lease_pid, int) and _pid_is_alive(lease_pid) and not active:
            reasons.append("lease reports an alive writer without a detected handle")

    return RecoveryReport(
        path=str(archive),
        status=status,
        recoverable=recoverable,
        extra_bytes_read=budget.bytes_read,
        read_calls=budget.read_calls,
        max_extra_read_bytes=max_extra_read_bytes,
        generation=generation,
        hdf5_superblock=superblock,
        holders=holders,
        lease=lease,
        state=state,
        committed=committed,
        pending=pending,
        reasons=reasons,
    )


def _write_prefix_bytes(path: Path, data: bytes, offset: int) -> None:
    with open(path, "r+b") as handle:
        handle.seek(offset)
        handle.write(data)
        handle.flush()
        os.fsync(handle.fileno())


def _clear_superblock_native(path: Path) -> FlagClearResult:
    budget = ReadBudget(DEFAULT_MAX_EXTRA_READ_BYTES)
    data = bytearray(_read_prefix(path, budget, SUPERBLOCK_PROBE_BYTES))
    info = _parse_superblock(bytes(data))
    version = info["version"]

    if version == 3:
        if len(data) < 48:
            raise SWMRVerificationError("truncated HDF5 version-3 superblock")
        data[11] = 0
        checksum = _hdf5_lookup3(bytes(data[:44]))
        struct.pack_into("<I", data, 44, checksum)
        _write_prefix_bytes(path, bytes(data[:48]), 0)
        return FlagClearResult(True, "native-superblock-v3", 48)

    if version in (0, 1):
        struct.pack_into("<I", data, 20, 0)
        _write_prefix_bytes(path, bytes(data[20:24]), 20)
        return FlagClearResult(True, f"native-superblock-v{version}", 4)

    if version == 2:
        offset_size = info.get("offset_size") or data[13] or 8
        checksum_offset = 24 + 4 * offset_size
        if len(data) < checksum_offset + 4:
            raise SWMRVerificationError("truncated HDF5 version-2 superblock")
        struct.pack_into("<I", data, 20, 0)
        checksum = _hdf5_lookup3(bytes(data[:checksum_offset]))
        struct.pack_into("<I", data, checksum_offset, checksum)
        _write_prefix_bytes(path, bytes(data[: checksum_offset + 4]), 0)
        return FlagClearResult(
            True,
            f"native-superblock-v2-checksum@{checksum_offset}",
            checksum_offset + 4,
        )

    raise SWMRVerificationError(f"unsupported HDF5 superblock version {version}")


def clear_stale_swmr_flags(
    path: os.PathLike[str] | str, report: RecoveryReport | None = None
) -> FlagClearResult:
    """Clear stale HDF5 write/SWMR consistency flags after safety verification."""
    archive = Path(path).expanduser()
    if report is None:
        report = inspect_swmr(archive)
    if report.status == STATUS_ACTIVE:
        raise ActiveSWMRWriterError("refusing to clear flags while a writer is active")
    if not report.hdf5_superblock.get("stale_status_present"):
        return FlagClearResult(False, "not-needed")

    h5clear = shutil.which("h5clear")
    if h5clear is not None:
        process = subprocess.run(
            [h5clear, "-s", str(archive)],
            check=False,
            capture_output=True,
            text=True,
            timeout=10.0,
        )
        if process.returncode == 0:
            return FlagClearResult(
                True,
                "h5clear",
                0,
                (process.stdout + process.stderr).strip(),
            )
        native_error = f"h5clear failed: {process.stderr.strip()[:300]}"
    else:
        native_error = "h5clear executable not found"

    try:
        return _clear_superblock_native(archive)
    except SWMRRecoveryError as exc:
        raise SWMRRecoveryError(f"{native_error}; native clear failed: {exc}") from exc


def recover_archive(
    path: os.PathLike[str] | str,
    *,
    max_extra_read_bytes: int = DEFAULT_MAX_EXTRA_READ_BYTES,
) -> RecoveryReport:
    """Verify once, reject live writers, clear stale flags, and record generation."""
    report = inspect_swmr(path, max_extra_read_bytes=max_extra_read_bytes)
    if report.status == STATUS_ACTIVE:
        raise ActiveSWMRWriterError(
            "; ".join(report.reasons) or "old SWMR writer is still alive"
        )
    if report.status == STATUS_UNVERIFIABLE or not report.recoverable:
        raise SWMRVerificationError(
            "; ".join(report.reasons) or "archive cannot be safely recovered"
        )

    clear_result = clear_stale_swmr_flags(path, report)
    archive = Path(path).expanduser()
    state = dict(report.state or {})
    previous_generation = int(state.get("generation") or report.generation or 0)
    generation = previous_generation + 1
    now = time.time()
    state.update(
        {
            "schema": SCHEMA_VERSION,
            "generation": generation,
            "status": STATUS_RECOVERED,
            "updated_at": now,
            "committed": report.committed,
            "pending": report.pending,
        }
    )
    _atomic_json(_state_path(archive), state)

    marker = {
        "schema": SCHEMA_VERSION,
        "path": str(archive),
        "recovered_at": now,
        "generation": generation,
        "previous_generation": previous_generation,
        "verification_cycles": report.verification_cycles,
        "extra_bytes_read": report.extra_bytes_read,
        "clear": clear_result.to_dict(),
        "committed": report.committed,
        "pending": report.pending,
        "reasons": report.reasons,
    }
    _atomic_json(_recovery_marker_path(archive), marker)

    report.generation = generation
    report.state = state
    report.status = STATUS_RECOVERED
    report.recoverable = True
    report.details["flag_clear"] = clear_result.to_dict()
    report.details["recovery_marker"] = str(_recovery_marker_path(archive))
    return report


class RecoveredSWMRWriter:
    """A new SWMR writer admitted after one recovery verification cycle."""

    def __init__(
        self,
        path: Path,
        report: RecoveryReport,
        lock: _FileLock,
        file_obj: Any,
        generation: int,
        lease: dict[str, Any],
    ) -> None:
        self.path = path
        self.report = report
        self._lock = lock
        self._file = file_obj
        self.generation = generation
        self.lease = lease
        self._closed = False

    @classmethod
    def recover(
        cls,
        path: os.PathLike[str] | str,
        *,
        max_extra_read_bytes: int = DEFAULT_MAX_EXTRA_READ_BYTES,
        mode: str = "a",
        enable_swmr: bool = True,
        **file_kwargs: Any,
    ) -> RecoveredSWMRWriter:
        report = recover_archive(path, max_extra_read_bytes=max_extra_read_bytes)
        archive = Path(path).expanduser()
        lock = _FileLock(_lock_path(archive)).acquire(blocking=False)
        try:
            import h5netcdf

            # An already-open SWMR reader may retain HDF5's advisory lock.
            # The recovery lock plus the pre-admission liveness check provide
            # writer mutual exclusion, so the new generation does not need
            # HDF5's process-wide lock to conflict with that old reader.
            file_kwargs.setdefault("locking", False)
            if report.hdf5_superblock.get("version") == 3:
                # HDF5 2 writes SWMR-capable files with superblock v3.
                file_kwargs.setdefault("libver", "latest")
            file_obj = h5netcdf.File(archive, mode=mode, **file_kwargs)
            if enable_swmr:
                file_obj._h5file.swmr_mode = True

            now = time.time()
            lease = {
                "schema": SCHEMA_VERSION,
                "generation": report.generation,
                "pid": os.getpid(),
                "host": socket.gethostname(),
                "status": "active",
                "started_at": now,
                "heartbeat_at": now,
                "path": str(archive),
            }
            _atomic_json(_lease_path(archive), lease)
            state = dict(report.state or {})
            state.update(
                {
                    "schema": SCHEMA_VERSION,
                    "generation": report.generation,
                    "status": "active",
                    "updated_at": now,
                    "lease": lease,
                }
            )
            _atomic_json(_state_path(archive), state)
            return cls(
                archive, report, lock, file_obj, int(report.generation or 1), lease
            )
        except BaseException:
            lock.release()
            raise

    @property
    def file(self) -> Any:
        return self._file

    @property
    def closed(self) -> bool:
        return self._closed

    def flush(self) -> None:
        """Flush h5netcdf metadata and the underlying HDF5 file."""
        self._file.flush()
        h5file = getattr(self._file, "_h5file", None)
        if h5file is not None:
            h5file.flush()

    def begin_batch(self, batch_id: str, planned_watermark: Mapping[str, int]) -> None:
        state = dict(self.report.state or {})
        pending = {
            "batch_id": batch_id,
            "planned_watermark": dict(planned_watermark),
            "started_at": time.time(),
            "generation": self.generation,
        }
        state["pending"] = pending
        state["status"] = "active"
        state["updated_at"] = time.time()
        _atomic_json(_state_path(self.path), state)
        self.report.state = state
        self.report.pending = pending

    def publish_commit(
        self,
        batch_id: str | None,
        watermark: Mapping[str, int],
        *,
        records: int | None = None,
        digest: str | None = None,
        **details: Any,
    ) -> dict[str, Any]:
        """Durably publish the last verified batch boundary."""
        self.flush()
        committed = {
            "generation": self.generation,
            "batch_id": batch_id,
            "watermark": dict(watermark),
            "records": records,
            "digest": digest,
            "published_at": time.time(),
            **details,
        }
        state = dict(self.report.state or {})
        state.update(
            {
                "schema": SCHEMA_VERSION,
                "generation": self.generation,
                "status": "committed",
                "updated_at": time.time(),
                "committed": committed,
                "pending": None,
            }
        )
        _atomic_json(_state_path(self.path), state)
        self.report.state = state
        self.report.committed = committed
        self.report.pending = None
        return committed

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        try:
            self.flush()
        finally:
            try:
                self._file.close()
            finally:
                try:
                    state = (
                        _read_json_sidecar(
                            _state_path(self.path),
                            ReadBudget(STATE_MAX_BYTES),
                            STATE_MAX_BYTES,
                        )
                        or {}
                    )
                    state.update(
                        {
                            "schema": SCHEMA_VERSION,
                            "generation": self.generation,
                            "status": "closed",
                            "closed_at": time.time(),
                        }
                    )
                    _atomic_json(_state_path(self.path), state)
                    lease = (
                        _read_json_sidecar(
                            _lease_path(self.path),
                            ReadBudget(LEASE_MAX_BYTES),
                            LEASE_MAX_BYTES,
                        )
                        or self.lease
                    )
                    lease.update({"status": "closed", "closed_at": time.time()})
                    _atomic_json(_lease_path(self.path), lease)
                finally:
                    self._lock.release()

    def __enter__(self) -> RecoveredSWMRWriter:
        return self

    def __exit__(self, exc_type: Any, exc: Any, traceback: Any) -> None:
        self.close()


def recover_swmr(path: os.PathLike[str] | str, **kwargs: Any) -> RecoveredSWMRWriter:
    """Verify and recover an archive, then admit one new SWMR writer."""
    return RecoveredSWMRWriter.recover(path, **kwargs)


def main(argv: Sequence[str] | None = None) -> int:
    import argparse

    parser = argparse.ArgumentParser(
        prog="python -m h5netcdf.swmr_recovery",
        description="Automatically verify and recover an interrupted SWMR NetCDF archive.",
    )
    parser.add_argument("path", help="Path to the NetCDF/HDF5 archive")
    action = parser.add_mutually_exclusive_group()
    action.add_argument(
        "--inspect", action="store_true", help="run one bounded verification only"
    )
    action.add_argument(
        "--recover",
        action="store_true",
        help="verify, reject live writers, and clear stale SWMR status",
    )
    parser.add_argument(
        "--max-read-bytes",
        type=int,
        default=DEFAULT_MAX_EXTRA_READ_BYTES,
        help="maximum explicit metadata bytes read before approval (default: 524288)",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="emit the machine-readable JSON report (default output format)",
    )
    args = parser.parse_args(argv)

    try:
        if args.recover:
            report = recover_archive(
                args.path, max_extra_read_bytes=args.max_read_bytes
            )
        else:
            report = inspect_swmr(args.path, max_extra_read_bytes=args.max_read_bytes)
    except ActiveSWMRWriterError as exc:
        payload = {
            "ok": False,
            "status": STATUS_ACTIVE,
            "error": type(exc).__name__,
            "message": str(exc),
        }
        print(json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True))
        return 2
    except SWMRRecoveryError as exc:
        payload = {
            "ok": False,
            "status": STATUS_UNVERIFIABLE,
            "error": type(exc).__name__,
            "message": str(exc),
        }
        print(json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True))
        return 3

    payload = report.to_dict()
    payload["ok"] = report.status not in {STATUS_ACTIVE, STATUS_UNVERIFIABLE}
    print(json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True))
    return 0 if payload["ok"] else 2


if __name__ == "__main__":
    raise SystemExit(main())
