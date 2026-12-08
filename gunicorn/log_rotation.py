#
# This file is part of gunicorn released under the MIT license.
# See the NOTICE for more information.

"""Coordination for verifiable live log rotation.

SIGUSR1 reopens log handlers independently in the master and every worker.
The coordinator gives each rotation a stable identity and a small on-disk
barrier.  A caller can wait until every worker that was active when the
rotation started has switched its file handlers and written an acknowledgement.

The coordination directory is private to the master and is inherited through
the environment by workers forked from it.  It contains only small JSON
receipts; log data itself is never copied through it.
"""

from __future__ import annotations

import json
import os
import tempfile
import threading
import time
import uuid
from pathlib import Path
from typing import Any


ROTATION_DIR_ENV = "GUNICORN_LOG_ROTATION_DIR"
DEFAULT_ROTATION_TIMEOUT = 20.0
POLL_INTERVAL = 0.02


def rotation_root(master_pid: int | None = None) -> Path:
    """Return the deterministic fallback coordination directory."""
    pid = master_pid if master_pid is not None else os.getpid()
    return Path(tempfile.gettempdir()) / f"gunicorn-log-rotation-{pid}"


def write_json_atomic(path: Path, data: dict[str, Any]) -> None:
    """Write JSON atomically with owner-only permissions."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temporary_name = tempfile.mkstemp(
        prefix=f".{path.name}.", dir=str(path.parent)
    )
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            json.dump(data, stream, sort_keys=True, separators=(",", ":"))
            stream.flush()
            os.fsync(stream.fileno())
        os.chmod(temporary_name, 0o600)
        os.replace(temporary_name, path)
    except BaseException:
        try:
            os.unlink(temporary_name)
        except OSError:
            pass
        raise


def process_is_alive(pid: int) -> bool:
    """Return whether a process exists, without signalling it."""
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError:
        return True
    return True


class RotationRecord:
    """One rotation request and its receipt directory."""

    def __init__(self, directory: Path, data: dict[str, Any]):
        self.dir = directory
        self.data = data

    @property
    def rotation_id(self) -> str:
        return str(self.data["rotation_id"])

    @property
    def sequence(self) -> int:
        return int(self.data["sequence"])

    @property
    def request_path(self) -> Path:
        return self.dir / "request.json"

    @property
    def ack_dir(self) -> Path:
        return self.dir / "acks"

    @property
    def completed_path(self) -> Path:
        return self.dir / "completed.json"

    @property
    def timeout_path(self) -> Path:
        return self.dir / "timeout.json"


class LogRotationCoordinator:
    """Master-side rotation barrier state."""

    def __init__(self, root: str | os.PathLike[str] | None = None):
        if root is None:
            root = Path(tempfile.mkdtemp(
                prefix=f"gunicorn-log-rotation-{os.getpid()}-"
            ))
        self.root = Path(root)
        self.root.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(self.root, 0o700)
        except OSError:
            pass
        self._sequence = self._read_sequence()
        self._lock = threading.Lock()

    def _read_sequence(self) -> int:
        try:
            return int((self.root / "sequence").read_text(encoding="utf-8").strip())
        except (OSError, ValueError):
            return 0

    def _next_sequence(self) -> int:
        self._sequence += 1
        write_json_atomic(
            self.root / "sequence.json",
            {"sequence": self._sequence},
        )
        (self.root / "sequence").write_text(
            str(self._sequence), encoding="utf-8"
        )
        os.chmod(self.root / "sequence", 0o600)
        return self._sequence

    def begin(
        self,
        *,
        reason: str,
        worker_pids: list[int],
        targets: list[dict[str, Any]] | None = None,
    ) -> RotationRecord:
        """Create a new rotation request before signalling workers."""
        with self._lock:
            sequence = self._next_sequence()
            rotation_id = (
                f"{time.strftime('%Y%m%d%H%M%S')}-{os.getpid()}-"
                f"{sequence}-{uuid.uuid4().hex[:8]}"
            )
            directory = self.root / "rotations" / rotation_id
            ack_directory = directory / "acks"
            ack_directory.mkdir(parents=True, exist_ok=True)
            try:
                os.chmod(directory, 0o700)
                os.chmod(ack_directory, 0o700)
            except OSError:
                pass

            data = {
                "rotation_id": rotation_id,
                "sequence": sequence,
                "reason": reason,
                "master_pid": os.getpid(),
                "created_at": time.time(),
                "expected_worker_pids": [int(pid) for pid in worker_pids],
                "targets": targets or [],
                "status": "requested",
            }
            write_json_atomic(directory / "request.json", data)
            write_json_atomic(self.root / "current.json", {
                "rotation_id": rotation_id,
                "sequence": sequence,
                "path": str(directory),
            })
            return RotationRecord(directory, data)

    def write_ack(
        self,
        record: RotationRecord,
        pid: int,
        role: str,
        report: dict[str, Any] | None = None,
        extra: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Write a process acknowledgement for a rotation."""
        payload = {
            "rotation_id": record.rotation_id,
            "sequence": record.sequence,
            "pid": int(pid),
            "role": role,
            "acked_at": time.time(),
            "monotonic": time.monotonic(),
            "report": report or {},
        }
        if extra:
            payload.update(extra)
        write_json_atomic(record.ack_dir / f"{int(pid)}.json", payload)
        return payload

    def read_acks(self, record: RotationRecord) -> dict[int, dict[str, Any]]:
        """Read all currently available acknowledgements."""
        acks: dict[int, dict[str, Any]] = {}
        for path in record.ack_dir.glob("*.json"):
            try:
                ack = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                continue
            pid = ack.get("pid")
            if isinstance(pid, int):
                acks[pid] = ack
        return acks

    def wait_for_completion(
        self,
        record: RotationRecord,
        arbiter: Any | None = None,
        timeout: float = DEFAULT_ROTATION_TIMEOUT,
        poll_interval: float = POLL_INTERVAL,
    ) -> dict[str, Any]:
        """Wait for every still-managed worker to acknowledge the rotation."""
        deadline = time.monotonic() + timeout
        required = set(record.data["expected_worker_pids"])
        departed: set[int] = set()
        acks: dict[int, dict[str, Any]] = {}

        while True:
            acks = self.read_acks(record)
            for pid in list(required):
                ack = acks.get(pid)
                if ack is not None and ack.get("rotation_id") == record.rotation_id:
                    required.remove(pid)
                    continue

                managed = True
                if arbiter is not None:
                    try:
                        managed = pid in list(arbiter.WORKERS.keys())
                    except Exception:  # pragma: no cover - defensive race guard
                        managed = True

                if not managed or not process_is_alive(pid):
                    required.remove(pid)
                    departed.add(pid)

            if not required:
                return self._finalize(
                    record, acks, departed, "completed"
                )

            if time.monotonic() >= deadline:
                return self._finalize(
                    record,
                    acks,
                    departed,
                    "timeout",
                    pending=sorted(required),
                )

            time.sleep(poll_interval)

    def _finalize(
        self,
        record: RotationRecord,
        acks: dict[int, dict[str, Any]],
        departed: set[int],
        status: str,
        pending: list[int] | None = None,
    ) -> dict[str, Any]:
        worker_pids = record.data["expected_worker_pids"]
        result = {
            "status": status,
            "success": status == "completed",
            "rotation_id": record.rotation_id,
            "sequence": record.sequence,
            "completed_at": time.time(),
            "master_pid": record.data["master_pid"],
            "expected_worker_pids": worker_pids,
            "acknowledged_workers": [
                acks[pid] for pid in sorted(worker_pids) if pid in acks
            ],
            "master_ack": acks.get(int(record.data["master_pid"])),
            "departed_workers": sorted(departed),
            "pending_pids": pending or [],
            "rotation_dir": str(record.dir),
            "completion_file": str(
                record.completed_path if status == "completed"
                else record.timeout_path
            ),
        }
        terminal_path = (
            record.completed_path if status == "completed" else record.timeout_path
        )
        write_json_atomic(terminal_path, result)
        write_json_atomic(self.root / "latest.json", result)
        if status == "completed":
            write_json_atomic(self.root / "latest-completed.json", result)
        return result

    def status(self, rotation_id: str | None = None) -> dict[str, Any]:
        """Return the latest rotation status or one requested rotation."""
        if rotation_id is None:
            try:
                current = json.loads((self.root / "current.json").read_text())
                rotation_id = current["rotation_id"]
            except (OSError, ValueError, KeyError):
                return {"enabled": True, "rotations_root": str(self.root)}

        directory = self.root / "rotations" / rotation_id
        request_path = directory / "request.json"
        try:
            request = json.loads(request_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return {
                "enabled": True,
                "rotation_id": rotation_id,
                "found": False,
                "rotations_root": str(self.root),
            }

        terminal = None
        for name in ("completed.json", "timeout.json"):
            path = directory / name
            if path.exists():
                try:
                    terminal = json.loads(path.read_text(encoding="utf-8"))
                except json.JSONDecodeError:
                    terminal = None
                break

        record = RotationRecord(directory, request)
        return {
            "enabled": True,
            "rotation": request,
            "acks": list(self.read_acks(record).values()),
            "result": terminal,
            "rotations_root": str(self.root),
        }

    def wait_for_rotation(
        self,
        rotation_id: str | None = None,
        arbiter: Any | None = None,
        timeout: float = DEFAULT_ROTATION_TIMEOUT,
        after_sequence: int | None = None,
    ) -> dict[str, Any]:
        """Wait for the latest rotation, or one named by ``rotation_id``."""
        if rotation_id is None:
            deadline = time.monotonic() + timeout
            current_path = self.root / "current.json"
            while True:
                try:
                    current = json.loads(
                        current_path.read_text(encoding="utf-8")
                    )
                    sequence = int(current.get("sequence", 0))
                    if (
                        after_sequence is None
                        or sequence > int(after_sequence)
                    ):
                        rotation_id = current["rotation_id"]
                        break
                except (OSError, ValueError, KeyError, TypeError):
                    pass

                if time.monotonic() >= deadline:
                    raise RuntimeError(
                        "no matching log rotation has been started"
                    )
                time.sleep(POLL_INTERVAL)

            completion_timeout = max(0.1, deadline - time.monotonic())
        else:
            completion_timeout = timeout

        directory = self.root / "rotations" / rotation_id
        request = json.loads((directory / "request.json").read_text(encoding="utf-8"))
        record = RotationRecord(directory, request)
        return self.wait_for_completion(
            record, arbiter=arbiter, timeout=completion_timeout
        )


class WorkerRotationClient:
    """Worker-side discovery and acknowledgement of rotation requests."""

    def __init__(
        self,
        logger: Any,
        pid: int | None = None,
        ppid: int | None = None,
        root: str | os.PathLike[str] | None = None,
    ):
        self.logger = logger
        self.pid = int(pid if pid is not None else os.getpid())
        self.ppid = int(ppid if ppid is not None else os.getppid())
        root_value = root or os.environ.get(ROTATION_DIR_ENV)
        self.root = Path(root_value) if root_value else rotation_root(self.ppid)

    def process_pending(self) -> list[dict[str, Any]]:
        """Reopen for every unacknowledged request addressed to this worker."""
        if not self.root.is_dir():
            return []

        processed: list[dict[str, Any]] = []
        rotations_root = self.root / "rotations"
        if not rotations_root.is_dir():
            return []

        for request_path in sorted(rotations_root.glob("*/request.json")):
            try:
                request = json.loads(request_path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                continue

            expected_pids = request.get("expected_worker_pids", [])
            if self.pid not in expected_pids:
                continue

            ack_path = request_path.parent / "acks" / f"{self.pid}.json"
            if ack_path.exists():
                continue

            report = self.logger.reopen_files(
                rotation_id=request["rotation_id"],
                generation=int(request["sequence"]),
            )
            ack = {
                "rotation_id": request["rotation_id"],
                "sequence": int(request["sequence"]),
                "pid": self.pid,
                "ppid": self.ppid,
                "role": "worker",
                "acked_at": time.time(),
                "monotonic": time.monotonic(),
                "report": report or {},
            }
            write_json_atomic(ack_path, ack)
            processed.append(ack)

        return processed
