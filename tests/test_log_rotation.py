#
# This file is part of gunicorn released under the MIT license.
# See the NOTICE for more information.

import datetime
import json
import os
import re
import signal
import time
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch
from concurrent.futures import ThreadPoolExecutor

import pytest

from gunicorn.config import Config
from gunicorn.ctl.handlers import CommandHandlers
from gunicorn.ctl.server import ControlSocketServer
from gunicorn.glogging import Logger
from gunicorn.log_rotation import (
    LogRotationCoordinator,
    WorkerRotationClient,
)


CORRELATION_RE = re.compile(r"gunicorn_correlation=(\{.*?\})")


class FakeLogger:
    def __init__(self):
        self.calls = []

    def reopen_files(self, rotation_id=None, generation=None):
        self.calls.append((rotation_id, generation))
        return {"handlers": [{"path": "access.log", "after_inode": 42}]}


class FakeArbiter:
    def __init__(self, pids):
        self.WORKERS = {pid: object() for pid in pids}


def test_coordinator_barrier_completes_after_worker_acks(tmp_path):
    coordinator = LogRotationCoordinator(tmp_path / "rotation")
    record = coordinator.begin(
        reason="test", worker_pids=[1001, 1002]
    )
    coordinator.write_ack(record, os.getpid(), "master", {"handlers": []})

    for pid in (1001, 1002):
        client = WorkerRotationClient(
            FakeLogger(),
            pid=pid,
            ppid=os.getpid(),
            root=coordinator.root,
        )
        acks = client.process_pending()
        assert len(acks) == 1
        assert acks[0]["rotation_id"] == record.rotation_id
        assert acks[0]["sequence"] == 1

    result = coordinator.wait_for_completion(
        record, arbiter=FakeArbiter([1001, 1002]), timeout=3
    )

    assert result["status"] == "completed"
    assert result["success"] is True
    assert {ack["pid"] for ack in result["acknowledged_workers"]} == {
        1001,
        1002,
    }
    assert result["master_ack"]["pid"] == os.getpid()
    assert Path(result["completion_file"]).exists()


def test_worker_client_ignores_other_pids_and_duplicate_signals(tmp_path):
    coordinator = LogRotationCoordinator(tmp_path / "rotation")
    record = coordinator.begin(reason="test", worker_pids=[7])
    logger = FakeLogger()

    other = WorkerRotationClient(
        logger, pid=8, ppid=os.getpid(), root=coordinator.root
    )
    assert other.process_pending() == []
    assert logger.calls == []

    worker = WorkerRotationClient(
        logger, pid=7, ppid=os.getpid(), root=coordinator.root
    )
    first = worker.process_pending()
    assert len(first) == 1
    assert logger.calls == [(record.rotation_id, record.sequence)]

    second = worker.process_pending()
    assert second == []
    assert len(logger.calls) == 1
    assert (record.ack_dir / "7.json").exists()


def test_access_log_trailer_uses_actual_generation(tmp_path):
    log_path = tmp_path / "access.log"
    cfg = Config()
    cfg.set("accesslog", str(log_path))
    logger = Logger(cfg)

    def log_request(request_id):
        response = SimpleNamespace(
            status="200 OK", response_length=2, headers=(), sent=2
        )
        request = SimpleNamespace(headers=())
        environ = {
            "REQUEST_METHOD": "GET",
            "RAW_URI": "/",
            "PATH_INFO": "/",
            "QUERY_STRING": "",
            "SERVER_PROTOCOL": "HTTP/1.1",
            "REMOTE_ADDR": "127.0.0.1",
            "HTTP_X_REQUEST_ID": request_id,
        }
        logger.access(
            response,
            request,
            environ,
            datetime.timedelta(milliseconds=5),
        )

    try:
        log_request("request-before")
        report = logger.reopen_files(
            rotation_id="rotation-2", generation=2
        )
        access_report = next(
            handler for handler in report["handlers"]
            if handler.get("logger") == "gunicorn.access"
        )
        assert access_report["path"] == str(log_path)
        assert logger.log_generation == 2

        log_request("request-after")
        lines = log_path.read_text(encoding="utf-8").splitlines()
        correlations = [
            json.loads(match.group(1))
            for line in lines
            for match in [CORRELATION_RE.search(line)]
            if match
        ]

        assert [item["request_id"] for item in correlations] == [
            "request-before",
            "request-after",
        ]
        assert [item["log_generation"] for item in correlations] == [0, 2]
        assert [item["rotation_id"] for item in correlations] == [
            "-",
            "rotation-2",
        ]
        assert all(item["pid"] == os.getpid() for item in correlations)
    finally:
        for handler in list(logger.access_log.handlers):
            logger.access_log.removeHandler(handler)
        for handler in list(logger.error_log.handlers):
            logger.error_log.removeHandler(handler)


def test_wait_for_rotation_can_require_newer_sequence(tmp_path):
    coordinator = LogRotationCoordinator(tmp_path / "rotation")
    first = coordinator.begin(reason="first", worker_pids=[])
    first_result = coordinator.wait_for_rotation(
        after_sequence=0, timeout=2
    )
    assert first_result["sequence"] == first.sequence

    second = coordinator.begin(reason="second", worker_pids=[])
    second_result = coordinator.wait_for_rotation(
        after_sequence=first.sequence, timeout=2
    )
    assert second_result["sequence"] == second.sequence

    with pytest.raises(RuntimeError, match="no matching"):
        coordinator.wait_for_rotation(
            after_sequence=second.sequence, timeout=0.05
        )


def test_reopen_command_can_wait_for_coordinated_rotation():
    arbiter = MagicMock()
    arbiter.pid = 12345
    arbiter.rotate_logs.return_value = {
        "status": "completed",
        "success": True,
        "rotation_id": "rot-1",
    }
    handlers = CommandHandlers(arbiter)

    result = handlers.reopen(wait=True, timeout=7)

    assert result["status"] == "completed"
    arbiter.rotate_logs.assert_called_once_with(
        wait=True,
        timeout=7,
        reason="control-reopen",
    )

    with patch("gunicorn.ctl.handlers.os.kill") as kill:
        immediate = handlers.reopen()

    assert immediate == {"status": "reopening"}
    kill.assert_called_once_with(12345, signal.SIGUSR1)


def test_rotation_command_parses_wait_options(tmp_path):
    arbiter = MagicMock()
    arbiter.rotate_logs.return_value = {"status": "completed"}
    server = ControlSocketServer(
        arbiter, str(tmp_path / "control.sock")
    )

    assert server._rotation_options([]) == (False, None)
    assert server._rotation_options([], default_wait=True) == (True, None)
    assert server._rotation_options(["--wait", "--timeout", "3"]) == (
        True,
        3.0,
    )

    server._execute_command(["rotate-logs", "--timeout", "2"])
    kwargs = arbiter.rotate_logs.call_args.kwargs
    assert kwargs["wait"] is True
    assert kwargs["timeout"] == 2.0

    server._execute_command(["reopen", "--wait"])
    kwargs = arbiter.rotate_logs.call_args.kwargs
    assert kwargs["wait"] is True
    assert kwargs["reason"] == "control-reopen"

    arbiter.wait_for_log_rotation.return_value = {"status": "completed"}
    server._execute_command([
        "rotation-wait", "rot-9", "--timeout", "2",
        "--after-sequence", "3",
    ])
    arbiter.wait_for_log_rotation.assert_called_once_with(
        "rot-9", timeout=2.0, after_sequence=3
    )

    assert ControlSocketServer._rotation_wait_args(
        ["--timeout=4", "rot-7"]
    ) == ("rot-7", 4.0, None)

    assert ControlSocketServer._rotation_wait_args(
        ["--after-sequence=5"]
    ) == (None, None, 5)

    server._execute_command(["rotate", "--no-wait"])
    kwargs = arbiter.rotate_logs.call_args.kwargs
    assert kwargs["wait"] is False
    assert kwargs["reason"] == "control-rotate-logs"


def test_concurrent_access_logs_keep_one_record_and_generation(tmp_path):
    log_path = tmp_path / "access.log"
    cfg = Config()
    cfg.set("accesslog", str(log_path))
    logger = Logger(cfg)
    record_pattern = re.compile(r"gunicorn_correlation=(\{.*?\})")

    def log_one(index):
        request_id = f"concurrent-{index}"
        response = SimpleNamespace(
            status="200 OK", response_length=1, headers=(), sent=1
        )
        request = SimpleNamespace(headers=())
        environ = {
            "REQUEST_METHOD": "GET",
            "RAW_URI": "/",
            "PATH_INFO": "/",
            "QUERY_STRING": "",
            "SERVER_PROTOCOL": "HTTP/1.1",
            "REMOTE_ADDR": "127.0.0.1",
            "HTTP_X_REQUEST_ID": request_id,
        }
        logger.access(
            response,
            request,
            environ,
            datetime.timedelta(microseconds=1000),
        )
        return request_id

    try:
        with ThreadPoolExecutor(max_workers=16) as pool:
            futures = [pool.submit(log_one, index) for index in range(1600)]
            time.sleep(0.05)

            first_generation = tmp_path / "gen0.log"
            os.rename(log_path, first_generation)
            logger.reopen_files(rotation_id="rotation-1", generation=1)

            time.sleep(0.05)
            second_generation = tmp_path / "gen1.log"
            os.rename(log_path, second_generation)
            logger.reopen_files(rotation_id="rotation-2", generation=2)

            expected_ids = [future.result() for future in futures]

        files = [
            (first_generation, 0),
            (second_generation, 1),
            (log_path, 2),
        ]
        records = []
        for path, generation in files:
            for line in path.read_text(encoding="utf-8").splitlines():
                match = record_pattern.search(line)
                assert match is not None
                correlation = json.loads(match.group(1))
                assert correlation["log_generation"] == generation
                assert correlation["pid"] == os.getpid()
                records.append(correlation)

        actual_ids = [record["request_id"] for record in records]
        assert len(records) == len(expected_ids) == 1600
        assert sorted(actual_ids) == sorted(expected_ids)
    finally:
        for handler in list(logger.access_log.handlers):
            logger.access_log.removeHandler(handler)
        for handler in list(logger.error_log.handlers):
            logger.error_log.removeHandler(handler)
