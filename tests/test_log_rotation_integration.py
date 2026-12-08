#
# This file is part of gunicorn released under the MIT license.
# See the NOTICE for more information.

import http.client
import json
import math
import os
import re
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from types import SimpleNamespace

import pytest

from gunicorn.ctl.client import ControlClient


REPO_ROOT = Path(__file__).resolve().parents[1]
CORRELATION_RE = re.compile(r"gunicorn_correlation=(\{.*?\})")

APP_SOURCE = """
import os
import time


def application(environ, start_response):
    delay = float(os.environ.get("ROTATION_TEST_DELAY", "0"))
    if delay:
        time.sleep(delay)
    request_id = environ.get("HTTP_X_REQUEST_ID", "")
    body = request_id.encode("latin-1", "replace")
    headers = [
        ("Content-Type", "text/plain"),
        ("Content-Length", str(len(body))),
        ("X-Request-ID", request_id),
    ]
    start_response("200 OK", headers)
    return [body]
"""


def find_free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def wait_for_port(port, timeout=30):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=1):
                return
        except OSError:
            time.sleep(0.1)
    raise AssertionError(f"gunicorn did not listen on port {port}")


def wait_for_path(path, timeout=30):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if path.exists():
            return
        time.sleep(0.05)
    raise AssertionError(f"path was not created: {path}")


def request_once(port, request_id):
    started = time.perf_counter()
    connection = None
    try:
        connection = http.client.HTTPConnection("127.0.0.1", port, timeout=15)
        connection.request(
            "GET",
            "/",
            headers={
                "Host": f"127.0.0.1:{port}",
                "X-Request-ID": request_id,
                "Connection": "close",
            },
        )
        response = connection.getresponse()
        response.read()
        return {
            "request_id": request_id,
            "status": response.status,
            "latency": time.perf_counter() - started,
            "error": None,
        }
    except Exception as exc:  # noqa: BLE001
        return {
            "request_id": request_id,
            "status": None,
            "latency": time.perf_counter() - started,
            "error": f"{type(exc).__name__}: {exc}",
        }
    finally:
        if connection is not None:
            connection.close()


@pytest.fixture
def server():
    run_dir = Path(
        tempfile.mkdtemp(prefix="gunicorn-rotation-it-", dir=tempfile.gettempdir())
    )
    app_dir = run_dir / "app"
    logs_dir = run_dir / "logs"
    archive_dir = run_dir / "archive"
    taken_dir = run_dir / "taken"
    app_dir.mkdir()
    logs_dir.mkdir()
    archive_dir.mkdir()
    taken_dir.mkdir()
    (app_dir / "app.py").write_text(APP_SOURCE, encoding="utf-8")

    port = find_free_port()
    access_log = logs_dir / "access.log"
    error_log = logs_dir / "error.log"
    control_socket = run_dir / "control.sock"
    stdout = open(run_dir / "server.out", "wb")
    stderr = open(run_dir / "server.err", "wb")
    environment = dict(os.environ)
    environment["PYTHONPATH"] = str(REPO_ROOT) + os.pathsep + str(app_dir)
    environment["ROTATION_TEST_DELAY"] = "0.005"

    proc = subprocess.Popen(
        [
            sys.executable,
            "-m",
            "gunicorn",
            "--bind",
            f"127.0.0.1:{port}",
            "--workers",
            "2",
            "--worker-class",
            "sync",
            "--timeout",
            "30",
            "--graceful-timeout",
            "10",
            "--access-logfile",
            str(access_log),
            "--error-logfile",
            str(error_log),
            "--access-logformat",
            "%(p)s %(s)s %({x-request-id}i)s",
            "--control-socket",
            str(control_socket),
            "--control-socket-mode",
            "600",
            "app:application",
        ],
        cwd=str(app_dir),
        env=environment,
        stdout=stdout,
        stderr=stderr,
        preexec_fn=os.setsid,
    )

    try:
        wait_for_port(port)
        wait_for_path(control_socket)
        with ControlClient(str(control_socket), timeout=10) as client:
            workers = client.send_command("show workers")["workers"]
        yield SimpleNamespace(
            proc=proc,
            port=port,
            run_dir=run_dir,
            access_log=access_log,
            archive_dir=archive_dir,
            taken_dir=taken_dir,
            control_socket=control_socket,
            master_pid=proc.pid,
            worker_pids={int(worker["pid"]) for worker in workers},
        )
    finally:
        if proc.poll() is None:
            try:
                os.killpg(os.getpgid(proc.pid), signal.SIGTERM)
            except (ProcessLookupError, OSError):
                proc.terminate()
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                try:
                    os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
                except (ProcessLookupError, OSError):
                    proc.kill()
                proc.wait()
        stdout.close()
        stderr.close()
        shutil.rmtree(run_dir, ignore_errors=True)


def parse_correlation(path):
    records = []
    if not path.exists():
        return records
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        match = CORRELATION_RE.search(line)
        if match:
            records.append(json.loads(match.group(1)))
    return records


def percentile(values):
    if not values:
        return 0.0
    ordered = sorted(values)
    index = min(len(ordered) - 1, math.ceil(0.95 * len(ordered)) - 1)
    return ordered[index]


def run_batch(port, prefix, count, request_ids, concurrency=16):
    with ThreadPoolExecutor(max_workers=concurrency) as pool:
        futures = []
        for index in range(count):
            request_id = f"{prefix}-{index}-{uuid.uuid4().hex[:8]}"
            request_ids.append(request_id)
            futures.append(pool.submit(request_once, port, request_id))
        return [future.result() for future in futures]


def test_two_interleaved_rotations_account_for_every_request(server):
    request_ids = []

    def add_id(prefix, index):
        request_id = f"{prefix}-{index}-{uuid.uuid4().hex[:8]}"
        request_ids.append(request_id)
        return request_id

    warmup_ids = [add_id("warmup", index) for index in range(8)]
    warmup_results = [request_once(server.port, request_id) for request_id in warmup_ids]
    assert all(item["status"] == 200 for item in warmup_results)

    baseline_results = run_batch(
        server.port, "baseline", 128, request_ids
    )
    assert all(item["status"] == 200 and item["error"] is None
               for item in baseline_results)
    baseline_p95 = percentile([
        item["latency"] for item in baseline_results if item["status"] == 200
    ])

    def rotate(number):
        generation = number - 1
        old_archive = server.archive_dir / f"gen{generation}.log"
        if server.access_log.exists():
            os.rename(server.access_log, old_archive)

        with ControlClient(str(server.control_socket), timeout=20) as client:
            receipt = client.send_command("rotate-logs --wait --timeout 15")

        assert receipt["status"] == "completed", receipt
        assert receipt["success"] is True
        assert {
            int(ack["pid"]) for ack in receipt["acknowledged_workers"]
        } == server.worker_pids
        assert int(receipt["master_ack"]["pid"]) == server.master_pid
        assert Path(receipt["completion_file"]).exists()
        shutil.move(str(old_archive), str(server.taken_dir / f"gen{generation}.log"))

    with ThreadPoolExecutor(max_workers=16) as pool:
        futures = []
        for index in range(192):
            request_id = add_id("load", index)
            futures.append(pool.submit(request_once, server.port, request_id))

        time.sleep(0.1)
        rotate(1)
        time.sleep(0.25)
        rotate(2)
        load_results = [future.result() for future in futures]

    assert all(item["status"] == 200 and item["error"] is None for item in load_results)
    assert server.proc.poll() is None

    rotation_p95 = percentile([
        item["latency"] for item in load_results if item["status"] == 200
    ])
    assert rotation_p95 < 2 * baseline_p95, (
        f"P95 regression: baseline={baseline_p95:.6f}s "
        f"rotation={rotation_p95:.6f}s"
    )

    time.sleep(0.5)
    records = []
    records.extend(
        (record, 0)
        for record in parse_correlation(server.taken_dir / "gen0.log")
    )
    records.extend(
        (record, 1)
        for record in parse_correlation(server.taken_dir / "gen1.log")
    )
    records.extend(
        (record, 2) for record in parse_correlation(server.access_log)
    )

    actual_ids = [record["request_id"] for record, _ in records]
    assert len(request_ids) == 328
    assert len(records) == len(request_ids)
    assert sorted(actual_ids) == sorted(request_ids)

    for record, expected_generation in records:
        assert record["log_generation"] == expected_generation
        assert record["pid"] in server.worker_pids

    logged_pids = {record["pid"] for record, _ in records}
    assert logged_pids == server.worker_pids
