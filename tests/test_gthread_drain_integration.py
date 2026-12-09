import json
import os
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
import uuid

from gunicorn.ctl.client import ControlClient


APP = r'''
import json
import time


def application(environ, start_response):
    if environ["PATH_INFO"] == "/slow":
        time.sleep(0.22)
    else:
        time.sleep(0.01)

    body = json.dumps({
        "pid": environ["gunicorn.pid"],
        "stage": environ["gunicorn.queue_stage"],
        "queue_wait": float(environ["gunicorn.queue_wait"]),
    }).encode()
    start_response("200 OK", [
        ("Content-Type", "application/json"),
        ("Content-Length", str(len(body))),
    ])
    return [body]
'''


def _free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.bind(("127.0.0.1", 0))
        return listener.getsockname()[1]


def _wait_http(port):
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=1):
                return
        except OSError:
            time.sleep(0.05)
    raise RuntimeError("gunicorn did not start")


def _request(port, path, results, index):
    start = time.monotonic()
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=5) as conn:
            conn.sendall(
                f"GET {path} HTTP/1.1\r\nHost: localhost\r\n"
                "Connection: close\r\n\r\n".encode()
            )
            response = b""
            while True:
                chunk = conn.recv(4096)
                if not chunk:
                    break
                response += chunk

        header_bytes, _, body = response.partition(b"\r\n\r\n")
        assert b"200 OK" in header_bytes.split(b"\r\n", 1)[0]
        payload = json.loads(body.decode())
        results[index] = (time.monotonic() - start, payload)
    except Exception as exc:
        results[index] = exc


def test_drained_worker_finishes_slow_requests_while_probes_recover(tmp_path):
    app_path = tmp_path / "app.py"
    app_path.write_text(APP)
    port = _free_port()
    control_socket = os.path.join(
        tempfile.gettempdir(), f"gunicorn-drain-{uuid.uuid4().hex[:8]}.ctl"
    )

    proc = subprocess.Popen(
        [
            sys.executable, "-m", "gunicorn",
            "--bind", f"127.0.0.1:{port}",
            "--workers", "1",
            "--worker-class", "gthread",
            "--threads", "2",
            "--worker-connections", "100",
            "--control-socket", control_socket,
            "app:application",
        ],
        cwd=tmp_path,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env={**os.environ, "PYTHONPATH": str(tmp_path)},
        preexec_fn=os.setsid,
    )

    try:
        _wait_http(port)

        with ControlClient(control_socket, timeout=5) as client:
            slow_results = [None] * 5
            slow_threads = [
                threading.Thread(
                    target=_request,
                    args=(port, "/slow", slow_results, index),
                )
                for index in range(5)
            ]
            for thread in slow_threads:
                thread.start()
                time.sleep(0.01)

            time.sleep(0.05)
            old_worker = client.send_command("show workers")["workers"][0]
            assert old_worker["active"] + old_worker["queued"] == 5

            assert client.send_command("worker add 1")["total"] == 2

            deadline = time.monotonic() + 5
            while time.monotonic() < deadline:
                workers = client.send_command("show workers")["workers"]
                if len(workers) == 2:
                    break
                time.sleep(0.05)
            else:
                raise AssertionError("new worker did not start")

            drain_result = client.send_command(f"worker drain {old_worker['pid']}")
            assert drain_result["success"] is True

            deadline = time.monotonic() + 5
            while time.monotonic() < deadline:
                workers = client.send_command("show workers")["workers"]
                drained = next(w for w in workers if w["pid"] == old_worker["pid"])
                if drained["draining"] is True:
                    break
                time.sleep(0.05)
            else:
                raise AssertionError("old worker did not enter drain mode")

            probe_results = [None] * 3
            probe_start = time.monotonic()
            probe_threads = [
                threading.Thread(
                    target=_request,
                    args=(port, "/probe", probe_results, index),
                )
                for index in range(3)
            ]
            for thread in probe_threads:
                thread.start()

            for thread in probe_threads:
                thread.join(timeout=2)
                assert not thread.is_alive()
            probe_elapsed = time.monotonic() - probe_start

            for result in probe_results:
                assert not isinstance(result, Exception)
                duration, payload = result
                assert payload["stage"] == "active"
                assert payload["queue_wait"] < 0.1
                assert payload["pid"] != old_worker["pid"]
                assert duration < 0.1

            p95 = sorted(result[0] for result in probe_results)[2]
            assert p95 < 0.1
            assert probe_elapsed < 0.2

            for thread in slow_threads:
                thread.join(timeout=2)
                assert not thread.is_alive()

            slow_pids = set()
            for result in slow_results:
                assert not isinstance(result, Exception)
                duration, payload = result
                assert 0.2 <= duration < 0.4
                assert payload["pid"] == old_worker["pid"]
                slow_pids.add(payload["pid"])

            assert slow_pids == {old_worker["pid"]}
            assert proc.poll() is None
    finally:
        if proc.poll() is None:
            os.killpg(os.getpgid(proc.pid), signal.SIGTERM)
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
                proc.wait()
