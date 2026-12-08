#
# This file is part of gunicorn released under the MIT license.
# See the NOTICE for more information.

"""
Control Interface Command Handlers

Provides handlers for all control commands with access to arbiter state.
"""

import os
import signal
import socket
import time


class CommandHandlers:
    """
    Command handlers with access to arbiter state.

    All handler methods return dictionaries that will be sent
    as the response data.
    """

    def __init__(self, arbiter):
        """
        Initialize handlers with arbiter reference.

        Args:
            arbiter: The Gunicorn arbiter instance
        """
        self.arbiter = arbiter

    @staticmethod
    def _worker_heartbeat(worker, now):
        """Return seconds since the worker last notified, or None."""
        try:
            last_update = worker.tmp.last_update()
        except (OSError, ValueError, AttributeError):
            return None

        try:
            heartbeat = now - last_update
        except TypeError:
            return None
        # WorkerTmp's file starts with the wall clock mtime from mkstemp();
        # the child switches it to time.monotonic() at the first notify().  A
        # negative age therefore means the child has not entered its run loop
        # yet, while a small non-negative age means it is ready to serve.
        if heartbeat < 0:
            return None
        return round(heartbeat, 2)

    def _is_worker_prepared(self, worker, now):
        """Whether a worker has booted and is ready to accept requests."""
        if getattr(worker, "booted", False):
            return True

        # Only workers spawned by this arbiter carry a spawn marker.  Unit test
        # doubles and older worker objects are judged by their booted flag.
        if not hasattr(worker, "spawn_time"):
            return False

        heartbeat = self._worker_heartbeat(worker, now)
        if heartbeat is None:
            return False

        timeout = getattr(self.arbiter, "timeout", None) or 30
        if heartbeat > max(float(timeout), 1.0):
            return False

        # The parent's copy of the worker never sees the child's booted flag.
        # Latch it once the heartbeat shows the child reached its run loop.
        try:
            worker.booted = True
        except Exception:
            pass
        return True

    def _worker_snapshots(self, now=None):
        """Return a consistent copy of the web workers with readiness state."""
        if now is None:
            now = time.monotonic()

        workers = []
        # Copy first: the arbiter inserts and removes workers from another
        # thread while a management query is being answered.
        for pid, worker in list(self.arbiter.WORKERS.items()):
            aborted = getattr(worker, "aborted", False)
            prepared = not aborted and self._is_worker_prepared(worker, now)
            if aborted:
                state = "stopping"
            elif prepared:
                state = "serving"
            else:
                state = "preparing"
            workers.append({
                "pid": pid,
                "age": getattr(worker, "age", 0),
                "booted": prepared,
                "aborted": aborted,
                "prepared": prepared,
                "serving": prepared,
                "state": state,
                "last_heartbeat": self._worker_heartbeat(worker, now),
            })

        workers.sort(key=lambda item: item["age"])
        return workers

    def _capacity(self, workers=None):
        """Describe target, prepared and serving workers for the session."""
        if workers is None:
            workers = self._worker_snapshots()

        target = self.arbiter.num_workers
        current = len(workers)
        prepared = [worker for worker in workers if worker["prepared"]]
        prepared_pids = [worker["pid"] for worker in prepared]
        worker_pids = [worker["pid"] for worker in workers]

        if current < target:
            phase = "spawning"
        elif current > target:
            phase = "draining"
        elif len(prepared) < current:
            phase = "preparing"
        else:
            phase = "ready"

        return {
            "phase": phase,
            "state": phase,
            "stage": phase,
            "target": target,
            "current": current,
            "count": current,
            "workers_count": current,
            "target_workers": target,
            "current_workers": current,
            "prepared": len(prepared),
            "prepared_workers": len(prepared),
            "ready_workers": len(prepared),
            "active_workers": len(prepared),
            "serving_workers": len(prepared),
            "prepared_pids": prepared_pids,
            "ready_pids": prepared_pids,
            "active_pids": prepared_pids,
            "serving": len(prepared),
            "serving_pids": prepared_pids,
            "served_pids": prepared_pids,
            "spawned": current,
            "spawned_workers": current,
            "spawned_pids": worker_pids,
            "target_pids": worker_pids,
            "pids": worker_pids,
            "worker_pids": worker_pids,
            "ready": current >= target and len(prepared) >= target,
            "scaling": current < target or len(prepared) < target,
            "settled": current >= target and len(prepared) >= target,
            "pending": max(0, target - current),
            "preparing": max(0, current - len(prepared)),
            "phases": {
                "target": {
                    "count": target,
                    "reached": current >= target,
                },
                "prepared": {
                    "count": len(prepared),
                    "pids": prepared_pids,
                },
                "serving": {
                    "count": len(prepared),
                    "pids": prepared_pids,
                },
            },
        }

    def show_workers(self) -> dict:
        """
        Return list of HTTP workers.

        Returns:
            Dictionary with workers list containing:
            - pid: Worker process ID
            - age: Worker age (spawn order)
            - requests: Number of requests handled (if available)
            - booted: Whether worker has finished booting
            - last_heartbeat: Seconds since last heartbeat
        """
        workers = self._worker_snapshots()
        capacity = self._capacity(workers)

        result = {
            "workers": workers,
            "count": len(workers),
        }
        result.update(capacity)
        result["capacity"] = capacity
        return result

    def show_dirty(self) -> dict:
        """
        Return dirty workers and apps information.

        Returns:
            Dictionary with:
            - enabled: Whether dirty arbiter is running
            - pid: Dirty arbiter PID
            - workers: List of dirty worker info
            - apps: List of dirty app specs
        """
        if not self.arbiter.dirty_arbiter_pid:
            return {
                "enabled": False,
                "pid": None,
                "workers": [],
                "apps": [],
            }

        # Get dirty arbiter reference if available
        dirty_arbiter = getattr(self.arbiter, 'dirty_arbiter', None)

        workers = []
        apps = []

        if dirty_arbiter and hasattr(dirty_arbiter, 'workers'):
            now = time.monotonic()
            for pid, worker in dirty_arbiter.workers.items():
                try:
                    last_update = worker.tmp.last_update()
                    last_heartbeat = round(now - last_update, 2)
                except (OSError, ValueError, AttributeError):
                    last_heartbeat = None

                workers.append({
                    "pid": pid,
                    "age": worker.age,
                    "apps": getattr(worker, 'app_paths', []),
                    "booted": getattr(worker, 'booted', False),
                    "last_heartbeat": last_heartbeat,
                })

            # Get app specs
            if hasattr(dirty_arbiter, 'app_specs'):
                for path, spec in dirty_arbiter.app_specs.items():
                    worker_pids = list(dirty_arbiter.app_worker_map.get(path, []))
                    apps.append({
                        "import_path": path,
                        "worker_count": spec.get('worker_count'),
                        "current_workers": len(worker_pids),
                        "worker_pids": worker_pids,
                    })

        return {
            "enabled": True,
            "pid": self.arbiter.dirty_arbiter_pid,
            "workers": workers,
            "apps": apps,
        }

    def show_capacity(self) -> dict:
        """Return the target, prepared and serving web worker stages.

        The result keeps the flat keys used by ``show stats`` and also groups
        them under ``phases`` so a management session can follow an online
        scale-up while the arbiter is forking the new worker.
        """
        workers = self._worker_snapshots()
        result = self._capacity(workers)
        result["workers"] = workers
        return result

    def show_config(self) -> dict:
        """
        Return current effective configuration.

        Returns:
            Dictionary of configuration values
        """
        cfg = self.arbiter.cfg
        config = {}

        # Get commonly needed config values
        config_keys = [
            'bind', 'workers', 'worker_class', 'threads', 'timeout',
            'graceful_timeout', 'keepalive', 'max_requests',
            'max_requests_jitter', 'worker_connections', 'preload_app',
            'daemon', 'pidfile', 'proc_name', 'reload',
            'dirty_workers', 'dirty_apps', 'dirty_timeout',
            'control_socket', 'control_socket_disable',
        ]

        for key in config_keys:
            try:
                value = getattr(cfg, key)
                # Convert non-serializable types
                if callable(value):
                    value = str(value)
                elif hasattr(value, '__class__') and not isinstance(
                        value, (str, int, float, bool, list, dict, type(None))):
                    value = str(value)
                config[key] = value
            except AttributeError:
                pass

        return config

    def show_stats(self) -> dict:
        """
        Return server statistics.

        Returns:
            Dictionary with:
            - uptime: Seconds since arbiter started
            - pid: Arbiter PID
            - workers_current: Current number of workers
            - workers_spawned: Total workers spawned
            - workers_killed: Total workers killed (if tracked)
            - reloads: Number of reloads (if tracked)
        """
        stats = getattr(self.arbiter, '_stats', {})
        start_time = stats.get('start_time')

        uptime = None
        if start_time:
            uptime = round(time.time() - start_time, 2)

        workers = self._worker_snapshots()
        capacity = self._capacity(workers)

        result = {
            "uptime": uptime,
            "pid": self.arbiter.pid,
            "workers_current": capacity["current"],
            "workers_target": self.arbiter.num_workers,
            "workers_spawned": stats.get('workers_spawned', 0),
            "workers_killed": stats.get('workers_killed', 0),
            "reloads": stats.get('reloads', 0),
            "dirty_arbiter_pid": self.arbiter.dirty_arbiter_pid or None,
            "workers_prepared": capacity["prepared"],
            "workers_booted": capacity["prepared"],
            "workers_ready": capacity["prepared"],
            "workers_serving": capacity["serving"],
            "workers_prepared_pids": capacity["prepared_pids"],
            "workers_serving_pids": capacity["serving_pids"],
            "workers_current_pids": capacity["worker_pids"],
            "worker_pids": capacity["worker_pids"],
            "workers_phase": capacity["phase"],
        }
        result.update({
            "phase": capacity["phase"],
            "state": capacity["phase"],
            "stage": capacity["phase"],
            "target": capacity["target"],
            "target_workers": capacity["target"],
            "prepared_workers": capacity["prepared"],
            "ready_workers": capacity["prepared"],
            "active_workers": capacity["prepared"],
            "serving_workers": capacity["serving"],
            "spawned_workers": capacity["current"],
            "prepared": capacity["prepared"],
            "serving": capacity["serving"],
            "prepared_pids": capacity["prepared_pids"],
            "ready_pids": capacity["prepared_pids"],
            "active_pids": capacity["prepared_pids"],
            "serving_pids": capacity["serving_pids"],
            "served_pids": capacity["serving_pids"],
            "spawned_pids": capacity["worker_pids"],
            "target_pids": capacity["worker_pids"],
            "capacity": capacity,
        })
        return result

    def show_listeners(self) -> dict:
        """
        Return bound socket information.

        Returns:
            Dictionary with listeners list
        """
        listeners = []

        for lnr in self.arbiter.LISTENERS:
            addr = str(lnr)
            listener_info = {
                "address": addr,
                "fd": lnr.fileno(),
            }

            # Try to get socket family
            try:
                sock = lnr.sock
                if sock.family == socket.AF_UNIX:
                    listener_info["type"] = "unix"
                elif sock.family == socket.AF_INET:
                    listener_info["type"] = "tcp"
                elif sock.family == socket.AF_INET6:
                    listener_info["type"] = "tcp6"
            except Exception:
                listener_info["type"] = "unknown"

            listeners.append(listener_info)

        return {"listeners": listeners, "count": len(listeners)}

    def worker_add(self, count: int = 1) -> dict:
        """
        Increase worker count.

        Args:
            count: Number of workers to add (default 1)

        Returns:
            Dictionary with added count and new total
        """
        count = max(1, int(count))
        old_count = self.arbiter.num_workers
        self.arbiter.num_workers += count

        # Wake up the arbiter to spawn workers
        self.arbiter.wakeup()

        capacity = self._capacity()
        return {
            "added": count,
            "previous": old_count,
            "total": self.arbiter.num_workers,
            "target": self.arbiter.num_workers,
            "prepared": capacity["prepared"],
            "phase": capacity["phase"],
            "capacity": capacity,
        }

    def worker_remove(self, count: int = 1) -> dict:
        """
        Decrease worker count.

        Args:
            count: Number of workers to remove (default 1)

        Returns:
            Dictionary with removed count and new total
        """
        count = max(1, int(count))
        old_count = self.arbiter.num_workers

        # Don't go below 1 worker
        new_count = max(1, old_count - count)
        actual_removed = old_count - new_count

        self.arbiter.num_workers = new_count

        # Wake up the arbiter to kill excess workers
        self.arbiter.wakeup()

        capacity = self._capacity()
        return {
            "removed": actual_removed,
            "previous": old_count,
            "total": new_count,
            "target": new_count,
            "prepared": capacity["prepared"],
            "phase": capacity["phase"],
            "capacity": capacity,
        }

    def worker_kill(self, pid: int) -> dict:
        """
        Gracefully terminate a specific worker.

        Args:
            pid: Worker process ID

        Returns:
            Dictionary with killed PID or error
        """
        pid = int(pid)

        if pid not in self.arbiter.WORKERS:
            return {
                "success": False,
                "error": f"Worker {pid} not found",
            }

        try:
            os.kill(pid, signal.SIGTERM)
            return {
                "success": True,
                "killed": pid,
            }
        except OSError as e:
            return {
                "success": False,
                "error": str(e),
            }

    def dirty_add(self, count: int = 1) -> dict:
        """
        Spawn additional dirty workers.

        Sends a MANAGE message to the dirty arbiter to spawn workers.

        Args:
            count: Number of dirty workers to add (default 1)

        Returns:
            Dictionary with added count or error
        """
        if not self.arbiter.dirty_arbiter_pid:
            return {
                "success": False,
                "error": "Dirty arbiter not running",
            }

        count = max(1, int(count))
        return self._send_manage_message("add", count)

    def dirty_remove(self, count: int = 1) -> dict:
        """
        Remove dirty workers.

        Sends a MANAGE message to the dirty arbiter to remove workers.

        Args:
            count: Number of dirty workers to remove (default 1)

        Returns:
            Dictionary with removed count or error
        """
        if not self.arbiter.dirty_arbiter_pid:
            return {
                "success": False,
                "error": "Dirty arbiter not running",
            }

        count = max(1, int(count))
        return self._send_manage_message("remove", count)

    def _send_manage_message(self, operation: str, count: int) -> dict:
        """
        Send a worker management message to the dirty arbiter.

        Args:
            operation: "add" or "remove"
            count: Number of workers to add/remove

        Returns:
            Dictionary with result or error
        """
        # Get socket path from arbiter object or environment
        dirty_socket_path = None
        if hasattr(self.arbiter, 'dirty_arbiter') and self.arbiter.dirty_arbiter:
            dirty_socket_path = getattr(
                self.arbiter.dirty_arbiter, 'socket_path', None
            )
        if not dirty_socket_path:
            dirty_socket_path = os.environ.get('GUNICORN_DIRTY_SOCKET')
        if not dirty_socket_path:
            return {
                "success": False,
                "error": "Cannot find dirty arbiter socket path",
            }

        try:
            from gunicorn.dirty.protocol import (
                DirtyProtocol, MANAGE_OP_ADD, MANAGE_OP_REMOVE
            )

            op = MANAGE_OP_ADD if operation == "add" else MANAGE_OP_REMOVE

            sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            sock.settimeout(10.0)
            sock.connect(dirty_socket_path)

            # Send manage request
            request = {
                "type": DirtyProtocol.MSG_TYPE_MANAGE,
                "id": 1,
                "op": op,
                "count": count,
            }
            DirtyProtocol.write_message(sock, request)

            # Read response
            response = DirtyProtocol.read_message(sock)
            sock.close()

            if response.get("type") == DirtyProtocol.MSG_TYPE_RESPONSE:
                return response.get("result", {"success": True})
            elif response.get("type") == DirtyProtocol.MSG_TYPE_ERROR:
                error = response.get("error", {})
                return {
                    "success": False,
                    "error": error.get("message", str(error)),
                }
            else:
                return {
                    "success": False,
                    "error": f"Unexpected response type: {response.get('type')}",
                }

        except Exception as e:
            return {
                "success": False,
                "error": str(e),
            }

    def reload(self) -> dict:
        """
        Trigger graceful reload (equivalent to SIGHUP).

        Returns:
            Dictionary with status
        """
        # Send HUP to self to trigger reload
        os.kill(self.arbiter.pid, signal.SIGHUP)
        return {"status": "reloading"}

    def reopen(self) -> dict:
        """
        Reopen log files (equivalent to SIGUSR1).

        Returns:
            Dictionary with status
        """
        os.kill(self.arbiter.pid, signal.SIGUSR1)
        return {"status": "reopening"}

    def shutdown(self, mode: str = "graceful") -> dict:
        """
        Initiate shutdown.

        Args:
            mode: "graceful" (SIGTERM) or "quick" (SIGINT)

        Returns:
            Dictionary with status
        """
        if mode == "quick":
            os.kill(self.arbiter.pid, signal.SIGINT)
        else:
            os.kill(self.arbiter.pid, signal.SIGTERM)

        return {"status": "shutting_down", "mode": mode}

    def show_all(self) -> dict:
        """
        Return overview of all processes (arbiter, web workers, dirty arbiter, dirty workers).

        Returns:
            Dictionary with complete process hierarchy
        """
        # Arbiter info
        arbiter_info = {
            "pid": self.arbiter.pid,
            "type": "arbiter",
            "role": "master",
        }

        # Web workers (HTTP workers)
        web_workers = self._worker_snapshots()
        for worker in web_workers:
            worker["type"] = "web"
        capacity = self._capacity(web_workers)

        # Dirty arbiter info (runs in separate process)
        dirty_arbiter_info = None
        dirty_workers = []

        if self.arbiter.dirty_arbiter_pid:
            dirty_arbiter_info = {
                "pid": self.arbiter.dirty_arbiter_pid,
                "type": "dirty_arbiter",
                "role": "dirty master",
            }

            # Query dirty arbiter for worker info via its socket
            dirty_workers = self._query_dirty_workers()

        result = {
            "arbiter": arbiter_info,
            "web_workers": web_workers,
            "web_worker_count": len(web_workers),
            "dirty_arbiter": dirty_arbiter_info,
            "dirty_workers": dirty_workers,
            "dirty_worker_count": len(dirty_workers),
            "workers_target": capacity["target"],
            "workers_prepared": capacity["prepared"],
            "workers_serving": capacity["serving"],
            "workers_prepared_pids": capacity["prepared_pids"],
            "workers_serving_pids": capacity["serving_pids"],
            "worker_pids": capacity["worker_pids"],
            "workers_phase": capacity["phase"],
            "phase": capacity["phase"],
            "target": capacity["target"],
            "prepared": capacity["prepared"],
            "serving": capacity["serving"],
            "prepared_pids": capacity["prepared_pids"],
            "serving_pids": capacity["serving_pids"],
            "capacity": capacity,
        }
        return result

    def _query_dirty_workers(self) -> list:
        """
        Query the dirty arbiter for worker information.

        Connects to the dirty arbiter socket and sends a status request.

        Returns:
            List of dirty worker info dicts, or empty list on error
        """
        # Get socket path from arbiter object or environment
        dirty_socket_path = None
        if hasattr(self.arbiter, 'dirty_arbiter') and self.arbiter.dirty_arbiter:
            dirty_socket_path = getattr(self.arbiter.dirty_arbiter, 'socket_path', None)
        if not dirty_socket_path:
            dirty_socket_path = os.environ.get('GUNICORN_DIRTY_SOCKET')
        if not dirty_socket_path:
            return []

        try:
            from gunicorn.dirty.protocol import DirtyProtocol

            sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            sock.settimeout(2.0)
            sock.connect(dirty_socket_path)

            # Send status request
            request = {
                "type": DirtyProtocol.MSG_TYPE_STATUS,
                "id": "ctl-status-1",
            }
            DirtyProtocol.write_message(sock, request)

            # Read response
            response = DirtyProtocol.read_message(sock)
            sock.close()

            if response.get("type") == DirtyProtocol.MSG_TYPE_RESPONSE:
                result = response.get("result", {})
                return result.get("workers", [])

        except Exception:
            pass

        return []

    def help(self) -> dict:
        """
        Return list of available commands.

        Returns:
            Dictionary with commands and descriptions
        """
        commands = {
            "show all": "Show all processes (arbiter, web workers, dirty workers)",
            "show workers": "List HTTP workers with their status",
            "show capacity": "Show target, prepared and serving workers",
            "show dirty": "List dirty workers and apps",
            "show config": "Show current effective configuration",
            "show stats": "Show server statistics",
            "show listeners": "Show bound sockets",
            "worker add [N]": "Spawn N workers (default 1)",
            "worker remove [N]": "Remove N workers (default 1)",
            "worker kill <PID>": "Gracefully terminate specific worker",
            "dirty add [N]": "Spawn N dirty workers (default 1)",
            "dirty remove [N]": "Remove N dirty workers (default 1)",
            "reload": "Graceful reload (HUP)",
            "reopen": "Reopen log files (USR1)",
            "shutdown [graceful|quick]": "Shutdown server (TERM/INT)",
            "help": "Show this help message",
        }
        return {"commands": commands}
