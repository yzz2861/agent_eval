#
# This file is part of gunicorn released under the MIT license.
# See the NOTICE for more information.

"""
Control Socket Server

Runs in the arbiter process and accepts commands via Unix socket.
Uses asyncio in a background thread to handle client connections.

Fork Safety:
    This server uses os.register_at_fork() to properly handle fork() calls.
    Before fork: the asyncio thread is stopped to prevent lock issues.
    After fork in parent: the server is restarted.
    After fork in child: references are cleared (workers don't need the control server).
"""

import asyncio
import os
import shlex
import threading
import uuid

from gunicorn.ctl.handlers import CommandHandlers
from gunicorn.ctl.protocol import (
    ControlProtocol,
    make_response,
    make_error_response,
)


# Module-level tracking of active control server instances for fork handling.
# This is necessary because os.register_at_fork() callbacks are process-level.
_active_servers = set()
_module_state = {"fork_handlers_registered": False}


def _register_fork_handlers():
    """Register fork handlers once at module level."""
    if _module_state["fork_handlers_registered"]:
        return
    _module_state["fork_handlers_registered"] = True

    os.register_at_fork(
        before=_before_fork,
        after_in_parent=_after_fork_parent,
        after_in_child=_after_fork_child,
    )


def _before_fork():
    """Called before fork() - stop all active control servers."""
    for server in list(_active_servers):
        server._stop_for_fork()


def _after_fork_parent():
    """Called in parent after fork() - restart all control servers."""
    for server in list(_active_servers):
        server._restart_after_fork()


def _after_fork_child():
    """Called in child after fork() - cleanup references."""
    # In the child process (worker), we don't need the control server.
    # Just clear the references without trying to stop anything.
    _active_servers.clear()


class ControlSocketServer:
    """
    Control socket server running in arbiter process.

    The server runs an asyncio event loop in a background thread,
    accepting connections and dispatching commands to handlers.

    Fork safety is handled via os.register_at_fork() - the server
    automatically stops before fork and restarts after in the parent.
    """

    def __init__(self, arbiter, socket_path, socket_mode=0o600):
        """
        Initialize control socket server.

        Args:
            arbiter: The Gunicorn arbiter instance
            socket_path: Path for the Unix socket
            socket_mode: Permission mode for socket (default 0o600)
        """
        self.arbiter = arbiter
        self.socket_path = socket_path
        self.socket_mode = socket_mode

        self.handlers = CommandHandlers(arbiter)
        self._server = None
        self._loop = None
        self._thread = None
        self._running = False
        self._was_running_before_fork = False
        self._stop_event = None
        self._recover_lock = None
        self._recovery_seq = 0
        self._generation = 0
        self._socket_identity = None
        # Set by the loop thread once self._loop and self._server are live.
        # The stop paths wait on it so a shutdown is never scheduled against a
        # not-yet-initialized loop (which would leak the thread + its fds).
        self._ready = threading.Event()

        # Ensure fork handlers are registered
        _register_fork_handlers()

    def start(self):
        """Start server in background thread with asyncio event loop."""
        if self._running:
            return

        self._running = True
        self._ready = threading.Event()
        self._thread = threading.Thread(target=self._run_loop, daemon=True)
        self._thread.start()

        # Track this server for fork handling
        _active_servers.add(self)

    def stop(self):
        """Stop server and cleanup socket."""
        # Remove from active servers tracking
        _active_servers.discard(self)

        if not self._running:
            return

        self._running = False

        # Wait until the loop is live so the shutdown is actually delivered.
        self._ready.wait(timeout=2.0)
        if self._loop is not None:
            # Schedule server close in the loop
            try:
                self._loop.call_soon_threadsafe(self._shutdown)
            except RuntimeError:
                # A failed start can leave a closed loop behind.
                pass

        if self._thread:
            self._thread.join(timeout=2.0)
            self._thread = None

        # Clean up socket file
        if os.path.exists(self.socket_path):
            try:
                os.unlink(self.socket_path)
            except OSError:
                pass

    def _stop_for_fork(self):
        """Stop server before fork (called by fork handler)."""
        if not self._running:
            self._was_running_before_fork = False
            return

        self._was_running_before_fork = True
        self._running = False

        # Wait until the loop is live before scheduling shutdown. Without this,
        # a fork that lands while the thread is still starting up skips the
        # shutdown, join() times out, and the thread is dropped while still
        # holding its selector fd and the unix socket (the #3648 leak).
        self._ready.wait(timeout=2.0)
        if self._loop is not None:
            try:
                self._loop.call_soon_threadsafe(self._shutdown)
            except RuntimeError:
                # Loop may already be closed
                pass

        if self._thread:
            self._thread.join(timeout=2.0)
            if self._thread.is_alive() and self.arbiter.log:
                self.arbiter.log.warning(
                    "control socket thread did not stop before fork")
            self._thread = None

        self._loop = None
        self._server = None

    def _restart_after_fork(self):
        """Restart server in parent after fork (called by fork handler)."""
        if not self._was_running_before_fork:
            return

        self._was_running_before_fork = False
        self._running = True
        self._ready = threading.Event()
        self._thread = threading.Thread(target=self._run_loop, daemon=True)
        self._thread.start()

    def _shutdown(self):
        """Shutdown server (called from event loop thread)."""
        if self._server:
            self._server.close()
        if self._stop_event is not None:
            self._stop_event.set()

    def _run_loop(self):
        """Run the asyncio event loop in background thread."""
        try:
            asyncio.run(self._serve())
        except Exception as e:
            if self._running and self.arbiter.log:
                self.arbiter.log.error("Control server error: %s", e)
        finally:
            # Release any stop path waiting on readiness, even if the thread
            # never became ready (eg the server failed to bind).
            self._ready.set()

    async def _serve(self):
        """Main async server loop."""
        self._loop = asyncio.get_running_loop()
        self._stop_event = asyncio.Event()
        self._recover_lock = asyncio.Lock()

        # Create parent directory if needed (for ~/.gunicorn/)
        socket_dir = os.path.dirname(self.socket_path)
        if socket_dir and not os.path.exists(socket_dir):
            os.makedirs(socket_dir, mode=0o700)

        # Remove socket if it exists
        if os.path.exists(self.socket_path):
            os.unlink(self.socket_path)

        # Create Unix socket server
        self._server = await self._create_listener(self.socket_path)
        self._socket_identity = self._identity(self.socket_path)
        self._generation += 1

        if self.arbiter.log:
            self.arbiter.log.info("Control socket listening at %s",
                                  self.socket_path)

        # Loop and server are live; let the stop paths schedule shutdown.
        self._ready.set()

        try:
            # The listener created by start_unix_server already accepts
            # connections. Keep the loop alive so recovery can replace the
            # listener without dropping established client sessions.
            await self._stop_event.wait()
        finally:
            old_server = self._server
            self._server = None
            if old_server is not None:
                # Do not await wait_closed(): it waits for every accepted
                # connection, including management sessions we must keep.
                old_server.close()
            # Only remove the path if it still belongs to this listener.
            if self._path_identity() == self._socket_identity:
                self._unlink(self.socket_path)
            self._socket_identity = None

    async def _create_listener(self, path):
        """Create and chmod a Unix listener at *path*."""
        server = await asyncio.start_unix_server(
            self._handle_client,
            path=path
        )
        try:
            os.chmod(path, self.socket_mode)
        except Exception:
            server.close()
            await server.wait_closed()
            self._unlink(path)
            raise
        return server

    @staticmethod
    def _identity(path):
        """Return (device, inode) for *path*, or None."""
        try:
            st = os.stat(path)
        except OSError:
            return None
        return (st.st_dev, st.st_ino)

    def _path_identity(self):
        """Return (device, inode) for the configured socket path, or None."""
        return self._identity(self.socket_path)

    @staticmethod
    def _unlink(path):
        """Remove *path* if present, ignoring races and absent files."""
        try:
            os.unlink(path)
        except OSError:
            pass

    def socket_status(self):
        """Return identity and liveness information for the control socket."""
        identity = self._path_identity()
        running = self._running and self._server is not None
        workers = getattr(self.arbiter, "WORKERS", {})
        return {
            "enabled": True,
            "path": self.socket_path,
            "pid": self.arbiter.pid,
            "master_pid": self.arbiter.pid,
            "workers": len(workers),
            "worker_pids": sorted(workers),
            "dirty_arbiter_pid": getattr(
                self.arbiter, "dirty_arbiter_pid", 0) or None,
            "generation": self._generation,
            "inode": identity[1] if identity else None,
            "bound": running and identity == self._socket_identity,
        }

    async def recover_socket(self, force=False):
        """Rebind the control socket on the running event loop.

        Established client connections are owned by their own transports, so
        replacing the listening socket leaves them untouched. The new
        listener is created at a temporary path and renamed over the configured
        path, which keeps a valid pathname available even when recovery is run
        while the socket is healthy.
        """
        async with self._recover_lock:
            if self._server is None:
                raise RuntimeError("control socket server is not running")

            identity = self._path_identity()
            if not force and identity == self._socket_identity:
                status = self.socket_status()
                status["changed"] = False
                return status

            self._recovery_seq += 1
            socket_dir = os.path.dirname(self.socket_path) or "."
            if socket_dir and not os.path.exists(socket_dir):
                os.makedirs(socket_dir, mode=0o700)
            temp_path = os.path.join(
                socket_dir,
                ".gunicorn-ctl-%d-%d-%s" % (
                    os.getpid(), self._recovery_seq,
                    uuid.uuid4().hex[:8]),
            )

            new_server = None
            try:
                new_server = await self._create_listener(temp_path)
                new_identity = self._identity(temp_path)
                os.replace(temp_path, self.socket_path)
            except Exception:
                if new_server is not None:
                    new_server.close()
                    try:
                        await new_server.wait_closed()
                    except Exception:
                        pass
                self._unlink(temp_path)
                raise

            old_server = self._server
            self._server = new_server
            self._socket_identity = new_identity
            self._generation += 1

            # Stop accepting on the old listener only after the replacement
            # owns the pathname. Existing accepted connections keep running.
            old_server.close()

            if self.arbiter.log:
                self.arbiter.log.info(
                    "Control socket rebound at %s (generation %d)",
                    self.socket_path, self._generation)

            status = self.socket_status()
            status["changed"] = True
            return status

    def recover(self, force=False, timeout=2.0):
        """Recover the control socket from any thread.

        This is used by the arbiter's signal path, which runs outside the
        control server's event loop.
        """
        if not self._running:
            return {
                "enabled": True,
                "path": self.socket_path,
                "pid": self.arbiter.pid,
                "changed": False,
                "error": "control socket server is not running",
            }

        self._ready.wait(timeout=timeout)
        loop = self._loop
        if loop is None:
            return {
                "enabled": True,
                "path": self.socket_path,
                "pid": self.arbiter.pid,
                "changed": False,
                "error": "control socket event loop is not ready",
            }

        done = threading.Event()
        outcome = {}

        def schedule():
            task = loop.create_task(self.recover_socket(force=force))

            def finished(fut):
                try:
                    outcome["result"] = fut.result()
                except Exception as exc:  # pragma: no cover - surfaced to caller
                    outcome["error"] = str(exc)
                done.set()

            task.add_done_callback(finished)

        try:
            loop.call_soon_threadsafe(schedule)
        except RuntimeError as exc:
            return {
                "enabled": True,
                "path": self.socket_path,
                "pid": self.arbiter.pid,
                "changed": False,
                "error": str(exc),
            }

        if not done.wait(timeout=timeout):
            return {
                "enabled": True,
                "path": self.socket_path,
                "pid": self.arbiter.pid,
                "changed": False,
                "error": "control socket recovery timed out",
            }

        if "error" in outcome:
            return {
                "enabled": True,
                "path": self.socket_path,
                "pid": self.arbiter.pid,
                "changed": False,
                "error": outcome["error"],
            }
        return outcome["result"]

    async def _handle_client(self, reader, writer):
        """
        Handle client connection.

        Args:
            reader: asyncio StreamReader
            writer: asyncio StreamWriter
        """
        try:
            while self._running:
                try:
                    message = await asyncio.wait_for(
                        ControlProtocol.read_message_async(reader),
                        timeout=300.0  # 5 minute idle timeout
                    )
                except asyncio.TimeoutError:
                    # Client idle too long, close connection
                    break
                except asyncio.IncompleteReadError:
                    # Client disconnected
                    break
                except Exception:
                    # Protocol error
                    break

                # Process command
                response = await self._dispatch(message)

                # Send response
                await ControlProtocol.write_message_async(writer, response)

        except Exception as e:
            if self.arbiter.log:
                self.arbiter.log.debug("Control client error: %s", e)
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass

    async def _dispatch(self, message: dict) -> dict:
        """
        Dispatch command to appropriate handler.

        Args:
            message: Request message dict

        Returns:
            Response dictionary
        """
        request_id = message.get("id", 0)
        command = message.get("command", "").strip()
        args = message.get("args", [])

        if not command:
            return make_error_response(request_id, "Empty command")

        try:
            # Parse command (e.g., "show workers" or "worker add 2")
            parts = shlex.split(command)
            if args:
                parts.extend(str(a) for a in args)

            if not parts:
                return make_error_response(request_id, "Empty command")

            # Route to handler. Commands that change the listener must run on
            # this event loop rather than through the arbiter signal path.
            command_name = parts[0].lower()
            if command_name in ("recover", "rebind"):
                result = await self._recover_command(parts[1:])
            elif command_name in ("control", "socket"):
                result = await self._handle_control(parts[1:])
            elif command_name == "reopen":
                result = self.handlers.reopen()
                result["control_socket"] = await self.recover_socket()
            else:
                result = self._execute_command(parts)
            return make_response(request_id, result)

        except ValueError as e:
            return make_error_response(request_id, f"Invalid argument: {e}")
        except Exception as e:
            if self.arbiter.log:
                self.arbiter.log.exception("Command error")
            return make_error_response(request_id, f"Command failed: {e}")

    async def _recover_command(self, args):
        """Handle recover/rebind commands."""
        force = bool(args and args[0].lower() in ("force", "--force", "-f"))
        result = await self.recover_socket(force=force)
        result["status"] = "recovered" if result.get("changed") else "unchanged"
        return result

    async def _handle_control(self, args):
        """Handle control/socket subcommands."""
        if not args:
            raise ValueError("Missing control action (recover|status)")

        action = args[0].lower()
        if action in ("recover", "rebind"):
            return await self._recover_command(args[1:])
        if action in ("status", "show"):
            return self.socket_status()
        raise ValueError(f"Unknown control action: {action}")

    def _execute_command(self, parts: list) -> dict:  # pylint: disable=too-many-return-statements
        """
        Execute a parsed command.

        Args:
            parts: Command parts (e.g., ["show", "workers"])

        Returns:
            Handler result dictionary
        """
        if not parts:
            raise ValueError("Empty command")

        cmd = parts[0].lower()
        rest = parts[1:]

        # Map commands to handlers
        if cmd == "show":
            return self._handle_show(rest)
        elif cmd == "worker":
            return self._handle_worker(rest)
        elif cmd == "dirty":
            return self._handle_dirty(rest)
        elif cmd == "reload":
            return self.handlers.reload()
        elif cmd == "reopen":
            return self.handlers.reopen()
        elif cmd == "shutdown":
            mode = rest[0] if rest else "graceful"
            return self.handlers.shutdown(mode)
        elif cmd == "help":
            return self.handlers.help()
        else:
            raise ValueError(f"Unknown command: {cmd}")

    def _handle_show(self, args: list) -> dict:
        """Handle 'show' commands."""
        if not args:
            raise ValueError(
                "Missing show target "
                "(all|workers|dirty|config|stats|listeners|control)")

        target = args[0].lower()

        if target == "all":
            return self.handlers.show_all()
        elif target in ("control", "socket"):
            return self.socket_status()
        elif target == "workers":
            return self.handlers.show_workers()
        elif target == "dirty":
            return self.handlers.show_dirty()
        elif target == "config":
            return self.handlers.show_config()
        elif target == "stats":
            return self.handlers.show_stats()
        elif target == "listeners":
            return self.handlers.show_listeners()
        else:
            raise ValueError(f"Unknown show target: {target}")

    def _handle_worker(self, args: list) -> dict:
        """Handle 'worker' commands."""
        if not args:
            raise ValueError("Missing worker action (add|remove|kill)")

        action = args[0].lower()
        action_args = args[1:]

        if action == "add":
            count = int(action_args[0]) if action_args else 1
            return self.handlers.worker_add(count)
        elif action == "remove":
            count = int(action_args[0]) if action_args else 1
            return self.handlers.worker_remove(count)
        elif action == "kill":
            if not action_args:
                raise ValueError("Missing PID for worker kill")
            pid = int(action_args[0])
            return self.handlers.worker_kill(pid)
        else:
            raise ValueError(f"Unknown worker action: {action}")

    def _handle_dirty(self, args: list) -> dict:
        """Handle 'dirty' commands."""
        if not args:
            raise ValueError("Missing dirty action (add|remove)")

        action = args[0].lower()
        action_args = args[1:]

        if action == "add":
            count = int(action_args[0]) if action_args else 1
            return self.handlers.dirty_add(count)
        elif action == "remove":
            count = int(action_args[0]) if action_args else 1
            return self.handlers.dirty_remove(count)
        else:
            raise ValueError(f"Unknown dirty action: {action}")
