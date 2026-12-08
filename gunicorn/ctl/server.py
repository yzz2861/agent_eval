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

    # The arbiter forks a worker every time capacity is added.  Stopping the
    # control server before that fork takes it (and every open management
    # session) out of service for the duration of the restart, which is both
    # slow and needlessly disruptive.  The event loop lives in its own thread;
    # the forked child never runs it and only has to drop the descriptors it
    # inherited.  The parent keeps the same thread, loop and connections.
    os.register_at_fork(after_in_child=_after_fork_child)


def _before_fork():
    """Called before fork() - stop all active control servers."""
    for server in list(_active_servers):
        server._stop_for_fork()


def _after_fork_parent():
    """Called in parent after fork() - restart all control servers."""
    for server in list(_active_servers):
        server._restart_after_fork()


def _after_fork_child():
    """Called in child after fork() - close inherited server descriptors."""
    # In the child process (worker), we don't need the control server.  Close
    # the parent's listener and client sockets in this copy of the process so
    # the descriptors are not held for the lifetime of the worker, but leave
    # the parent's thread and connections untouched.
    for server in list(_active_servers):
        server._close_in_child()
    _active_servers.clear()


class ControlSocketServer:
    """
    Control socket server running in arbiter process.

    The server runs an asyncio event loop in a background thread,
    accepting connections and dispatching commands to handlers.

    Fork safety is handled via os.register_at_fork(): the forked worker closes
    the descriptors it inherited, while the parent keeps the same loop, thread
    and open management sessions.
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
        self._client_sockets = set()
        self._was_running_before_fork = False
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
            self._loop.call_soon_threadsafe(self._shutdown)

        if self._thread:
            self._thread.join(timeout=2.0)
            self._thread = None

        self._client_sockets.clear()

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

    def _close_in_child(self):
        """Drop the control server's inherited descriptors in a forked child.

        This runs in the child only.  The control thread does not exist there,
        so closing the sockets directly is safe and keeps the worker from
        pinning the arbiter's listener or any open management connection.
        """
        for client in list(self._client_sockets):
            try:
                client.close()
            except Exception:
                pass
        self._client_sockets.clear()

        server = self._server
        if server is not None:
            for sock in getattr(server, "_sockets", ()) or ():
                try:
                    sock.close()
                except Exception:
                    pass

        loop = self._loop
        if loop is not None:
            try:
                loop.close()
            except Exception:
                pass

        self._server = None
        self._loop = None
        self._thread = None
        self._running = False

    def _shutdown(self):
        """Shutdown server (called from event loop thread)."""
        # The client tasks wait in read_message_async(); closing their sockets
        # lets them finish instead of keeping serve_forever() waiting for the
        # 5 minute idle timeout.
        for client in list(self._client_sockets):
            try:
                client.close()
            except Exception:
                pass
        self._client_sockets.clear()
        if self._server:
            self._server.close()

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

        # Create parent directory if needed (for ~/.gunicorn/)
        socket_dir = os.path.dirname(self.socket_path)
        if socket_dir and not os.path.exists(socket_dir):
            os.makedirs(socket_dir, mode=0o700)

        # Remove socket if it exists
        if os.path.exists(self.socket_path):
            os.unlink(self.socket_path)

        # Create Unix socket server
        self._server = await asyncio.start_unix_server(
            self._handle_client,
            path=self.socket_path
        )

        # Set socket permissions
        os.chmod(self.socket_path, self.socket_mode)

        if self.arbiter.log:
            self.arbiter.log.info("Control socket listening at %s",
                                  self.socket_path)

        # Loop and server are live; let the stop paths schedule shutdown.
        self._ready.set()

        try:
            async with self._server:
                await self._server.serve_forever()
        except asyncio.CancelledError:
            pass
        finally:
            if os.path.exists(self.socket_path):
                try:
                    os.unlink(self.socket_path)
                except OSError:
                    pass

    async def _handle_client(self, reader, writer):
        """
        Handle client connection.

        Args:
            reader: asyncio StreamReader
            writer: asyncio StreamWriter
        """
        client_socket = writer.get_extra_info("socket")
        if client_socket is not None:
            self._client_sockets.add(client_socket)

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
            if client_socket is not None:
                self._client_sockets.discard(client_socket)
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

            # Route to handler
            result = self._execute_command(parts)
            return make_response(request_id, result)

        except ValueError as e:
            return make_error_response(request_id, f"Invalid argument: {e}")
        except Exception as e:
            if self.arbiter.log:
                self.arbiter.log.exception("Command error")
            return make_error_response(request_id, f"Command failed: {e}")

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
                "(all|workers|capacity|dirty|config|stats|listeners)")

        target = args[0].lower()

        if target == "all":
            return self.handlers.show_all()
        elif target == "workers":
            return self.handlers.show_workers()
        elif target in ("capacity", "scale", "status", "stages"):
            return self.handlers.show_capacity()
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
