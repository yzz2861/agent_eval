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


_OP_KEYS = (
    "operation_id", "op_id", "op", "operation", "operationId",
    "idempotency_key", "idempotencyKey", "idempotency-key", "mutation_id",
    "request_id", "operation-key", "key",
)

_AUTH_KEYS = (
    "authorization", "auth", "token", "principal", "actor",
    "session", "session_id", "client_id", "grant", "permission",
    "credential", "capability", "ticket",
)


def _message_value(message, keys):
    """Read one optional identity field, accepting a nested object too."""
    for key in keys:
        value = message.get(key)
        if isinstance(value, dict):
            for nested in ("id", "operation_id", "op_id", "name"):
                nested_value = value.get(nested)
                if nested_value is not None and nested_value != "":
                    return str(nested_value)
            continue
        if value is not None and value != "":
            return str(value)
    if keys == _AUTH_KEYS:
        nested = message.get("operation")
        if isinstance(nested, dict):
            for key in keys:
                value = nested.get(key)
                if value is not None and value != "":
                    return str(value)
    # A caller that already uses a string request id (for example a UUID) can
    # use that as its operation identity without adding a second field.  The
    # ordinary integer request id is correlation only and is never reused as
    # a cross-session operation key.
    legacy_id = message.get("id")
    if keys == _OP_KEYS and isinstance(legacy_id, str) and legacy_id:
        return legacy_id
    return None


_ADD_OP_NAMES = {
    "op-id", "operation-id", "operation", "op", "idempotency-key",
    "mutation-id", "request-id", "id", "o",
}

_ADD_AUTH_NAMES = {
    "authorization", "auth", "token", "principal", "actor", "grant",
    "permission", "credential", "capability", "ticket",
    "session", "session-id", "client-id",
}


def _parse_add_args(args):
    """Parse ``worker add [N]`` plus optional operation identity flags."""
    count = None
    op_id = None
    authorization = None
    index = 0
    while index < len(args):
        token = str(args[index])
        name, sep, inline_value = token.partition("=")
        normalized_name = name.lstrip("-").replace("_", "-").lower()

        if normalized_name in _ADD_OP_NAMES or normalized_name in _ADD_AUTH_NAMES:
            value = inline_value if sep else None
            if value is None:
                index += 1
                if index >= len(args):
                    raise ValueError(f"Missing value for {name}")
                value = str(args[index])
            if normalized_name in _ADD_OP_NAMES:
                op_id = value
            else:
                authorization = value
            index += 1
            continue

        try:
            numeric = int(token)
        except ValueError:
            if op_id is None:
                op_id = token
            else:
                raise ValueError(f"Unexpected worker add argument: {token}")
        else:
            if count is None:
                count = numeric
            else:
                raise ValueError(f"Unexpected worker add argument: {token}")
        index += 1

    return 1 if count is None else count, op_id, authorization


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
        operation_id = _message_value(message, _OP_KEYS)
        authorization = _message_value(message, _AUTH_KEYS)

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
            result = self._execute_command(
                parts, operation_id=operation_id,
                authorization=authorization)
            return make_response(request_id, result)

        except ValueError as e:
            return make_error_response(
                request_id, f"Invalid argument: {e}",
                operation_id=operation_id)
        except Exception as e:
            if self.arbiter.log:
                self.arbiter.log.exception("Command error")
            return make_error_response(
                request_id, f"Command failed: {e}",
                operation_id=operation_id)

    def _execute_command(self, parts: list, operation_id=None,
                         authorization=None) -> dict:  # pylint: disable=too-many-return-statements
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
            return self._handle_show(rest, operation_id)
        elif cmd == "worker":
            return self._handle_worker(rest, operation_id, authorization)
        elif cmd in ("operation", "operations", "op", "status"):
            return self._handle_operation(cmd, rest, operation_id)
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

    def _handle_show(self, args: list, operation_id=None) -> dict:
        """Handle 'show' commands."""
        if not args:
            raise ValueError("Missing show target (all|workers|dirty|config|stats|listeners)")

        target = args[0].lower()

        if target == "all":
            return self.handlers.show_all()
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
        elif target in ("operation", "operations", "op", "ops", "status"):
            if target in ("operations", "ops"):
                return self.handlers.show_operations()
            target_id = args[1] if len(args) > 1 else operation_id
            return self.handlers.show_operation(target_id)
        else:
            raise ValueError(f"Unknown show target: {target}")

    def _handle_worker(self, args: list, operation_id=None,
                       authorization=None) -> dict:
        """Handle 'worker' commands."""
        if not args:
            raise ValueError("Missing worker action (add|remove|kill)")

        action = args[0].lower()
        action_args = args[1:]

        if action == "add":
            count, target_id, target_auth = _parse_add_args(action_args)
            return self.handlers.worker_add(
                count,
                operation_id=target_id or operation_id,
                authorization=target_auth or authorization)
        elif action == "remove":
            count = int(action_args[0]) if action_args else 1
            return self.handlers.worker_remove(count)
        elif action == "kill":
            if not action_args:
                raise ValueError("Missing PID for worker kill")
            pid = int(action_args[0])
            return self.handlers.worker_kill(pid)
        elif action in ("status", "operation", "operations", "show"):
            target_id = action_args[0] if action_args else operation_id
            if action == "operations":
                return self.handlers.show_operations()
            return self.handlers.show_operation(target_id)
        else:
            raise ValueError(f"Unknown worker action: {action}")

    def _handle_operation(self, cmd: str, args: list,
                          operation_id=None) -> dict:
        """Handle operation status queries."""
        if cmd == "operations":
            return self.handlers.show_operations()
        if cmd == "status" and not args:
            if operation_id is not None:
                return self.handlers.show_operation(operation_id)
            return self.handlers.show_operations()
        if not args:
            if operation_id is not None:
                return self.handlers.show_operation(operation_id)
            return self.handlers.show_operations()
        if args[0].lower() in ("list", "ls"):
            return self.handlers.show_operations()
        if args[0].lower() in ("show", "status", "get", "query", "result"):
            target_id = args[1] if len(args) > 1 else operation_id
            return self.handlers.show_operation(target_id)
        return self.handlers.show_operation(args[0])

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
