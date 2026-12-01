from contextlib import contextmanager
from contextvars import ContextVar
from itertools import count


MAIN_CALL = "main"
SHADOW_CALL = "shadow"

__all__ = [
    "MAIN_CALL",
    "SHADOW_CALL",
    "DISPATCH_CALL_ENVIRON_KEY",
    "DISPATCH_TREE_ENVIRON_KEY",
    "DISPATCH_MODE_ENVIRON_KEY",
    "DISPATCH_SHADOW_ENVIRON_KEY",
    "DispatchCall",
    "DispatchTree",
    "current_dispatch_call",
    "dispatch_call",
]

CURRENT_CALL = ContextVar("webob.dispatch.current_call", default=None)
_CALL_IDS = count(1)
DISPATCH_CALL_ENVIRON_KEY = "webob.dispatch.call"
DISPATCH_TREE_ENVIRON_KEY = "webob.dispatch.tree"
DISPATCH_MODE_ENVIRON_KEY = "webob.dispatch.mode"
DISPATCH_SHADOW_ENVIRON_KEY = "webob.dispatch.shadow"


class DispatchCall:
    """A node in a WebOb request dispatch tree."""

    def __init__(self, name, dispatch_mode, parent=None, call_id=None):
        self.id = call_id if call_id is not None else next(_CALL_IDS)
        self.name = name
        self.dispatch_mode = dispatch_mode
        self.is_shadow = dispatch_mode == SHADOW_CALL
        self.parent = parent
        self.tree = None
        self.children = []
        self.response = None
        self.error = None
        self.traceback = None
        self.closed = False

        if parent is not None:
            parent.children.append(self)

    @property
    def root(self):
        call = self

        while call.parent is not None:
            call = call.parent

        return call

    @property
    def depth(self):
        depth = 0
        call = self

        while call.parent is not None:
            depth += 1
            call = call.parent

        return depth

    @property
    def path(self):
        names = []
        call = self

        while call is not None:
            names.append(call.name)
            call = call.parent

        return "/".join(reversed(names))

    def find(self, name):
        if self.name == name or self.path == name:
            return self

        for child in self.children:
            found = child.find(name)

            if found is not None:
                return found

        return None

    def walk(self):
        yield self

        for child in self.children:
            yield from child.walk()

    def close(self):
        for child in self.children:
            child.close()

        if self.closed:
            return

        response = self.response

        if response is not None and self.is_shadow:
            response.close()
            self.response = None

        self.closed = True

    def to_tree(self):
        status = "error" if self.error is not None else "ok"
        lines = [
            f"{'  ' * self.depth}{self.name} "
            f"[{self.dispatch_mode}] {status} ({self.path})"
        ]

        if self.error is not None:
            error_type = type(self.error).__name__
            lines.append(
                f"{'  ' * (self.depth + 1)}{error_type}: {self.error}"
            )

        for child in self.children:
            lines.append(child.to_tree())

        return "\n".join(lines)

    def __repr__(self):
        return f"<DispatchCall {self.path} mode={self.dispatch_mode}>"


class DispatchTree:
    """The root call and all nested calls made while handling a request."""

    def __init__(self, root=None):
        self.roots = []

        if root is not None:
            self.roots.append(root)

    @property
    def root(self):
        return self.roots[0] if self.roots else None

    def add_root(self, call):
        self.roots.append(call)

    @property
    def calls(self):
        calls = []

        for root in self.roots:
            calls.extend(root.walk())

        return calls

    def find(self, name):
        for root in self.roots:
            found = root.find(name)

            if found is not None:
                return found

        return None

    def close(self):
        for root in self.roots:
            root.close()

    def to_tree(self):
        return "\n".join(root.to_tree() for root in self.roots)

    def __str__(self):
        return self.to_tree()


def _unique_name(base_name, used_names):
    if base_name not in used_names:
        used_names.add(base_name)
        return base_name

    index = 2

    while f"{base_name}#{index}" in used_names:
        index += 1

    name = f"{base_name}#{index}"
    used_names.add(name)
    return name


@contextmanager
def dispatch_call(name=None, shadow=False, parent=None):
    parent = parent if parent is not None else CURRENT_CALL.get()
    dispatch_mode = SHADOW_CALL if shadow else MAIN_CALL
    used_names = (
        {call.name for call in parent.walk()} if parent is not None else set()
    )
    call_name = _unique_name(name or dispatch_mode, used_names)
    call = DispatchCall(call_name, dispatch_mode, parent)
    token = CURRENT_CALL.set(call)

    try:
        yield call
    except Exception as exc:
        if getattr(exc, "_webob_dispatch_error_call", None) is None:
            call.error = exc
            call.traceback = exc.__traceback__

            try:
                exc._webob_dispatch_error_call = call
            except Exception:
                pass
        raise
    finally:
        CURRENT_CALL.reset(token)


def current_dispatch_call():
    return CURRENT_CALL.get()
