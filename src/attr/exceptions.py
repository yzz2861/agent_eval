# SPDX-License-Identifier: MIT

from __future__ import annotations


class FrozenError(AttributeError):
    """
    A frozen/immutable instance or attribute have been attempted to be
    modified.

    It mirrors the behavior of ``namedtuples`` by using the same error message
    and subclassing `AttributeError`.

    .. versionadded:: 20.1.0
    """

    def __init__(self):
        msg = "can't set attribute"
        super().__init__(msg)
        self.msg = msg


class FrozenInstanceError(FrozenError):
    """
    A frozen instance has been attempted to be modified.

    .. versionadded:: 16.1.0
    """


class FrozenAttributeError(FrozenError):
    """
    A frozen attribute has been attempted to be modified.

    .. versionadded:: 20.1.0
    """


class AttrsAttributeNotFoundError(ValueError):
    """
    An *attrs* function couldn't find an attribute that the user asked for.

    .. versionadded:: 16.2.0
    """


class NotAnAttrsClassError(ValueError):
    """
    A non-*attrs* class has been passed into an *attrs* function.

    .. versionadded:: 16.2.0
    """


class DefaultAlreadySetError(RuntimeError):
    """
    A default has been set when defining the field and is attempted to be reset
    using the decorator.

    .. versionadded:: 17.1.0
    """


class UnannotatedAttributeError(RuntimeError):
    """
    A class with ``auto_attribs=True`` has a field without a type annotation.

    .. versionadded:: 17.3.0
    """


class PythonTooOldError(RuntimeError):
    """
    It was attempted to use an *attrs* feature that requires a newer Python
    version.

    .. versionadded:: 18.2.0
    """


class NotCallableError(TypeError):
    """
    A field requiring a callable has been set with a value that is not
    callable.

    .. versionadded:: 19.2.0
    """

    def __init__(self, msg, value):
        super(TypeError, self).__init__(msg, value)
        self.msg = msg
        self.value = value

    def __str__(self):
        return str(self.msg)


class SnapshotError(ValueError):
    """
    One or more values could not be included in a read-only snapshot.

    The offending values are identified by their field paths, for example
    ``"rules[1].payload"``.  ``paths`` contains every path that could not be
    snapshotted and ``failures`` maps them to the original exception where
    one is available.

    .. versionadded:: 26.2.0
    """

    def __init__(self, paths, failures=None):
        if isinstance(paths, str):
            paths = [paths]

        self.paths = list(paths)
        self.path = self.paths[0] if self.paths else None
        self.failures = failures if failures is not None else {}
        self.field_path = self.path
        self.unsnapshottable_paths = self.paths
        self.unresolved_paths = self.paths

        details = []
        for path in self.paths:
            reason = self.failures.get(path)
            if reason is None:
                details.append(path)
            else:
                details.append(f"{path} ({reason})")

        msg = "cannot snapshot field path(s): " + ", ".join(details)
        super().__init__(msg)


# Different spellings people naturally use for this failure.
UnsnapshottableValueError = SnapshotError
UnsnapshotableValueError = SnapshotError
NotSnapshotableError = SnapshotError
CannotSnapshotError = SnapshotError
AttrsSnapshotError = SnapshotError
