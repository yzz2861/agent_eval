# python-json-patch - An implementation of the JSON Patch format
# https://github.com/stefankoegl/python-json-patch
#
# Copyright (c) 2011 Stefan Kögl <stefan@skoegl.net>
#
# Redistribution and use in source and binary forms, with or without
# modification, are permitted provided that the following conditions are met:
#
# 1. Redistributions of source code must retain the above copyright notice,
#    this list of conditions and the following disclaimer.
#
# 2. Redistributions in binary form must reproduce the above copyright notice,
#    this list of conditions and the following disclaimer in the documentation
#    and/or other materials provided with the distribution.
#
# 3. Neither the name of the copyright holder nor the names of its
#    contributors may be used to endorse or promote products derived from this
#    software without specific prior written permission.
#
# THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS"
# AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
# IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
# ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE
# LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR
# CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
# SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
# INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
# CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
# ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
# POSSIBILITY OF SUCH DAMAGE.
#

""" Apply JSON-Patches (RFC 6902) """

import bisect
import collections
import copy
import functools
import json
from collections.abc import (Mapping, MutableMapping, MutableSequence,
                             Sequence)
from difflib import SequenceMatcher
from types import MappingProxyType

from jsonpointer import JsonPointer, JsonPointerException


_ST_ADD = 0
_ST_REMOVE = 1

# Up to which product of their lengths DiffBuilder matches up all equal items
# of two lists
_EXACT_MATCH_LIMIT = 500 ** 2


# The from_parts of pointer classes that don't override it, see path_join
_JSONPOINTER_FROM_PARTS = JsonPointer.from_parts.__func__


# Will be parsed by setup.py to determine package metadata
__author__ = 'Stefan Kögl <stefan@skoegl.net>'
__version__ = '1.48'
__website__ = 'https://github.com/stefankoegl/python-json-patch'
__license__ = 'BSD-3-Clause'


class JsonPatchException(Exception):
    """Base Json Patch exception"""

    def __init__(self, *args, **kwargs):
        """Initialize a new instance of a JsonPatchException

        :param op: The operation that failed. It is attached to the exception
                   so that callers can inspect (or modify) the failing patch
                   operation. This is either a :class:`PatchOperation`
                   instance or, if the operation could not be constructed,
                   the raw operation object.
        :type op: PatchOperation or dict or None
        """
        self.op = kwargs.pop('op', None)
        super().__init__(*args, **kwargs)


class InvalidJsonPatch(JsonPatchException):
    """ Raised if an invalid JSON Patch is created """


class JsonPatchConflict(JsonPatchException):
    """Raised if patch could not be applied due to conflict situation such as:
    - attempt to add object key when it already exists;
    - attempt to operate with nonexistence object key;
    - attempt to insert value to array at position beyond its size;
    - etc.
    """


class JsonPatchPathNotFound(JsonPatchConflict):
    """Raised if the location an operation has to act on does not exist.

    This is the case for

    - a ``remove`` or ``replace`` whose ``path`` refers to a non-existent
      object member or array element, and
    - a ``move`` or ``copy`` whose ``from`` refers to a non-existent object
      member or array element.

    It is a subclass of :class:`JsonPatchConflict`, so existing code that
    catches :class:`JsonPatchConflict` continues to work. It can be caught on
    its own to tell a missing location apart from other conflicts, for
    example to implement a ``remove`` that ignores members which are already
    absent (see the tutorial).
    """


class JsonPatchTestFailed(JsonPatchException, AssertionError):
    """ A Test operation failed """


def multidict(ordered_pairs):
    """Convert duplicate keys values to lists."""
    # read all values into lists
    mdict = collections.defaultdict(list)
    for key, value in ordered_pairs:
        mdict[key].append(value)

    return dict(
        # unpack lists that have only 1 item
        (key, values[0] if len(values) == 1 else values)
        for key, values in mdict.items()
    )


# The "object_pairs_hook" parameter is used to handle duplicate keys when
# loading a JSON object.
_jsonloads = functools.partial(json.loads, object_pairs_hook=multidict)


def apply_patch(doc, patch, in_place=False, pointer_cls=JsonPointer,
                atomic=False):
    """Apply patch operations to the specified JSON document.

    :param doc: JSON document, including arrays and scalar values.
    :type doc: object

    :param patch: Iterable of operation dicts or a raw JSON-encoded string.
    :type patch: iterable or str

    :param in_place: While ``True`` patch will modify target document.
                     By default patch will be applied to document copy.
    :type in_place: bool

    :param pointer_cls: JSON pointer class to use.
    :type pointer_cls: Type[JsonPointer]

    :param atomic: With ``in_place=True``, undo the changes of all preceding
                   operations if an operation fails, so that ``doc`` is
                   either fully patched or left unchanged. See
                   :meth:`JsonPatch.apply`.
    :type atomic: bool

    :return: Resulting document, which may have a different type from ``doc``.
    :rtype: object

    >>> doc = {'foo': 'bar'}
    >>> patch = [{'op': 'add', 'path': '/baz', 'value': 'qux'}]
    >>> other = apply_patch(doc, patch)
    >>> doc is not other
    True
    >>> other == {'foo': 'bar', 'baz': 'qux'}
    True
    >>> patch = [{'op': 'add', 'path': '/baz', 'value': 'qux'}]
    >>> apply_patch(doc, patch, in_place=True) == {'foo': 'bar', 'baz': 'qux'}
    True
    >>> doc == other
    True
    """

    if isinstance(patch, (str, bytes)):
        patch = JsonPatch.from_string(patch, pointer_cls=pointer_cls)
    else:
        patch = JsonPatch(patch, pointer_cls=pointer_cls)
    return patch.apply(doc, in_place, atomic=atomic)


def make_patch(src, dst, pointer_cls=JsonPointer, generate_test_ops=False):
    """Generates patch by comparing two document objects. Actually is
    a proxy to :meth:`JsonPatch.from_diff` method. The resulting patch
    transforms `src` into `dst`, so it has to be applied to `src` (or to a
    document equal to it).

    :param src: Source JSON document, including arrays and scalar values.
    :type src: object

    :param dst: Target JSON document, including arrays and scalar values.
    :type dst: object

    :param pointer_cls: JSON pointer class to use. The paths of the
                        created operations are written with
                        :func:`path_join`, so they use its syntax.
    :type pointer_cls: Type[JsonPointer]

    :param generate_test_ops: Precede each ``remove`` and ``replace``
                              operation by a ``test`` operation that checks
                              the value it removes or replaces, so the patch
                              fails on documents that differ from `src` there.
    :type generate_test_ops: bool

    :raises TypeError: if the documents differ in an object member whose
                       name is not a string, see :meth:`JsonPatch.from_diff`.

    >>> src = {'foo': 'bar', 'numbers': [1, 3, 4, 8]}
    >>> dst = {'baz': 'qux', 'numbers': [1, 4, 7]}
    >>> patch = make_patch(src, dst)
    >>> new = patch.apply(src)
    >>> new == dst
    True
    """

    return JsonPatch.from_diff(src, dst, pointer_cls=pointer_cls,
                               generate_test_ops=generate_test_ops)


def path_split(path, pointer_cls=JsonPointer):
    """Splits the ``path`` (or ``from``) of an operation into its parts.

    The parts are the unescaped reference tokens of the JSON Pointer: ``~1``
    becomes ``/`` and ``~0`` becomes ``~``. They are always strings, also
    those that refer to array elements, as only the document a path is
    applied to tells whether a part is an object key or an array index.

    This is the reverse of :func:`path_join`.

    :param path: The path, a JSON Pointer such as ``'/foo/0'``.
    :type path: str

    :param pointer_cls: JSON pointer class to parse the path with.
    :type pointer_cls: Type[JsonPointer]

    :return: The unescaped parts of the path; empty for the whole document
             (the path ``''``).
    :rtype: tuple[str, ...]

    :raises JsonPointerException: if ``path`` is not a valid JSON Pointer.

    >>> path_split('/foo/0')
    ('foo', '0')
    >>> path_split('/~1fields~1test/a~0b')
    ('/fields/test', 'a~b')
    >>> path_split('')
    ()
    """
    return tuple(pointer_cls(path).parts)


def path_join(parts, pointer_cls=JsonPointer):
    """Joins unescaped parts into a path, as used in the ``path`` (or
    ``from``) of an operation.

    Each part is converted to a string and escaped: ``~`` becomes ``~0`` and
    ``/`` becomes ``~1``. Integers can be used for array indices.

    This is the reverse of :func:`path_split`. :meth:`JsonPatch.from_diff`
    and :func:`make_patch` use it to write the paths of the operations they
    create, so these use the syntax of their ``pointer_cls``.

    If ``pointer_cls`` overrides ``JsonPointer.from_parts``,
    the path is ``pointer_cls.from_parts(parts).path``, so a pointer class
    with a different path syntax overrides ``from_parts`` to build pointers
    from parts. Otherwise the path is a JSON Pointer as defined by RFC 6901,
    and ``pointer_cls`` is not used, as ``from_parts`` of ``JsonPointer``
    always builds such a pointer.

    :param parts: The object keys and array indices that lead to the
                  location; empty for the whole document.
    :type parts: Iterable[str | int]

    :param pointer_cls: JSON pointer class to build the path with.
    :type pointer_cls: Type[JsonPointer]

    :return: The path, a JSON Pointer.
    :rtype: str

    >>> path_join(['foo', 0])
    '/foo/0'
    >>> path_join(['/fields/test', 'a~b'])
    '/~1fields~1test/a~0b'
    >>> path_join([])
    ''
    """
    from_parts = getattr(pointer_cls, 'from_parts', None)
    if from_parts is None or \
            getattr(from_parts, '__func__', None) is _JSONPOINTER_FROM_PARTS:
        # Also for subclasses that only change how paths are parsed, which
        # JsonPointer.from_parts would parse an RFC 6901 pointer with
        return _to_pointer(parts)

    return from_parts(parts).path


class _NullJournal:
    """Performs the changes of patch operations without recording them."""

    @staticmethod
    def setitem(container, key, value):
        container[key] = value

    @staticmethod
    def delitem(container, key):
        del container[key]

    @staticmethod
    def insert(container, index, value):
        container.insert(index, value)

    @staticmethod
    def append(container, value):
        container.append(value)


_NO_JOURNAL = _NullJournal()


class _Journal:
    """Performs the changes of patch operations and records how to undo them.

    Each undo step refers to the changed container itself rather than to a
    path. As :meth:`rollback` undoes the steps in reverse order, every
    container is in the same state as right after its change when the step is
    undone, so list indices still refer to the same items. Removed and
    replaced values are kept as they are; they are detached from the
    document, so restoring them needs no copy.

    Restoring a removed member adds it at the end of its mapping, so the
    order of the members of each dict that loses one is recorded once, and
    restored after all steps have been undone. This is limited to dicts
    (including subclasses such as OrderedDict or Counter), whose order is the
    order of insertion; moving a member of other mappings, such as a
    ChainMap, to the end can add it to a different underlying mapping.
    """

    def __init__(self):
        self._undo = []
        # id of a mapping -> (mapping, its keys before the first removal)
        self._orders = {}

    def setitem(self, container, key, value):
        if (isinstance(container, MutableMapping) and key not in container or
                # a ChainMap adds the members of its other mappings that are
                # set to its first one
                isinstance(container, collections.ChainMap) and
                key not in container.maps[0]):
            container[key] = value
            self._undo.append((_undo_delitem, container, key))
        else:
            old = container[key]
            container[key] = value
            self._undo.append((_undo_setitem, container, key, old))

    def delitem(self, container, key):
        # reading a missing member can create it, e.g. in a defaultdict
        if isinstance(container, Mapping) and key not in container:
            raise KeyError(key)
        old = container[key]
        if isinstance(container, MutableSequence):
            del container[key]
            self._undo.append((_undo_insert, container, key, old))
        elif isinstance(container, MutableMapping):
            if (isinstance(container, dict) and
                    id(container) not in self._orders):
                self._orders[id(container)] = (container, list(container))
            del container[key]
            self._undo.append((_undo_setitem, container, key, old))
        else:
            del container[key]
            self._undo.append((_undo_setitem, container, key, old))

    def insert(self, container, index, value):
        container.insert(index, value)
        self._undo.append((_undo_delitem, container, index))

    def append(self, container, value):
        if (isinstance(container, collections.deque) and
                container.maxlen is not None and
                len(container) == container.maxlen):
            # A full bounded deque drops its first item to make room
            if container.maxlen:
                dropped = container[0]
                container.append(value)
                self._undo.append((_undo_dropping_append, container, dropped))
            else:
                container.append(value)  # it stays empty
            return
        container.append(value)
        # the list may shrink again before this step is undone, but by then
        # it has the same length as right after the append
        self._undo.append((_undo_delitem, container, len(container) - 1))

    def rollback(self):
        """Undoes all recorded changes, the most recent one first."""
        while self._undo:
            step = self._undo.pop()
            step[0](*step[1:])
        for mapping, keys in self._orders.values():
            _reorder(mapping, keys)
        self._orders.clear()


def _undo_setitem(container, key, value):
    container[key] = value


def _undo_delitem(container, key):
    del container[key]


def _undo_insert(container, index, value):
    container.insert(index, value)


def _undo_dropping_append(deque, dropped):
    del deque[-1]
    deque.appendleft(dropped)


def _reorder(mapping, keys):
    """Restores the order of the members of a mapping after a rollback.

    ``keys`` are its keys before its first removal. They can include
    members that the patch added before, and that the rollback has removed
    again; the original members appear in it in their original order.
    """
    keys = [key for key in keys if key in mapping]
    start = next((index for index, (key, original)
                  in enumerate(zip(mapping, keys)) if key != original),
                 len(keys))
    # Move the members from the first misplaced one on to the end. Unlike
    # update(), which e.g. a Counter uses to add counts, this only uses the
    # operations the rollback itself uses
    for key in keys[start:]:
        mapping[key] = mapping.pop(key)


def _plain_operation(operation, pointer_cls):
    """Returns operation as a dict whose 'path' and 'from' are strings.

    Both can be given as pointer objects instead. These are replaced by
    their paths, so that the operation is JSON-serializable, and can be
    compared to one that was given the paths. This is done in a copy; an
    operation that is a dict already and has no pointer objects is returned
    as it is.
    """
    paths = {member: operation[member].path for member in ('path', 'from')
             if member in operation and
             isinstance(operation[member], pointer_cls)}
    if paths:
        return dict(operation, **paths)
    return operation if isinstance(operation, dict) else dict(operation)


class PatchOperation:
    """A single operation inside a JSON Patch."""

    def __init__(self, operation, pointer_cls=JsonPointer):
        self.pointer_cls = pointer_cls

        if not operation.__contains__('path'):
            raise InvalidJsonPatch("Operation must have a 'path' member", op=operation)

        if isinstance(operation['path'], self.pointer_cls):
            self.location = operation['path'].path
            self.pointer = operation['path']
        else:
            self.location = operation['path']
            try:
                self.pointer = self.pointer_cls(self.location)
            except TypeError:
                raise InvalidJsonPatch("Invalid 'path'", op=operation)

        # Setters update operation members, even when the input is read-only.
        self.operation = operation if isinstance(operation, dict) else dict(operation)

    def _from_pointer(self):
        """Builds the pointer of the 'from' member like __init__ builds the
        one of 'path'."""
        try:
            from_ptr = self.operation['from']
        except KeyError:
            raise InvalidJsonPatch(
                "The operation does not contain a 'from' member", op=self)

        if isinstance(from_ptr, self.pointer_cls):
            return from_ptr

        try:
            return self.pointer_cls(from_ptr)
        except TypeError:
            raise InvalidJsonPatch("Invalid 'from'", op=self)

    def apply(self, obj):
        """Applies the patch operation to the specified object."""
        return self._apply(obj, _NO_JOURNAL)

    def _apply(self, obj, journal):
        """Applies the operation, making all changes through ``journal``, so
        that :meth:`JsonPatch.apply` can undo them with ``atomic=True``.

        Subclasses either implement this method or override :meth:`apply`.
        """
        raise NotImplementedError('should implement the patch operation.')

    def __hash__(self):
        # Other members can hold arrays or objects, which are unhashable.
        # Operations that compare equal still have equal 'op' and 'path'.
        operation = _plain_operation(self.operation, self.pointer_cls)
        return hash((operation.get('op'), operation['path']))

    def __eq__(self, other):
        if not isinstance(other, PatchOperation):
            return False
        # e.g. tests for 1 and for true behave differently
        # and paths are equal to pointer objects for them
        return _json_equal(
            _plain_operation(self.operation, self.pointer_cls),
            _plain_operation(other.operation, other.pointer_cls))

    @property
    def path(self):
        """The location of the object or array that contains the target of
        the operation, i.e. its ``path`` without the last part, written in
        the syntax of ``pointer_cls`` (see :func:`path_join`).

        For example ``'/a/0'`` for the ``path`` ``'/a/0/b'``, and ``''`` for
        a target at the top level of the document. The last part is
        :attr:`key`.
        """
        return path_join(self.pointer.parts[:-1], self.pointer_cls)

    @property
    def key(self):
        """The last part of ``path``, as returned by :meth:`get_part`.
        Setting it changes the ``path`` member of the operation."""
        return self.get_part(-1)

    @key.setter
    def key(self, value):
        self.set_part(-1, value)

    def get_part(self, index):
        """Returns the part of ``path`` at ``index``, unescaped.

        The part is converted to an int if ``int()`` accepts it, and is a
        str otherwise. Whether it is an array index or an object key is not
        checked, as only the document tells, so numeric object keys are
        converted as well: ``'01'`` and ``'1_0'`` become ``1`` and ``10``.
        To get the exact keys, use :func:`path_split` or ``pointer.parts``.

        >>> op = RemoveOperation({'op': 'remove', 'path': '/a/0/01/b'})
        >>> [op.get_part(i) for i in range(4)]
        ['a', 0, 1, 'b']
        >>> path_split(op.location)
        ('a', '0', '01', 'b')
        """
        try:
            return int(self.pointer.parts[index])
        except ValueError:
            return self.pointer.parts[index]

    def set_part(self, index, value):
        self.pointer.parts[index] = str(value)
        self.location = self.pointer.path
        self.operation['path'] = self.location


class RemoveOperation(PatchOperation):
    """Removes an object property or an array element."""

    def _apply(self, obj, journal):
        subobj, part = self.pointer.to_last(obj)

        if part is None:
            raise JsonPatchConflict("can't remove the whole document", op=self)

        if isinstance(subobj, Sequence) and not isinstance(part, int):
            raise JsonPointerException("invalid array index '{0}'".format(part))

        try:
            journal.delitem(subobj, part)
        except (KeyError, IndexError):
            msg = "can't remove a non-existent object '{0}'".format(part)
            raise JsonPatchPathNotFound(msg, op=self)
        except TypeError as ex:
            raise JsonPatchConflict(str(ex), op=self)

        return obj


class AddOperation(PatchOperation):
    """Adds an object property or an array element."""

    def _apply(self, obj, journal):
        try:
            value = self.operation["value"]
        except KeyError:
            raise InvalidJsonPatch(
                "The operation does not contain a 'value' member", op=self)

        # Insert a copy so the document does not share mutable values with
        # the patch; otherwise later operations would modify the patch itself.
        value = copy.deepcopy(value)
        if journal is _NO_JOURNAL:
            # subclasses may override _add without the journal parameter
            return self._add(obj, value)
        return self._add(obj, value, journal)

    def _add(self, obj, value, journal=_NO_JOURNAL):
        subobj, part = self.pointer.to_last(obj)

        if part is None:
            return value  # we're replacing the root, whatever its type

        if isinstance(subobj, MutableSequence):
            if part == '-':
                journal.append(subobj, value)

            elif part > len(subobj) or part < 0:
                raise JsonPatchConflict("can't insert outside of list", op=self)

            else:
                journal.insert(subobj, part, value)

        elif isinstance(subobj, MutableMapping):
            journal.setitem(subobj, part, value)

        else:
            raise JsonPatchConflict("unable to fully resolve json pointer {0}, part {1}".format(self.location, part), op=self)
        return obj


class ReplaceOperation(PatchOperation):
    """Replaces an object property or an array element by a new value."""

    def _apply(self, obj, journal):
        try:
            value = self.operation["value"]
        except KeyError:
            raise InvalidJsonPatch(
                "The operation does not contain a 'value' member", op=self)

        # copied for the same reason as in AddOperation._apply
        value = copy.deepcopy(value)

        subobj, part = self.pointer.to_last(obj)

        if part is None:
            return value

        if isinstance(subobj, MutableSequence):
            # '-' only refers to the (nonexistent) element after the end of
            # an array; for an object it is an ordinary member name
            if part == "-":
                raise InvalidJsonPatch("'path' with '-' can't be applied to 'replace' operation", op=self)

            if part >= len(subobj) or part < 0:
                raise JsonPatchPathNotFound("can't replace outside of list", op=self)

        elif isinstance(subobj, MutableMapping):
            if part not in subobj:
                msg = "can't replace a non-existent object '{0}'".format(part)
                raise JsonPatchPathNotFound(msg, op=self)
        else:
            raise JsonPatchConflict("unable to fully resolve json pointer {0}, part {1}".format(self.location, part), op=self)

        journal.setitem(subobj, part, value)
        return obj


class MoveOperation(PatchOperation):
    """Moves an object property or an array element to a new location."""

    def _apply(self, obj, journal):
        from_ptr = self._from_pointer()

        # Checked before anything is resolved, as removing an array element
        # shifts its siblings, so the target would resolve to a different
        # location. This also covers moving the whole document ('from' is "").
        if self.pointer != from_ptr and self.pointer.contains(from_ptr):
            raise JsonPatchConflict('Cannot move values into their own children', op=self)

        subobj, part = _to_existing_last(from_ptr, obj)

        # Moving the whole document onto itself is a no-op
        if part is None:
            return obj

        try:
            value = subobj[part]
        except (KeyError, IndexError) as ex:
            raise JsonPatchPathNotFound(str(ex), op=self)

        # If source and target are equal, this is a no-op
        if self.pointer == from_ptr:
            return obj

        try:
            obj = RemoveOperation({
                'op': 'remove',
                'path': self.operation['from']
            }, pointer_cls=self.pointer_cls)._apply(obj, journal)

            # the value has been detached from its old location, so no copy
            # needed
            obj = AddOperation({
                'op': 'add',
                'path': self.location,
            }, pointer_cls=self.pointer_cls)._add(obj, value, journal)
        except JsonPatchException as ex:
            # report the failure against this operation rather than the
            # internal, synthetic remove / add operations
            ex.op = self
            raise

        return obj

    @property
    def from_path(self):
        """Like :attr:`PatchOperation.path`, but of the ``from`` member: the location of
        the object or array that contains the moved value."""
        from_ptr = self._from_pointer()
        return path_join(from_ptr.parts[:-1], self.pointer_cls)

    @property
    def from_key(self):
        """The last part of ``from``, as returned by
        :meth:`get_from_part`. Setting it changes the ``from`` member of the
        operation."""
        return self.get_from_part(-1)

    @from_key.setter
    def from_key(self, value):
        self.set_from_part(-1, value)

    def get_from_part(self, index):
        """Like :meth:`PatchOperation.get_part`, but returns the part of
        ``from`` at ``index``: also numeric object keys become ints."""
        from_ptr = self._from_pointer()
        try:
            return int(from_ptr.parts[index])
        except ValueError:
            return from_ptr.parts[index]

    def set_from_part(self, index, value):
        from_ptr = self._from_pointer()
        from_ptr.parts[index] = str(value)
        self.operation['from'] = from_ptr.path


class TestOperation(PatchOperation):
    """Test value by specified location."""

    def _apply(self, obj, journal):
        try:
            subobj, part = self.pointer.to_last(obj)
            if part is None:
                val = subobj
            else:
                val = self.pointer.walk(subobj, part)
        except JsonPointerException as ex:
            raise JsonPatchTestFailed(str(ex), op=self)

        try:
            value = self.operation['value']
        except KeyError:
            raise InvalidJsonPatch(
                "The operation does not contain a 'value' member", op=self)

        if not _json_equal(val, value):
            msg = '{0} ({1}) is not equal to tested value {2} ({3})'
            raise JsonPatchTestFailed(msg.format(val, type(val),
                                                 value, type(value)), op=self)

        return obj


class CopyOperation(PatchOperation):
    """ Copies an object property or an array element to a new location """

    def _apply(self, obj, journal):
        from_ptr = self._from_pointer()

        subobj, part = _to_existing_last(from_ptr, obj)
        try:
            value = copy.deepcopy(subobj if part is None else subobj[part])
        except (KeyError, IndexError) as ex:
            raise JsonPatchPathNotFound(str(ex), op=self)

        # value is already a deep copy, no need to copy it again
        try:
            obj = AddOperation({
                'op': 'add',
                'path': self.location,
            }, pointer_cls=self.pointer_cls)._add(obj, value, journal)
        except JsonPatchException as ex:
            # report the failure against this operation rather than the
            # internal, synthetic add operation
            ex.op = self
            raise

        return obj


class AppendOperation(PatchOperation):
    """Appends a string suffix to an existing string (not part of RFC 6902)."""

    def _apply(self, obj, journal):
        try:
            value = self.operation['value']
        except KeyError:
            raise InvalidJsonPatch("The operation does not contain a 'value' member", op=self)
        if not isinstance(value, str):
            raise JsonPatchConflict("Cannot append a non-string value", op=self)

        try:
            subobj, part = self.pointer.to_last(obj)
        except JsonPointerException as ex:
            raise JsonPatchPathNotFound(str(ex), op=self)

        if part is None:
            raise JsonPatchConflict("Cannot append to root document", op=self)
        if isinstance(subobj, MutableSequence):
            if not isinstance(part, int) or part < 0 or part >= len(subobj):
                raise JsonPatchPathNotFound("Cannot append outside of list", op=self)
        elif isinstance(subobj, MutableMapping):
            if part not in subobj:
                raise JsonPatchPathNotFound("Cannot append to a non-existent member", op=self)
        else:
            raise JsonPatchConflict("Cannot append to a non-string value", op=self)

        if not isinstance(subobj[part], str):
            raise JsonPatchConflict("Cannot append to a non-string value", op=self)
        journal.setitem(subobj, part, subobj[part] + value)
        return obj


def _restore(obj, saved):
    """Restores the contents of a document from a copy of it.

    Only the items of mappings and sequences are restored, not other state
    that a custom operation can change, such as attributes or the list of
    mappings of a ChainMap.
    """
    if isinstance(obj, collections.ChainMap):
        # restore each mapping, so that none takes over another's members
        for mapping, saved_mapping in zip(obj.maps, saved.maps):
            _restore(mapping, saved_mapping)
    elif isinstance(obj, MutableMapping):
        obj.clear()
        obj.update(saved)
    elif isinstance(obj, MutableSequence):
        # not obj[:] = saved, as e.g. deque doesn't support slices
        obj.clear()
        obj.extend(saved)
    # Immutable containers can't have changed, but their children can
    elif isinstance(obj, Mapping):
        for key in saved:
            _restore(obj[key], saved[key])
    elif isinstance(obj, Sequence) and not isinstance(obj, (str, bytes)):
        for item, saved_item in zip(obj, saved):
            _restore(item, saved_item)


_JOURNALED_OPERATIONS = (
    RemoveOperation, AddOperation, ReplaceOperation, MoveOperation,
    TestOperation, CopyOperation,
)


def _supports_journal(operation):
    """Whether all changes of ``operation`` go through its journal, which is
    the case for the built-in operations unless a subclass, or the operation
    object itself, changes how they are applied."""
    overridden = getattr(operation, '__dict__', {})
    if any(name in overridden for name in ('apply', '_apply', '_add')):
        return False
    cls = type(operation)
    if getattr(cls, 'apply', None) is not PatchOperation.apply:
        return False
    if not any(getattr(cls, '_apply', None) is base._apply
               for base in _JOURNALED_OPERATIONS):
        return False
    if isinstance(operation, AddOperation) and cls._add is not AddOperation._add:
        return False
    return True


class JsonPatch:
    """A JSON Patch is an iterable of Patch Operations.

    Accepts sequences, iterators, generators, and other iterables of operation
    dictionaries. Non-sequence inputs are materialized before validation so
    the resulting patch can be applied repeatedly.

    >>> patch = JsonPatch([
    ...     {'op': 'add', 'path': '/foo', 'value': 'bar'},
    ...     {'op': 'add', 'path': '/baz', 'value': [1, 2, 3]},
    ...     {'op': 'remove', 'path': '/baz/1'},
    ...     {'op': 'test', 'path': '/baz', 'value': [1, 3]},
    ...     {'op': 'replace', 'path': '/baz/0', 'value': 42},
    ...     {'op': 'remove', 'path': '/baz/1'},
    ... ])
    >>> doc = {}
    >>> result = patch.apply(doc)
    >>> expected = {'foo': 'bar', 'baz': [42]}
    >>> result == expected
    True

    JsonPatch object is iterable, so you can easily access each patch
    statement in a loop:

    >>> lpatch = list(patch)
    >>> expected = {'op': 'add', 'path': '/foo', 'value': 'bar'}
    >>> lpatch[0] == expected
    True
    >>> lpatch == patch.patch
    True

    Also JsonPatch could be converted directly to :class:`bool` if it contains
    any operation statements:

    >>> bool(patch)
    True
    >>> bool(JsonPatch([]))
    False

    This behavior is very handy with :func:`make_patch` to write more readable
    code:

    >>> old = {'foo': 'bar', 'numbers': [1, 3, 4, 8]}
    >>> new = {'baz': 'qux', 'numbers': [1, 4, 7]}
    >>> patch = make_patch(old, new)
    >>> if patch:
    ...     # document have changed, do something useful
    ...     patch.apply(old)    #doctest: +ELLIPSIS
    {...}
    """
    json_dumper = staticmethod(json.dumps)
    json_loader = staticmethod(_jsonloads)

    operations = MappingProxyType({
        'remove': RemoveOperation,
        'add': AddOperation,
        'replace': ReplaceOperation,
        'move': MoveOperation,
        'test': TestOperation,
        'copy': CopyOperation,
    })

    def __init__(self, patch, pointer_cls=JsonPointer):
        self.pointer_cls = pointer_cls

        if isinstance(patch, (str, bytes, Mapping)):
            raise InvalidJsonPatch("Document is expected to be sequence of operations")
        try:
            self.patch = list(patch)
        except TypeError:
            raise InvalidJsonPatch("Document is expected to be sequence of operations")

        # Verify that the structure of the patch document
        # is correct by retrieving each patch element.
        # Much of the validation is done in the initializer
        # though some is delayed until the patch is applied.
        for index, op in enumerate(self.patch):
            # We're only checking for strings in the following check
            # for two reasons:
            #
            # - It should come from JSON, which only allows strings as
            #   dictionary keys, so having a string here unambiguously means
            #   someone used: {"op": ..., ...} instead of [{"op": ..., ...}].
            #
            # - There's no possible false positive: if someone give a sequence
            #   of mappings, this won't raise.
            if isinstance(op, (str, bytes)):
                raise InvalidJsonPatch("Document is expected to be sequence of "
                                       "operations, got a sequence of strings.",
                                       op=op)

            self._get_operation(op)
            # Keep validation errors tied to the original input, but expose
            # concrete, JSON-serializable operation dictionaries on success.
            self.patch[index] = _plain_operation(op, self.pointer_cls)

    def __str__(self):
        """str(self) -> self.to_string()"""
        return self.to_string()

    def __bool__(self):
        return bool(self.patch)

    def __iter__(self):
        return iter(self.patch)

    def __hash__(self):
        return hash(tuple(self._ops))

    def __eq__(self, other):
        if not isinstance(other, JsonPatch):
            return False
        return self._ops == other._ops

    @classmethod
    def from_string(cls, patch_str, loads=None, pointer_cls=JsonPointer):
        """Creates JsonPatch instance from string source.

        :param patch_str: JSON patch as raw string.
        :type patch_str: str

        :param loads: A function of one argument that loads a serialized
                      JSON string.
        :type loads: Callable

        :param pointer_cls: JSON pointer class to use.
        :type pointer_cls: Type[JsonPointer]

        :return: :class:`JsonPatch` instance.
        """
        json_loader = loads or cls.json_loader
        patch = json_loader(patch_str)
        return cls(patch, pointer_cls=pointer_cls)

    @classmethod
    def from_diff(
            cls, src, dst, optimization=True, dumps=None,
            pointer_cls=JsonPointer, generate_test_ops=False,
    ):
        """Creates JsonPatch instance based on comparison of two document
        objects. Json patch would be created for `src` argument against `dst`
        one. The resulting patch transforms `src` into `dst`, so it has to be
        applied to `src` (or to a document equal to it).

        Values in the patch are copied, so changing either input document
        afterwards does not change the generated patch.

        :param src: Source JSON document, including arrays and scalar values.
        :type src: object

        :param dst: Target JSON document, including arrays and scalar values.
        :type dst: object

        :param optimization: Generate move operations for matching values.
                             Set to False to use only add, remove and replace.
        :type optimization: bool

        :param dumps: A function of one argument that produces a serialized
                      JSON string.
        :type dumps: Callable

        :param pointer_cls: JSON pointer class to use. The paths of the
                            created operations are written with
                            :func:`path_join`, so they use its syntax.
        :type pointer_cls: Type[JsonPointer]

        :param generate_test_ops: Precede each ``remove`` and ``replace``
                                  operation by a ``test`` operation that checks
                                  the value it removes or replaces, so the patch
                                  fails on documents that differ from `src` there.
        :type generate_test_ops: bool

        :return: :class:`JsonPatch` instance.

        :raises TypeError: if the documents differ in, or inside of, an
                           object member whose name is not a string, such
                           as the ``1`` of ``{1: 'a'}``. The path of an
                           operation can't refer to such a member, which
                           does not exist in JSON. Other differences of
                           documents with such members are no problem.

        >>> src = {'foo': 'bar', 'numbers': [1, 3, 4, 8]}
        >>> dst = {'baz': 'qux', 'numbers': [1, 4, 7]}
        >>> patch = JsonPatch.from_diff(src, dst)
        >>> new = patch.apply(src)
        >>> new == dst
        True
        """
        json_dumper = dumps or cls.json_dumper
        builder = DiffBuilder(src, dst, json_dumper, pointer_cls=pointer_cls,
                              optimization=optimization,
                              generate_test_ops=generate_test_ops)
        builder._compare_values((), None, src, dst)
        ops = _json_copy(list(builder.execute()))
        return cls(ops, pointer_cls=pointer_cls)

    def to_string(self, dumps=None):
        """Returns patch set as JSON string."""
        json_dumper = dumps or self.json_dumper
        return json_dumper(self.patch)

    @property
    def _ops(self):
        return tuple(map(self._get_operation, self.patch))

    def apply(self, obj, in_place=False, atomic=False):
        """Applies the patch to a given object.

        :param obj: JSON document, including arrays and scalar values.
        :type obj: object

        :param in_place: Tweaks the way how patch would be applied - directly to
                         specified `obj` or to its copy.
        :type in_place: bool

        :param atomic: With ``in_place=True``, undo the changes of all
                       preceding operations if an operation fails, so that
                       `obj` is either fully patched or left unchanged. This
                       does not copy the document; it only keeps the values
                       that the patch removes or replaces until it is
                       applied. Patches with custom operations, whose
                       changes can't be undone, copy the document instead.
                       Exact restoration is guaranteed for documents of
                       plain dicts and lists; members that containers such
                       as ``defaultdict`` add when they are only read are
                       not removed again (see the tutorial). Without
                       ``in_place=True``, `obj` is never changed, so this
                       has no effect.
        :type atomic: bool

        :return: Resulting document. Use this return value even with
                 ``in_place=True``, because a root replacement returns a new
                 value rather than modifying the original container.
        """

        if not in_place:
            obj = copy.deepcopy(obj)
            atomic = False

        ops = self._ops

        if not atomic:
            for operation in ops:
                obj = operation.apply(obj)
            return obj

        if not all(map(_supports_journal, ops)):
            # The changes of custom operations can't be undone, so restore
            # the document from a copy instead
            saved = copy.deepcopy(obj)
            original = obj
            try:
                for operation in ops:
                    obj = operation.apply(obj)
            except BaseException:
                _restore(original, saved)
                raise
            return obj

        journal = _Journal()
        try:
            for operation in ops:
                obj = operation._apply(obj, journal)
        except BaseException:
            journal.rollback()
            raise

        return obj

    def rebase_result(self, base, onto, key=None, key_paths=None,
                      check_tests=True):
        """Rebase this patch onto ``onto``, both derived from ``base``.

        See :func:`rebase_result` for the semantics and the structured
        RebaseResult returned.  The patch itself is not modified.
        """
        return rebase_result(base, self, onto, key=key,
                            key_paths=key_paths,
                            pointer_cls=self.pointer_cls,
                            check_tests=check_tests)

    def rebase(self, base, onto, key=None, key_paths=None,
               check_tests=True):
        """Return a copy of this patch with array references rewritten.

        The references are transformed through the move/add/remove
        operations of ``onto``; both patches must be based on the common
        ``base`` document.  Raises RebaseConflict (a JsonPatchConflict)
        when a test precondition fails or both patches change the same
        logical field to different values.  The exception carries the
        concrete operations of both sides.  See :func:`rebase_patch`.
        """
        return rebase_patch(base, self, onto, key=key, key_paths=key_paths,
                            pointer_cls=self.pointer_cls,
                            check_tests=check_tests)

    def _get_operation(self, operation):
        if not isinstance(operation, Mapping):
            raise InvalidJsonPatch("Operation must be an object", op=operation)

        if 'op' not in operation:
            raise InvalidJsonPatch("Operation does not contain 'op' member", op=operation)

        op = operation['op']

        if not isinstance(op, (str, bytes)):
            raise InvalidJsonPatch("Operation's op must be a string", op=operation)

        if op not in self.operations:
            raise InvalidJsonPatch("Unknown operation {0!r}".format(op), op=operation)

        cls = self.operations[op]
        return cls(operation, pointer_cls=self.pointer_cls)


class JsonPatchWithAppend(JsonPatch):
    """A JsonPatch with an optional, non-RFC string append operation.

    Each append operation requires full ``op``, ``path`` and ``value`` members.
    It appends a string suffix to an existing object member or array element.
    The standard JsonPatch class and module-level helpers remain RFC 6902 only.
    """

    operations = MappingProxyType(dict(JsonPatch.operations, append=AppendOperation))

    @classmethod
    def from_diff(cls, src, dst, optimization=True, dumps=None,
                  pointer_cls=JsonPointer, generate_test_ops=False):
        """Creates a patch, using append for string growth in object members.

        Root strings and scalar array elements retain standard diff behavior.
        Options follow JsonPatch.from_diff; optimization=False disables moves,
        while append remains enabled. With generate_test_ops=True, an append
        is preceded by a test of the original string.
        """
        json_dumper = dumps or cls.json_dumper
        builder = _AppendDiffBuilder(src, dst, json_dumper, pointer_cls=pointer_cls,
                                     optimization=optimization,
                                     generate_test_ops=generate_test_ops)
        builder._compare_values((), None, src, dst)
        ops = _json_copy(list(builder.execute()))
        return cls(ops, pointer_cls=pointer_cls)


class DiffBuilder:

    def __init__(self, src_doc, dst_doc, dumps=json.dumps, pointer_cls=JsonPointer,
                 optimization=True, generate_test_ops=False):
        self.dumps = dumps
        # json.dumps builds a JSONEncoder for every call; the default dumps
        # is called once per added and removed value, so cache its encoder
        self._canonical_dumps = (json.JSONEncoder(sort_keys=True).encode
                                 if dumps is json.dumps else None)
        self.pointer_cls = pointer_cls
        self.optimization = optimization
        self.generate_test_ops = generate_test_ops
        # the index of the test operation preceding a remove operation, by
        # the id of the remove operation
        self.remove_tests = {}
        self.index_storage = [{}, {}]
        self.__root = root = []
        self.src_doc = src_doc
        self.dst_doc = dst_doc
        # the _ArrayItems of each array, by the location of the array
        self.arrays = {}
        root[:] = [root, root, None]

    def _move_key(self, value):
        """ A key of value, which is equal for values that are equal in JSON,
        so that e.g. [1] is not moved where [true] is added """
        if self._canonical_dumps is not None:
            try:
                # sort_keys gives the same string as _sorted_members for JSON
                # documents, without building a sorted copy of every added or
                # removed subtree
                return self._canonical_dumps(value)
            except (TypeError, ValueError, RecursionError):
                # Values like UserDict and UserList are normalized by
                # _sorted_members, but the encoder cannot serialize them as
                # they are, so fall through to the generic path below
                pass
        try:
            # Serialized like in _differing_runs
            return self.dumps(_sorted_members(value))
        except (TypeError, ValueError, RecursionError):
            # Values that cannot be serialized, e.g. as they contain
            # themselves, are only moved where they are added unchanged
            return id(value)

    def store_index(self, value, index, st):
        if not self.optimization:
            return
        storage = self.index_storage[st]
        storage.setdefault(self._move_key(value), []).append(index)

    def take_index(self, value, st):
        if not self.optimization:
            return None
        stored = self.index_storage[st].get(self._move_key(value))
        if stored:
            return stored.pop()

    def insert(self, op):
        root = self.__root
        last = root[0]
        last[1] = root[0] = [last, root, op]
        return root[0]

    def remove(self, index):
        link_prev, link_next, _ = index
        link_prev[1] = link_next
        link_next[0] = link_prev
        index[:] = []

    def __iter__(self):
        root = self.__root
        curr = root[1]
        while curr is not root:
            yield curr[2]
            curr = curr[1]

    def execute(self):
        operations = list(self._replay())
        i = 0
        while i < len(operations):
            if i + 1 < len(operations):
                op_first, op_second = operations[i], operations[i + 1]
                if op_first['path'] == op_second['path'] and \
                        op_first['op'] == 'remove' and \
                        op_second['op'] == 'add':
                    yield {
                        'op': 'replace',
                        'path': self._path(op_second['path']),
                        'value': op_second['value'],
                    }
                    i += 2
                    continue

            operation = operations[i]
            for member in ('from', 'path'):
                if member in operation:
                    operation[member] = self._path(operation[member])
            yield operation
            i += 1

    def _path(self, parts):
        """ The path of an operation, in the syntax of pointer_cls """
        for part in parts:
            if isinstance(part, _NonStringKey):
                raise TypeError(
                    "can't create an operation for the object member "
                    "{0!r}: its name is not a string, which the path of an "
                    "operation can't refer to".format(part.key))
        return path_join(parts, self.pointer_cls)

    def _replay(self):
        """ Applies the operations to the arrays of the source document, and
        returns them with the array indices at which they apply """
        for items in self.arrays.values():
            items.reset()

        for op in self:
            operation = dict(op)
            # 'from' is removed before 'path' is added
            if 'from' in op:
                operation['from'] = self._parts(op['from'])
                self._set_present(op['from'], False)

            operation['path'] = self._parts(op['path'])
            if op['op'] == 'remove':
                self._set_present(op['path'], False)
            elif op['op'] in ('add', 'move'):
                self._set_present(op['path'], True)

            yield operation

    def _array_items(self, location):
        """ The _ArrayItems of the array at location """
        items = self.arrays.get(location)
        if items is None:
            items = self.arrays[location] = _ArrayItems()
        return items

    def _location(self, parts):
        """ The location of parts in the current document """
        location = ()
        for part in parts:
            if isinstance(part, int):
                part = self._array_items(location).at(part)
            location += (part,)
        return location

    def _new_location(self, path, key):
        """ The location of an item inserted at key of the container at path
        of the current document """
        location = self._location(path)
        if isinstance(key, int):
            key = self._array_items(location).insert(key)
        return _path_join(location, key)

    def _parts(self, location):
        """ The parts of location in the current document. If location is an
        array item that is not in the array, its index is where it would be
        if it was. """
        return tuple(part.index() if isinstance(part, _ArrayItem) else part
                     for part in location)

    def _set_present(self, location, present):
        """ Adds the array item at location to the current document, or
        removes it, if not present """
        item = location[-1] if location else None
        if isinstance(item, _ArrayItem):
            if present:
                item.array.add(item)
            else:
                item.array.remove(item)

    def _item_added(self, path, key, item):
        target = _path_join(path, key)
        index = self.take_index(item, _ST_REMOVE)
        if index is not None:
            removed = index[2]['path']
            # where the removed item is if it is not removed
            source = self._parts(removed)
            # RFC 6902 does not allow moving a value into its own children
            if not _is_inside(target, source):
                # the value is moved rather than removed, so it is not tested
                test_index = self.remove_tests.pop(id(index[2]), None)
                if test_index is not None:
                    self.remove(test_index)
                self.remove(index)
                if source != target:
                    self.insert({'op': 'move', 'from': removed,
                                 'path': self._new_location(path, key)})
                else:
                    # the removed item stays where the added one would be
                    self._set_present(removed, True)
                return

        new_index = self.insert({'op': 'add',
                                 'path': self._new_location(path, key),
                                 'value': item})
        self.store_index(item, new_index, _ST_ADD)

    def _item_removed(self, path, key, item):
        source = _path_join(path, key)
        location = self._location(source)
        index = self.take_index(item, _ST_ADD)
        if index is not None:
            added_location = index[2]['path']
            added = self._parts(added_location)
            # The documents are compared in order, so the added item is in
            # the part compared already: it is in front of the removed one,
            # and neither inside it nor moved by removing it
            self.remove(index)
            if _without_item(source, added) != added:
                self._set_present(location, False)
                self.insert({'op': 'move', 'from': location,
                             'path': added_location})
            else:
                # the removed item stays where the added one would be
                self._set_present(added_location, False)
            return

        test_index = self._insert_test(location, item)
        self._set_present(location, False)
        new_index = self.insert({'op': 'remove', 'path': location})
        if test_index is not None:
            self.remove_tests[id(new_index[2])] = test_index
        self.store_index(item, new_index, _ST_REMOVE)

    def _insert_test(self, location, value):
        """ Inserts a test operation that checks the value at location, if
        test operations are generated """
        if self.generate_test_ops:
            # like all values, it is copied when the patch is created
            return self.insert({'op': 'test', 'path': location,
                                'value': value})

    def _item_replaced(self, path, key, item, old_item):
        location = self._location(_path_join(path, key))
        self._insert_test(location, old_item)
        self.insert({
            'op': 'replace',
            'path': location,
            'value': item,
        })

    def _compare_dicts(self, path, src, dst):
        added_keys = [key for key in dst if key not in src]
        removed_keys = [key for key in src if key not in dst]
        intersection = [key for key in src if key in dst]

        for key in removed_keys:
            self._item_removed(path, _member_name(key), src[key])

        for key in added_keys:
            self._item_added(path, _member_name(key), dst[key])

        for key in intersection:
            self._compare_values(path, _member_name(key), src[key], dst[key])

    def _differing_runs(self, src, dst):
        """ Returns (i1, i2, j1, j2) for each run of items src[i1:i2] that is
        replaced by dst[j1:j2], between runs of items that both lists have.

        Without matching up the items they both have, inserting an item in
        front of arrays or objects would change all of them that follow. """
        try:
            # Serialized like in _compare_values, so e.g. 1 and True differ,
            # but independent of the order of object members
            src_keys = [self.dumps(_sorted_members(item)) for item in src]
            dst_keys = [self.dumps(_sorted_members(item)) for item in dst]
        except (TypeError, ValueError, RecursionError):
            # Items that cannot be serialized are compared by position
            return [(0, len(src), 0, len(dst))]

        # Only what is between the common start and end is matched up
        shorter = min(len(src), len(dst))
        start = 0
        while start < shorter and src_keys[start] == dst_keys[start]:
            start += 1
        common_end = 0
        while common_end < shorter - start and \
                src_keys[-1 - common_end] == dst_keys[-1 - common_end]:
            common_end += 1
        src_end, dst_end = len(src) - common_end, len(dst) - common_end

        # How many operations replacing src[i1:i2] by dst[j1:j2] takes
        def cost(i1, i2, j1, j2):
            return abs((i2 - i1) - (j2 - j1)) + sum(
                _positional_cost(src[i], dst[j])
                for i, j in zip(range(i1, i2), range(j1, j2))
                if src_keys[i] != dst_keys[j])

        by_position = (start, src_end, start, dst_end)
        position_cost = cost(*by_position)

        # Matching up all items can take time proportional to the product of
        # the list lengths. For longer lists SequenceMatcher does not match
        # up items that are frequent in them, unless next to other matches
        exact = (src_end - start) * (dst_end - start) <= _EXACT_MATCH_LIMIT
        if not exact:
            # It still compares each item with the equal items of the other
            # list that are not frequent, which takes quadratic time for long
            # lists of repeated items. Comparing by position takes quadratic
            # time in its operations as well, as the diff turns them into
            # moves, so matching up may only take about as long
            counts = collections.Counter(dst_keys[start:dst_end])
            comparisons = sum(counts[key] for key in src_keys[start:src_end])
            if comparisons > max(_EXACT_MATCH_LIMIT, position_cost ** 2):
                return [by_position]

        matcher = SequenceMatcher(None, src_keys[start:src_end],
                                  dst_keys[start:dst_end], autojunk=not exact)
        runs = [(start + i1, start + i2, start + j1, start + j2)
                for tag, i1, i2, j1, j2 in matcher.get_opcodes()
                if tag != 'equal']

        # Items can be equal by chance, and matching them up can take more
        # operations than comparing by position: for [2, 3, 5] and [3, 3, 4]
        # it removes 2, replaces 5 and adds 4 instead of replacing 2 and 5.
        # It can also pair up arrays or objects that differ in more members.
        if sum(cost(*run) for run in runs) > position_cost:
            return [by_position]

        return runs

    def _compare_lists(self, path, src, dst):
        # The list has become dst[:j1] + src[i1:] when a run is compared, so
        # src[i1] is at index j1
        for i1, i2, j1, j2 in self._differing_runs(src, dst):
            paired = min(i2 - i1, j2 - j1)
            for key in range(j1, j1 + paired):
                old, new = src[i1 + key - j1], dst[key]
                if isinstance(old, MutableMapping) and \
                        isinstance(new, MutableMapping):
                    self._compare_dicts(_path_join(path, key), old, new)

                elif isinstance(old, MutableSequence) and \
                        isinstance(new, MutableSequence):
                    self._compare_lists(_path_join(path, key), old, new)

                # To ensure we catch changes to JSON, we can't rely on a
                # simple old == new, because it would not recognize the
                # difference between 1 and True, among other things.
                elif self.dumps(old) == self.dumps(new):
                    continue

                else:
                    self._item_removed(path, key, old)
                    self._item_added(path, key, new)

            for old in src[i1 + paired:i2]:
                self._item_removed(path, j1 + paired, old)

            for key in range(j1 + paired, j2):
                self._item_added(path, key, dst[key])

    def _compare_values(self, path, key, src, dst):
        if isinstance(src, MutableMapping) and \
                isinstance(dst, MutableMapping):
            self._compare_dicts(_path_join(path, key), src, dst)

        elif isinstance(src, MutableSequence) and \
                isinstance(dst, MutableSequence):
            self._compare_lists(_path_join(path, key), src, dst)

        # To ensure we catch changes to JSON, we can't rely on a simple
        # src == dst, because it would not recognize the difference between
        # 1 and True, among other things. Using json.dumps is the most
        # fool-proof way to ensure we catch type changes that matter to JSON
        # and ignore those that don't. The performance of this could be
        # improved by doing more direct type checks, but we'd need to be
        # careful to accept type changes that don't matter when JSONified.
        elif self.dumps(src) == self.dumps(dst):
            return

        else:
            self._item_replaced(path, key, dst, src)


class _AppendDiffBuilder(DiffBuilder):

    def _item_replaced(self, path, key, item, old_item):
        if (path or key is not None) and isinstance(old_item, str) and \
                isinstance(item, str) and len(item) > len(old_item) and \
                item.startswith(old_item):
            location = self._location(_path_join(path, key))
            self._insert_test(location, old_item)
            self.insert({'op': 'append', 'path': location,
                         'value': item[len(old_item):]})
        else:
            super()._item_replaced(path, key, item, old_item)


class _NonStringKey(str):
    """ Takes the place of an object key that is not a string in the parts
    of an operation.

    A path can only refer to members whose names are strings: '/1' is the
    member '1', not the member 1. Members with other names are compared like
    all others, as nothing is wrong unless they differ; an operation for
    such a member, or for something in it, can't be written, though (see
    DiffBuilder._path). """

    def __new__(cls, key):
        self = super().__new__(cls, key)
        self.key = key
        return self

    # The member 1 is not the member '1', which this is equal to as a str
    def __eq__(self, other):
        return isinstance(other, _NonStringKey) and self.key == other.key

    def __ne__(self, other):
        return not self == other

    def __hash__(self):
        return hash(self.key)


def _member_name(key):
    """ The part of an operation for the object key """
    return key if isinstance(key, str) else _NonStringKey(key)


def _positional_cost(old, new):
    """ Estimates how many operations change old into new, if the items of
    arrays are compared by position """
    if old == new:
        return 0
    if isinstance(old, MutableMapping) and isinstance(new, MutableMapping):
        return sum(_positional_cost(old[key], new[key]) if key in new else 1
                   for key in old) + sum(key not in old for key in new)
    if isinstance(old, MutableSequence) and isinstance(new, MutableSequence):
        return abs(len(old) - len(new)) + sum(
            _positional_cost(*items) for items in zip(old, new))
    return 1


def _json_equal(first, second):
    """ Compares values the way RFC 6902, 4.6 does: numbers by value, but
    literals like true only with themselves, which Python considers equal to
    1, and arrays and objects member by member """
    if isinstance(first, bool) or isinstance(second, bool):
        return isinstance(first, bool) and isinstance(second, bool) and \
            first == second
    if isinstance(first, Mapping) and isinstance(second, Mapping):
        return len(first) == len(second) and all(
            key in second and _json_equal(first[key], second[key])
            for key in first)
    if isinstance(first, Sequence) and isinstance(second, Sequence) and \
            not isinstance(first, (str, bytes)) and \
            not isinstance(second, (str, bytes)):
        return len(first) == len(second) and all(
            _json_equal(*items) for items in zip(first, second))
    return first == second


def _json_copy(value, memo=None):
    """ Copies a JSON value like copy.deepcopy, but without the generic
    dispatch for dicts, lists and scalars, which dominate patch creation.

    Values that are not plain JSON containers keep the copy.deepcopy
    behaviour, and shared references are preserved through memo. """
    if value is None or type(value) in (str, int, float, bool):
        return value
    if memo is None:
        memo = {}
    value_id = id(value)
    copied = memo.get(value_id)
    if copied is not None:
        return copied
    value_type = type(value)
    if value_type is dict:
        # memo must hold the new dict before the children are copied, so
        # that self-referential documents terminate like copy.deepcopy
        copied = memo[value_id] = {}
        for key, item in value.items():
            # copy.deepcopy copies the keys too, through the same memo, so
            # that a key and a value that are the same object stay shared
            copied[_json_copy(key, memo)] = _json_copy(item, memo)
        return copied
    if value_type is list:
        copied = memo[value_id] = []
        copied.extend(_json_copy(item, memo) for item in value)
        return copied
    return copy.deepcopy(value, memo)


def _sorted_members(value):
    """ Copies the arrays and objects in value, with the members of objects
    sorted by key """
    # Most values are scalars, so they are checked for first
    if value is None or isinstance(value, (str, int, float)):
        return value
    if isinstance(value, MutableMapping):
        return {key: _sorted_members(value[key]) for key in sorted(value)}
    if isinstance(value, MutableSequence):
        return [_sorted_members(item) for item in value]
    return value


# The DiffBuilder works with parts, which are tuples of object keys (str) and
# array indices (int), and with locations, in which _ArrayItem objects take
# the place of array indices. Operations keep locations: when a move replaces
# an earlier 'add' or 'remove', the array indices in the operations after it
# change, but their locations do not.


class _ArrayItem:
    """ An item that an array has at some point of the diff """

    __slots__ = ('array', 'label', 'initial')

    def __init__(self, array, label, initial):
        self.array = array
        self.label = label
        # if the item is in the array of the source document
        self.initial = initial

    def index(self):
        """ The index of the item in the array, or the index it would have if
        it was in the array """
        return bisect.bisect_left(self.array.present_labels, self.label)


class _ArrayItems:
    """ All items that an array has at some point of the diff, and the items
    that it has at the moment, both ordered by their labels.

    The array has its items in this order at every point of the diff, also
    when a move later replaces the 'add' or 'remove' of an item. So an item
    inserted at an index is put directly after the item before it in the
    array: inserting at the index of a removed item inserts before it, if a
    move replaces its 'remove' later. """

    # how far apart the labels of items inserted one after the other are
    step = 1 << 16
    # how far apart labels are at the start and at the ends
    gap = 1 << 32

    def __init__(self):
        self.items = []
        self.labels = []
        self.present = []
        self.present_labels = []

    def at(self, index):
        """ The item at index of the array """
        # the items of the source document follow the items that the diff
        # has dealt with, so they are only created when needed
        while len(self.present) <= index:
            label = self.labels[-1] + self.gap if self.labels else 0
            item = _ArrayItem(self, label, True)
            self.items.append(item)
            self.labels.append(label)
            self.present.append(item)
            self.present_labels.append(label)

        return self.present[index]

    def insert(self, index):
        """ Inserts a new item at index of the array, and returns it """
        position = 0
        if index:
            position = bisect.bisect_right(self.labels,
                                           self.at(index - 1).label)

        if position == 0 or position == len(self.labels):
            if not self.labels:
                label = 0
            elif position == 0:
                label = self.labels[0] - self.gap
            else:
                label = self.labels[-1] + self.gap

        else:
            if self.labels[position] - self.labels[position - 1] < 2:
                self._relabel()
            low, high = self.labels[position - 1], self.labels[position]
            label = low + min(self.step, (high - low) // 2)

        item = _ArrayItem(self, label, False)
        self.items.insert(position, item)
        self.labels.insert(position, label)
        self.add(item)
        return item

    def _relabel(self):
        self.labels = [i * self.gap for i in range(len(self.items))]
        for item, label in zip(self.items, self.labels):
            item.label = label
        self.present_labels = [item.label for item in self.present]

    def add(self, item):
        """ Adds item to the array """
        position = bisect.bisect_left(self.present_labels, item.label)
        self.present.insert(position, item)
        self.present_labels.insert(position, item.label)

    def remove(self, item):
        """ Removes item from the array """
        position = bisect.bisect_left(self.present_labels, item.label)
        del self.present[position]
        del self.present_labels[position]

    def reset(self):
        """ Changes the array back to its items in the source document """
        self.present = [item for item in self.items if item.initial]
        self.present_labels = [item.label for item in self.present]


def _path_join(path, key):
    if key is None:
        return path

    return path + (key,)


def _to_pointer(path):
    """ Fast path of path_join for JsonPointer """
    return ''.join('/' + str(part).replace('~', '~0').replace('/', '~1')
                   for part in path)


def _is_prefix(sub_parts, parts):
    return sub_parts == parts[:len(sub_parts)]


def _is_inside(parts, container):
    return len(parts) > len(container) and _is_prefix(container, parts)


def _shift(parts, depth, offset):
    return parts[:depth] + (parts[depth] + offset,) + parts[depth + 1:]


def _without_item(parts, location):
    """ Changes parts, which assumes that there is an item at location, to
    the item missing """
    depth = len(location) - 1
    if isinstance(location[-1], int) and _is_inside(parts, location[:-1]) \
            and parts[depth] > location[-1]:
        return _shift(parts, depth, -1)

    return parts


def _to_existing_last(pointer, doc):
    """Resolve pointer like JsonPointer.to_last, for a location that has to
    exist.

    The '-' of an array refers to the nonexistent element after its last one.
    """
    subobj, part = pointer.to_last(doc)

    if part == '-' and isinstance(subobj, Sequence):
        raise JsonPointerException("invalid array index '{0}'".format(part))

    return subobj, part


# ---------------------------------------------------------------------------
# Identity-aware rebase of parallel JSON Patches
# ---------------------------------------------------------------------------
#
# Two patches can be produced in parallel from one common base document.
# When one patch moves, adds or removes array items, the other patch still
# refers to those items by the indices of the common draft.  Rebasing
# rewrites the references of the patch being rebased through the operations
# of the other patch, following the same logical array items by their stable
# row keys (or by identity tracked through the replayed operations).  Numeric
# indices are never shifted blindly: a path such as /rows/0/name is resolved
# to the row it addressed in the common draft and located again in the
# document after the other patch's changes.


class OperationReference:
    """A concrete operation of one side of a rebase, for diagnostics."""

    __slots__ = ('side', 'index', 'operation')

    def __init__(self, side, index, operation):
        self.side = side
        self.index = index
        self.operation = dict(operation)

    @property
    def op(self):
        return self.operation.get('op')

    @property
    def path(self):
        return self.operation.get('path')

    @property
    def from_path(self):
        return self.operation.get('from')

    @property
    def value(self):
        return self.operation.get('value')

    def to_dict(self):
        result = {'side': self.side, 'index': self.index}
        result.update(self.operation)
        return result

    def describe(self):
        """One-line, human-readable identification of the operation."""
        location = self.operation.get('path', '')
        if 'from' in self.operation:
            location = 'from {0!r} to {1!r}'.format(
                self.operation.get('from'), self.operation.get('path'))
        text = '{0} operation #{1} ({2}) {3}'.format(
            self.side, self.index, self.op, location)
        if 'value' in self.operation:
            text += ' value={0!r}'.format(self.operation['value'])
        return text

    def __str__(self):
        return self.describe()


class RebaseConflictItem:
    """One conflict found while rebasing two patches from a common base."""

    __slots__ = ('kind', 'message', 'row_key', 'field_path',
                 'rebased_path', 'expected', 'actual', 'ours', 'theirs')

    def __init__(self, kind, message, *, ours=None, theirs=None,
                 row_key=None, field_path=None, rebased_path=None,
                 expected=None, actual=None):
        self.kind = kind
        self.message = message
        self.ours = ours
        self.theirs = theirs
        self.row_key = row_key
        self.field_path = field_path
        self.rebased_path = rebased_path
        self.expected = expected
        self.actual = actual

    def to_dict(self):
        return {
            'kind': self.kind,
            'message': self.message,
            'row_key': self.row_key,
            'field_path': self.field_path,
            'rebased_path': self.rebased_path,
            'expected': self.expected,
            'actual': self.actual,
            'ours': self.ours.to_dict() if self.ours is not None else None,
            'theirs': self.theirs.to_dict() if self.theirs is not None else None,
        }

    def __str__(self):
        return self.message


class RebaseConflict(JsonPatchConflict):
    """Raised when a patch cannot be rebased without a conflict.

    The conflicts list holds RebaseConflictItem instances; every item
    references the concrete operations of both sides that cause the
    conflict.  It is a JsonPatchConflict, so existing handlers catch it.
    """

    def __init__(self, message=None, *, conflicts=None, result=None, op=None):
        self.conflicts = list(conflicts or [])
        self.result = result
        if message is None:
            message = 'patch rebase found {0} conflict(s)'.format(
                len(self.conflicts))
        super().__init__(message, op=op)

    @classmethod
    def from_result(cls, result):
        lines = ['patch rebase found {0} conflict(s):'.format(
            len(result.conflicts))]
        for item in result.conflicts:
            lines.append('- ' + item.message)
            if item.ours is not None:
                lines.append('    ours   : ' + item.ours.describe())
            if item.theirs is not None:
                lines.append('    theirs : ' + item.theirs.describe())
        return cls(chr(10).join(lines), conflicts=result.conflicts,
                   result=result)


class RebaseResult:
    """The outcome of rebasing one patch onto another."""

    __slots__ = ('patch', 'conflicts', 'base', 'onto', 'onto_document',
                 'pointer_cls')

    def __init__(self, patch, conflicts, *, base=None, onto=None,
                 onto_document=None, pointer_cls=JsonPointer):
        self.patch = patch
        self.conflicts = conflicts
        self.base = base
        self.onto = onto
        self.onto_document = onto_document
        self.pointer_cls = pointer_cls

    @property
    def ok(self):
        """True when no conflict or failed precondition was found."""
        return not self.conflicts

    def conflict_dicts(self):
        return [item.to_dict() for item in self.conflicts]

    def merge_document(self):
        """Apply the rebased patch to the document after the onto patch."""
        return self.patch.apply(self.onto_document)


def _canonical_json(value):
    """A stable string key for a JSON-ish value, distinguishing 1/True/'1'."""
    try:
        return json.dumps(value, sort_keys=True, separators=(',', ':'),
                          ensure_ascii=False, default=str)
    except (TypeError, ValueError):
        return repr(value)


class _StableKeyResolver:
    """Resolves the stable row key of array items.

    key is either one field name used for every array of objects or a
    callable taking the item and the unescaped parts of the array path.
    key_paths maps JSON Pointer paths of arrays to a field name or a
    callable, for arrays that use different row keys.
    """

    def __init__(self, key=None, key_paths=None, pointer_cls=JsonPointer):
        self.pointer_cls = pointer_cls
        self.default_field = key if isinstance(key, str) else None
        self.custom_key = key if callable(key) and not isinstance(key, str) else None
        self.array_fields = {}
        if key_paths:
            if not isinstance(key_paths, Mapping):
                raise InvalidJsonPatch(
                    'key_paths must be a mapping of array paths to key specs')
            for array_path, spec in key_paths.items():
                if isinstance(array_path, str):
                    parts = tuple(pointer_cls(array_path).parts)
                else:
                    parts = tuple(array_path)
                self.array_fields[parts] = spec

    def field_spec(self, array_path):
        spec = self.array_fields.get(tuple(array_path))
        if spec is None:
            spec = self.default_field
        return spec

    def row_identity(self, item, array_path):
        """Returns (identity, human readable key value); identity hashable."""
        spec = self.field_spec(array_path)
        if callable(spec):
            try:
                key_value = spec(item, tuple(array_path))
            except Exception:
                key_value = None
            return ('stable-key', 'callable', _canonical_json(key_value)), key_value
        field = spec if isinstance(spec, str) else None
        if field is not None and isinstance(item, Mapping) and field in item:
            key_value = item[field]
            return ('stable-key', field, _canonical_json(key_value)), key_value
        if self.custom_key is not None:
            try:
                key_value = self.custom_key(item, tuple(array_path))
            except Exception:
                key_value = None
            return ('stable-key', 'custom', _canonical_json(key_value)), key_value
        return None, None


class _SymArray:
    """A symbolic array: ordered rows that carry identity tokens."""

    __slots__ = ('path', 'rows')

    def __init__(self, path):
        self.path = path
        self.rows = []


class _SymRow:
    """One element of a _SymArray, carrying its cross-patch identity."""

    __slots__ = ('identity', 'value', 'key_label')

    def __init__(self, identity, value, key_label=None):
        self.identity = identity
        self.value = value
        self.key_label = key_label


class _SymbolicFrame:
    """A JSON document whose array items carry stable identities."""

    __slots__ = ('resolver', 'root', '_new_row_count')

    def __init__(self, document, resolver):
        self.resolver = resolver
        self.root = _build_symbolic(document, resolver, ())
        self._new_row_count = 0

    def new_row_identity(self):
        self._new_row_count += 1
        return ('new-row', self._new_row_count)


def _build_symbolic(value, resolver, path=()):
    if isinstance(value, Mapping):
        return {str(key): _build_symbolic(item, resolver,
                                         path + (str(key),))
                for key, item in value.items()}
    if isinstance(value, Sequence) and not isinstance(
            value, (str, bytes, bytearray)):
        array = _SymArray(path)
        for index, item in enumerate(value):
            item_path = path + (index,)
            identity, key_label = resolver.row_identity(item, path)
            if identity is None:
                identity = ('positional', path, index)
            row = _SymRow(identity,
                          _build_symbolic(item, resolver, item_path),
                          key_label)
            array.rows.append(row)
        return array
    return value


def _unwrap(node):
    if isinstance(node, _SymArray):
        return [_unwrap(row.value) for row in node.rows]
    if isinstance(node, Mapping):
        return {key: _unwrap(item) for key, item in node.items()}
    return node


_DIGITS = set('0123456789')


def _strict_array_index(part):
    """Parses a JSON Pointer array token like JsonPointer.get_part."""
    if not isinstance(part, str) or not part:
        raise JsonPointerException("invalid array index {0!r}".format(part))
    if part == '0':
        return 0
    if part[0] == '0' or any(char not in _DIGITS for char in part):
        raise JsonPointerException(
            "'{0}' is not a valid sequence index".format(part))
    return int(part)


def _last_row_label(labels):
    return next((label for label in reversed(labels)
                 if label is not None), None)


def _resolve_existing(frame, parts):
    """Walks parts that must name existing locations.

    Returns (logical address, reached node, row key labels crossed).
    A logical segment is ('k', key) for an object member or
    ('r', identity) for an array item.
    """
    node = frame.root
    logical = []
    row_labels = []
    for part in parts:
        if isinstance(node, _SymArray):
            index = _strict_array_index(part)
            if index >= len(node.rows):
                raise JsonPatchPathNotFound(
                    "array index {0} is out of range".format(part))
            row = node.rows[index]
            logical.append(('r', row.identity))
            row_labels.append(row.key_label)
            node = row.value
        elif isinstance(node, Mapping):
            if part not in node:
                raise JsonPatchPathNotFound(
                    "object member {0!r} does not exist".format(part))
            logical.append(('k', part))
            node = node[part]
        else:
            raise JsonPatchConflict(
                "cannot resolve pointer part {0!r} through a scalar"
                .format(part))
    return tuple(logical), node, row_labels


def _locate_logical(frame, logical):
    """Locates a logical address in a frame.

    Returns (concrete pointer parts, node), or None when a row or member
    of the address is absent.
    """
    node = frame.root
    concrete = []
    for segment in logical:
        kind = segment[0]
        if kind == 'k':
            key = segment[1]
            if not isinstance(node, Mapping) or key not in node:
                return None
            concrete.append(key)
            node = node[key]
        else:
            identity = segment[1]
            if not isinstance(node, _SymArray):
                return None
            for index, row in enumerate(node.rows):
                if row.identity == identity:
                    concrete.append(index)
                    node = row.value
                    break
            else:
                return None
    return tuple(concrete), node


def _missing_row_identity(logical, frame):
    """Returns the identity of the first array row missing in frame."""
    node = frame.root
    for segment in logical:
        if segment[0] == 'k':
            key = segment[1]
            if not isinstance(node, Mapping) or key not in node:
                return None
            node = node[key]
        else:
            identity = segment[1]
            if not isinstance(node, _SymArray):
                return identity
            for row in node.rows:
                if row.identity == identity:
                    node = row.value
                    break
            else:
                return identity
    return None


class _PlanTrace:
    """What a symbolic replay of one operation references."""

    __slots__ = ('op_name', 'raw', 'target_logical', 'source_logical',
                 'row_key', 'test_ok', 'actual_value', 'plan',
                 'created_identity')

    def __init__(self, op_name, raw):
        self.op_name = op_name
        self.raw = raw
        self.target_logical = None
        self.source_logical = None
        self.row_key = None
        self.test_ok = None
        self.actual_value = None
        self.plan = None
        self.created_identity = None


def _apply_add(frame, path_parts, value, trace, forced_identity=None):
    if not path_parts:
        frame.root = _build_symbolic(value, frame.resolver)
        trace.target_logical = ()
        trace.plan = {'mode': 'root'}
        trace.created_identity = ('root',)
        return

    parent_logical, parent, _ = _resolve_existing(frame, path_parts[:-1])
    last = path_parts[-1]

    if isinstance(parent, _SymArray):
        if last == '-':
            index = len(parent.rows)
            anchor = None
        else:
            index = _strict_array_index(last)
            if index > len(parent.rows):
                raise JsonPatchConflict(
                    "can't insert outside of list", op=trace.raw)
            anchor = parent.rows[index] if index < len(parent.rows) else None

        if forced_identity is not None:
            identity = forced_identity
            key_label = None
        else:
            identity, key_label = frame.resolver.row_identity(value, parent.path)
            if identity is None:
                identity = frame.new_row_identity()

        row = _SymRow(identity,
                      _build_symbolic(value, frame.resolver,
                                      parent.path + (index,)),
                      key_label)
        parent.rows.insert(index, row)
        trace.created_identity = identity
        trace.target_logical = parent_logical + (('r', identity),)
        trace.row_key = key_label
        trace.plan = {
            'mode': 'array_insert',
            'parent_logical': parent_logical,
            'anchor_logical':
                parent_logical + (('r', anchor.identity),)
                if anchor is not None else None,
            'end': anchor is None,
        }

    elif isinstance(parent, Mapping):
        parent[last] = _build_symbolic(value, frame.resolver)
        trace.target_logical = parent_logical + (('k', last),)
        trace.plan = {'mode': 'key', 'parent_logical': parent_logical,
                      'key': last}
    else:
        raise JsonPatchConflict(
            "unable to fully resolve json pointer", op=trace.raw)


def _apply_move(frame, op, pointer_cls, trace):
    from_parts = list(pointer_cls(op['from']).parts)
    path_parts = list(pointer_cls(op['path']).parts)

    if not from_parts:
        # Moving the whole document is a no-op, matching MoveOperation.
        trace.target_logical = ()
        trace.plan = {'mode': 'noop'}
        return

    if _is_inside(path_parts, from_parts):
        raise JsonPatchConflict(
            'Cannot move values into their own children', op=op)

    # Remove the source first, keeping its symbolic token so identity travels.
    src_parent_logical, src_parent, _ = _resolve_existing(
        frame, from_parts[:-1])
    src_last = from_parts[-1]
    moved_row = None
    moved_node = None

    if isinstance(src_parent, _SymArray):
        src_index = _strict_array_index(src_last)
        if src_index >= len(src_parent.rows):
            raise JsonPatchPathNotFound(
                "can't move a non-existent array item", op=op)
        moved_row = src_parent.rows.pop(src_index)
        source_logical = src_parent_logical + (('r', moved_row.identity),)
        trace.row_key = moved_row.key_label
    elif isinstance(src_parent, Mapping):
        if src_last not in src_parent:
            raise JsonPatchPathNotFound(
                "can't move a non-existent object member", op=op)
        moved_node = src_parent.pop(src_last)
        source_logical = src_parent_logical + (('k', src_last),)
    else:
        raise JsonPatchConflict(
            "unable to fully resolve json pointer of from", op=op)

    trace.source_logical = source_logical

    if not path_parts:
        frame.root = moved_row.value if moved_row is not None else moved_node
        trace.target_logical = ()
        trace.plan = {'mode': 'root'}
        return

    # The destination index is interpreted after the source removal, exactly
    # like MoveOperation's remove followed by AddOperation.
    dst_parent_logical, dst_parent, _ = _resolve_existing(
        frame, path_parts[:-1])
    dst_last = path_parts[-1]

    if isinstance(dst_parent, _SymArray):
        if dst_last == '-':
            dst_index = len(dst_parent.rows)
            anchor = None
        else:
            dst_index = _strict_array_index(dst_last)
            if dst_index > len(dst_parent.rows):
                raise JsonPatchConflict(
                    "can't insert outside of list", op=op)
            anchor = (dst_parent.rows[dst_index]
                      if dst_index < len(dst_parent.rows) else None)

        if moved_row is not None:
            row = moved_row
        else:
            identity, key_label = frame.resolver.row_identity(
                moved_node, dst_parent.path)
            if identity is None:
                identity = frame.new_row_identity()
            row = _SymRow(identity, moved_node, key_label)

        dst_parent.rows.insert(dst_index, row)
        trace.created_identity = row.identity
        trace.target_logical = dst_parent_logical + (('r', row.identity),)
        trace.plan = {
            'mode': 'array_insert',
            'parent_logical': dst_parent_logical,
            'anchor_logical':
                dst_parent_logical + (('r', anchor.identity),)
                if anchor is not None else None,
            'end': anchor is None,
        }

    elif isinstance(dst_parent, Mapping):
        dst_parent[dst_last] = (moved_row.value
                                if moved_row is not None else moved_node)
        trace.target_logical = dst_parent_logical + (('k', dst_last),)
        trace.plan = {'mode': 'key', 'parent_logical': dst_parent_logical,
                      'key': dst_last}
    else:
        raise JsonPatchConflict(
            "unable to fully resolve json pointer of path", op=op)


def _apply_copy(frame, op, pointer_cls, trace):
    from_parts = list(pointer_cls(op['from']).parts)
    source_logical, source_node, labels = _resolve_existing(frame, from_parts)
    trace.source_logical = source_logical
    trace.row_key = _last_row_label(labels)
    value = _unwrap(source_node)
    path_parts = list(pointer_cls(op['path']).parts)
    _apply_add(frame, path_parts, value, trace)


def _plan_apply(frame, op, pointer_cls, forced_identity=None):
    """Replays one operation on a symbolic frame and records its references."""
    name = op.get('op')
    trace = _PlanTrace(name, op)

    if name == 'test':
        parts = list(pointer_cls(op['path']).parts)
        logical, node, labels = _resolve_existing(frame, parts)
        trace.target_logical = logical
        trace.row_key = _last_row_label(labels)
        trace.actual_value = _unwrap(node)
        trace.test_ok = _json_equal(trace.actual_value, op.get('value'))
        trace.plan = {'mode': 'existing', 'logical': logical}

    elif name == 'remove':
        parts = list(pointer_cls(op['path']).parts)
        if not parts:
            raise JsonPatchConflict("can't remove the whole document", op=op)
        parent_logical, parent, _ = _resolve_existing(frame, parts[:-1])
        last = parts[-1]
        if isinstance(parent, _SymArray):
            index = _strict_array_index(last)
            if index >= len(parent.rows):
                raise JsonPatchPathNotFound(
                    "can't remove a non-existent array item", op=op)
            row = parent.rows.pop(index)
            trace.target_logical = parent_logical + (('r', row.identity),)
            trace.row_key = row.key_label
        elif isinstance(parent, Mapping):
            if last not in parent:
                raise JsonPatchPathNotFound(
                    "can't remove a non-existent object member", op=op)
            del parent[last]
            trace.target_logical = parent_logical + (('k', last),)
        else:
            raise JsonPatchConflict(
                "unable to fully resolve json pointer", op=op)
        trace.plan = {'mode': 'existing', 'logical': trace.target_logical}

    elif name == 'replace':
        parts = list(pointer_cls(op['path']).parts)
        if not parts:
            frame.root = _build_symbolic(op['value'], frame.resolver)
            trace.target_logical = ()
        else:
            parent_logical, parent, labels = _resolve_existing(
                frame, parts[:-1])
            last = parts[-1]
            if isinstance(parent, _SymArray):
                index = _strict_array_index(last)
                if index >= len(parent.rows):
                    raise JsonPatchPathNotFound(
                        "can't replace outside of list", op=op)
                row = parent.rows[index]
                row.value = _build_symbolic(
                    op['value'], frame.resolver, parent.path + (index,))
                trace.target_logical = parent_logical + (('r', row.identity),)
                trace.row_key = row.key_label
            elif isinstance(parent, Mapping):
                if last not in parent:
                    raise JsonPatchPathNotFound(
                        "can't replace a non-existent object member", op=op)
                parent[last] = _build_symbolic(op['value'], frame.resolver)
                trace.target_logical = parent_logical + (('k', last),)
                trace.row_key = _last_row_label(labels)
            else:
                raise JsonPatchConflict(
                    "unable to fully resolve json pointer", op=op)
        trace.plan = {'mode': 'existing', 'logical': trace.target_logical}

    elif name == 'add':
        parts = list(pointer_cls(op['path']).parts)
        _apply_add(frame, parts, op.get('value'), trace, forced_identity)

    elif name == 'move':
        _apply_move(frame, op, pointer_cls, trace)

    elif name == 'copy':
        _apply_copy(frame, op, pointer_cls, trace)

    else:
        raise InvalidJsonPatch(
            "Unknown operation {0!r}".format(name), op=op)

    return trace


def _emit_path(plan, target_frame, pointer_cls, source_concrete=None):
    """Builds a concrete JSON Pointer string for a recorded plan."""
    mode = plan.get('mode')

    if mode == 'root':
        return ''

    if mode == 'existing':
        located = _locate_logical(target_frame, plan['logical'])
        if located is None:
            return None
        return path_join(located[0], pointer_cls)

    if mode == 'key':
        located = _locate_logical(target_frame, plan['parent_logical'])
        if located is None:
            return None
        return path_join(located[0] + (plan['key'],), pointer_cls)

    if mode == 'array_insert':
        parent = _locate_logical(target_frame, plan['parent_logical'])
        if parent is None:
            return None
        concrete_parent, _ = parent
        if plan.get('end') or plan.get('anchor_logical') is None:
            return path_join(concrete_parent + ('-',), pointer_cls)

        anchor = _locate_logical(target_frame, plan['anchor_logical'])
        if anchor is None:
            return None
        anchor_concrete, _ = anchor
        emit_index = anchor_concrete[-1]

        # A move removes its source before interpreting the destination
        # index; shift the anchor index for that pending removal.
        same_array = (
            source_concrete is not None
            and source_concrete[:-1] == anchor_concrete[:-1]
            and isinstance(source_concrete[-1], int)
            and isinstance(emit_index, int)
            and emit_index > source_concrete[-1]
        )
        if same_array:
            emit_index -= 1

        return path_join(anchor_concrete[:-1] + (emit_index,), pointer_cls)

    return None


def _logical_field_path(logical, pointer_cls):
    """Pointer suffix of object keys after the last array row segment."""
    if not logical:
        return ''
    trailing = []
    for segment in reversed(logical):
        if segment[0] == 'r':
            break
        trailing.append(segment[1])
    trailing.reverse()
    return path_join(trailing, pointer_cls)


def _onto_reference_refs(missing_identity, onto_traces):
    refs = []
    for index, operation, trace in onto_traces:
        logicals = [trace.target_logical, trace.source_logical]
        plan = trace.plan or {}
        for key in ('logical', 'parent_logical', 'anchor_logical'):
            value = plan.get(key)
            if isinstance(value, tuple):
                logicals.append(value)
        for logical in logicals:
            if logical is None:
                continue
            if any(segment == ('r', missing_identity) for segment in logical):
                ref = OperationReference('theirs', index, operation)
                if not any(existing.index == index for existing in refs):
                    refs.append(ref)
                break
    return refs


def _reference_conflict(error, ours_ref, trace, missing_identity,
                        onto_traces):
    cited = (_onto_reference_refs(missing_identity, onto_traces)
             if missing_identity is not None else [])
    removed = any(ref.op == 'remove' for ref in cited)
    kind = ('row_removed_by_other_patch' if removed
            else 'reference_unmapped_after_rebase')
    message = (
        'ours operation #{0} ({1}) references an array item that cannot be '
        'located after the other patch: {2}'.format(
            ours_ref.index, ours_ref.op, error))
    return RebaseConflictItem(
        kind, message, ours=ours_ref,
        theirs=cited[0] if cited else None,
        row_key=trace.row_key, rebased_path=trace.raw.get('path'))


def _coerce_patch(patch, pointer_cls):
    if isinstance(patch, JsonPatch):
        if patch.pointer_cls is pointer_cls:
            return patch
        return JsonPatch(patch.patch, pointer_cls=pointer_cls)
    if isinstance(patch, (str, bytes)):
        return JsonPatch.from_string(patch, pointer_cls=pointer_cls)
    return JsonPatch(patch, pointer_cls=pointer_cls)


class PatchRebaser:
    """Identity-aware rebaser for two patches sharing one base document."""

    def __init__(self, key=None, key_paths=None, pointer_cls=JsonPointer,
                 check_tests=True):
        self.key = key
        self.key_paths = key_paths
        self.pointer_cls = pointer_cls
        self.check_tests = check_tests

    def rebase(self, base, patch, onto):
        return _rebase(base, patch, onto, self)

    def rebase_patch(self, base, patch, onto):
        result = self.rebase(base, patch, onto)
        if result.conflicts:
            raise RebaseConflict.from_result(result)
        return result.patch


def _clone_symbolic(node):
    """Deep-copies a symbolic tree while preserving row identities."""
    if isinstance(node, _SymArray):
        cloned = _SymArray(node.path)
        cloned.rows = [
            _SymRow(row.identity, _clone_symbolic(row.value), row.key_label)
            for row in node.rows]
        return cloned
    if isinstance(node, Mapping):
        return {key: _clone_symbolic(value) for key, value in node.items()}
    return node


def _clone_frame(frame):
    cloned = _SymbolicFrame.__new__(_SymbolicFrame)
    cloned.resolver = frame.resolver
    cloned.root = _clone_symbolic(frame.root)
    cloned._new_row_count = frame._new_row_count
    return cloned


def _onto_writers_for_leaf(logical, onto_traces):
    """References to onto operations that established the leaf's row."""
    row_ids = [segment[1] for segment in logical if segment[0] == 'r']
    if not row_ids:
        return []
    target_id = row_ids[-1]
    refs = []
    for index, operation, trace in onto_traces:
        if trace.op_name not in ('add', 'replace', 'move'):
            continue
        logicals = [trace.target_logical, trace.source_logical]
        plan = trace.plan or {}
        for key in ('logical', 'parent_logical', 'anchor_logical'):
            value = plan.get(key)
            if isinstance(value, tuple):
                logicals.append(value)
        touches = any(
            logical is not None and
            any(segment == ('r', target_id) for segment in logical)
            for logical in logicals)
        if touches:
            refs.append(OperationReference('theirs', index, operation))
    return refs


def _write_conflict_items(index, operation, ours_ref, trace, rebased_path,
                          pointer_cls, onto_frame, base_frame, onto_traces):
    """Detects divergent writes to the same logical leaf on both sides."""
    items = []
    logical = trace.target_logical
    if operation.get('op') not in ('replace', 'add') or logical is None:
        return items

    field_path = _logical_field_path(logical, pointer_cls)
    ours_value = operation.get('value')

    exact = []
    for oi, oraw, ot in onto_traces:
        if ot.op_name in ('replace', 'add') and ot.target_logical == logical:
            if not _json_equal(ours_value, oraw.get('value')):
                exact.append((oi, oraw, oraw.get('value')))

    if exact:
        for oi, oraw, theirs_value in exact:
            items.append(RebaseConflictItem(
                'concurrent_value_change',
                'both patches write the same logical field {0} of row key '
                '{1!r}: ours #{2} ({3}) sets {4!r}; theirs #{5} ({6}) '
                'sets {7!r}'.format(
                    field_path or '/', trace.row_key, index,
                    operation.get('op'), ours_value, oi,
                    oraw.get('op'), theirs_value),
                ours=ours_ref,
                theirs=OperationReference('theirs', oi, oraw),
                row_key=trace.row_key, field_path=field_path,
                rebased_path=rebased_path, expected=theirs_value,
                actual=ours_value))
        return items

    # The other patch may represent the change as a whole-row remove/add or
    # replace (for example a diff that cannot pair an edited row as a move).
    onto_located = _locate_logical(onto_frame, logical)
    base_located = _locate_logical(base_frame, logical)
    if onto_located is None:
        return items
    onto_value = _unwrap(onto_located[1])
    base_value = _unwrap(base_located[1]) if base_located is not None else None
    onto_changed = base_located is None or not _json_equal(onto_value, base_value)
    if not onto_changed or _json_equal(onto_value, ours_value):
        return items

    writers = _onto_writers_for_leaf(logical, onto_traces)
    theirs_ref = writers[-1] if writers else None
    suffix = (' via ' + theirs_ref.describe()) if theirs_ref is not None else ''
    items.append(RebaseConflictItem(
        'concurrent_value_change',
        'both patches change the same logical field {0} of row key {1!r}: '
        'ours #{2} ({3}) sets {4!r}; the other patch has {5!r} there{suffix}'
        .format(field_path or '/', trace.row_key, index,
                operation.get('op'), ours_value, onto_value, suffix=suffix),
        ours=ours_ref, theirs=theirs_ref, row_key=trace.row_key,
        field_path=field_path, rebased_path=rebased_path,
        expected=onto_value, actual=ours_value))
    return items


def _rebase(base, patch, onto, rebaser):
    pointer_cls = rebaser.pointer_cls
    ours = _coerce_patch(patch, pointer_cls)
    theirs = _coerce_patch(onto, pointer_cls)
    resolver = _StableKeyResolver(
        rebaser.key, rebaser.key_paths, pointer_cls)

    # Pristine common-draft frame, used to tell whether the other patch
    # actually changed a logical leaf.
    base_frame = _SymbolicFrame(base, resolver)

    # Replay the other patch on a symbolic frame.  Its traces are the source
    # of truth for how it moved, added and removed logical rows.
    onto_frame = _SymbolicFrame(base, resolver)
    onto_traces = []
    for index, operation in enumerate(theirs.patch):
        trace = _plan_apply(onto_frame, operation, pointer_cls)
        onto_traces.append((index, operation, trace))

    # The real document after the other patch, used for the final dry run and
    # as the base of the merged document.
    onto_document = theirs.apply(base)

    # Replay the patch being rebased on its own frame (common draft plus its
    # earlier operations).  The target frame is a clone of the onto result
    # and advances in lockstep with the emitted operations, so sequential
    # index references stay correct while the onto frame stays unchanged
    # for conflict attribution.
    b_frame = _SymbolicFrame(base, resolver)
    target_frame = _clone_frame(onto_frame)
    transformed_ops = []
    conflicts = []

    for index, operation in enumerate(ours.patch):
        ours_ref = OperationReference('ours', index, operation)
        try:
            trace = _plan_apply(b_frame, operation, pointer_cls)
        except JsonPatchException as exc:
            conflicts.append(RebaseConflictItem(
                'patch_not_rebaseable',
                'ours operation #{0} ({1}) cannot be planned against the '
                'common base: {2}'.format(
                    index, operation.get('op'), exc),
                ours=ours_ref))
            transformed_ops.append(dict(operation))
            continue

        new_operation = dict(operation)
        mapped_node = None
        path_error = None

        missing_identity = None
        try:
            if trace.plan is not None and trace.plan.get('mode') == 'noop':
                pass
            elif operation.get('op') in ('move', 'copy'):
                source = _locate_logical(
                    target_frame, trace.source_logical)
                if source is None:
                    path_error = ('the {0} source is absent after the other '
                                  'patch'.format(operation.get('op')))
                    missing_identity = _missing_row_identity(
                        trace.source_logical, target_frame)
                else:
                    source_concrete, _ = source
                    new_operation['from'] = path_join(
                        source_concrete, pointer_cls)
                    if operation.get('op') == 'move':
                        new_path = _emit_path(
                            trace.plan, target_frame, pointer_cls,
                            source_concrete)
                    else:
                        # copy keeps its source, so no removal shift applies
                        new_path = _emit_path(
                            trace.plan, target_frame, pointer_cls)
                    if new_path is None:
                        path_error = ('the {0} destination anchor is absent '
                                      'after the other patch'.format(
                                          operation.get('op')))
                    else:
                        new_operation['path'] = new_path
            else:
                new_path = _emit_path(trace.plan, target_frame, pointer_cls)
                if new_path is None:
                    path_error = ('a referenced array item or member is '
                                  'absent after the other patch')
                    if trace.target_logical is not None:
                        missing_identity = _missing_row_identity(
                            trace.target_logical, target_frame)
                else:
                    new_operation['path'] = new_path
                    if operation.get('op') == 'test':
                        located = _locate_logical(
                            target_frame, trace.target_logical)
                        if located is not None:
                            mapped_node = located[1]
        except JsonPatchException as exc:
            path_error = str(exc)

        if path_error is not None:
            conflicts.append(_reference_conflict(
                path_error, ours_ref, trace, missing_identity, onto_traces))

        # A test operation is a precondition: its remapped location must hold
        # the tested value after the other patch's changes.
        if (operation.get('op') == 'test' and rebaser.check_tests
                and mapped_node is not None):
            actual = _unwrap(mapped_node)
            if not _json_equal(actual, operation.get('value')):
                field_path = _logical_field_path(
                    trace.target_logical, pointer_cls)
                opposing = [(oi, oraw)
                            for oi, oraw, ot in onto_traces
                            if ot.op_name in ('replace', 'add')
                            and ot.target_logical == trace.target_logical]
                if opposing:
                    for oi, oraw in opposing:
                        conflicts.append(RebaseConflictItem(
                            'test_precondition_failed',
                            'test precondition of ours #{0} at {1} expects '
                            '{2!r}, but after theirs #{3} ({4}) the '
                            'location holds {5!r}'.format(
                                index, new_operation.get('path'),
                                operation.get('value'), oi, oraw.get('op'),
                                actual),
                            ours=ours_ref,
                            theirs=OperationReference('theirs', oi, oraw),
                            row_key=trace.row_key, field_path=field_path,
                            rebased_path=new_operation.get('path'),
                            expected=operation.get('value'), actual=actual))
                else:
                    writers = _onto_writers_for_leaf(
                        trace.target_logical, onto_traces)
                    if writers:
                        for writer in writers:
                            conflicts.append(RebaseConflictItem(
                                'test_precondition_failed',
                                'test precondition of ours #{0} at {1} '
                                'expects {2!r}, but the other patch leaves '
                                '{3!r} there ({4})'.format(
                                    index, new_operation.get('path'),
                                    operation.get('value'), actual,
                                    writer.describe()),
                                ours=ours_ref, theirs=writer,
                                row_key=trace.row_key, field_path=field_path,
                                rebased_path=new_operation.get('path'),
                                expected=operation.get('value'),
                                actual=actual))
                    else:
                        conflicts.append(RebaseConflictItem(
                            'test_precondition_failed',
                            'test precondition of ours #{0} at {1} expects '
                            '{2!r}, but the rebased location holds {3!r}'
                            .format(index, new_operation.get('path'),
                                    operation.get('value'), actual),
                            ours=ours_ref, row_key=trace.row_key,
                            field_path=field_path,
                            rebased_path=new_operation.get('path'),
                            expected=operation.get('value'), actual=actual))

        # Business conflict: divergent writes to the same logical leaf.
        conflicts.extend(_write_conflict_items(
            index, operation, ours_ref, trace,
            new_operation.get('path'), pointer_cls,
            onto_frame, base_frame, onto_traces))

        transformed_ops.append(new_operation)

        # Keep the target model in sync with the emitted operation.  Rows
        # created by the rebased patch reuse the identity planned in the
        # ours frame, so later references to them map correctly.
        try:
            forced = (trace.created_identity
                      if operation.get('op') in ('add', 'copy') else None)
            _plan_apply(target_frame, new_operation, pointer_cls,
                        forced_identity=forced)
        except JsonPatchException as exc:
            conflicts.append(RebaseConflictItem(
                'rebased_operation_failed',
                'the transformed ours operation #{0} cannot be applied to '
                'the rebased model: {1}'.format(index, exc),
                ours=ours_ref, rebased_path=new_operation.get('path')))

    rebased = JsonPatch(transformed_ops, pointer_cls=pointer_cls)

    # Authoritative end-to-end validation on the real document produced by
    # the other patch.  A failure already reported per ours operation is not
    # duplicated.
    dry_document = copy.deepcopy(onto_document)
    for index, operation_obj in enumerate(rebased._ops):
        try:
            dry_document = operation_obj.apply(dry_document)
        except Exception as exc:
            already_reported = any(
                item.ours is not None and item.ours.index == index
                for item in conflicts)
            if not already_reported:
                conflicts.append(RebaseConflictItem(
                    'rebased_patch_apply_failed',
                    'rebased ours operation #{0} fails on the document after '
                    'the other patch: {1}'.format(index, exc),
                    ours=OperationReference('ours', index,
                                            transformed_ops[index]),
                    rebased_path=transformed_ops[index].get('path')))
            break

    return RebaseResult(rebased, conflicts, base=base, onto=theirs,
                       onto_document=onto_document, pointer_cls=pointer_cls)


def rebase_result(base, patch, onto, key=None, key_paths=None,
                  pointer_cls=JsonPointer, check_tests=True):
    """Rebase patch onto onto, both based on the common base document.

    Returns a RebaseResult whose patch is the rewritten JsonPatch and whose
    conflicts list describes test precondition failures and business
    conflicts with the concrete operations of both sides.  This function
    never raises for conflicts; use rebase_patch when a conflict should
    raise RebaseConflict.
    """
    return PatchRebaser(key=key, key_paths=key_paths,
                        pointer_cls=pointer_cls,
                        check_tests=check_tests).rebase(base, patch, onto)


def rebase_patch(base, patch, onto, key=None, key_paths=None,
                 pointer_cls=JsonPointer, check_tests=True):
    """Rebase patch (based on base) onto onto (also based on base).

    Array references of patch are rewritten so they keep addressing the same
    logical rows after onto's move/add/remove operations.  Stable row keys
    are used when given (key is a field name, a callable, or a mapping of
    array paths to key specs); otherwise row identity is tracked through the
    replayed operations.  Paths are emitted as RFC 6901 JSON Pointers with
    ~ and / escaped.

    Returns the rewritten JsonPatch.  Raises RebaseConflict (a
    JsonPatchConflict) when a test precondition fails or the patches write
    different values to the same logical field; the exception's conflicts
    carry OperationReference objects for both sides.

    >>> base = {'rows': [{'id': 'r1', 'name': 'old'},
    ...                  {'id': 'r2', 'name': 'ok'}]}
    >>> move = [{'op': 'move', 'from': '/rows/0', 'path': '/rows/1'}]
    >>> edit = [{'op': 'replace', 'path': '/rows/0/name', 'value': 'new'}]
    >>> rebased = rebase_patch(base, edit, move, key='id')
    >>> rebased.patch
    [{'op': 'replace', 'path': '/rows/1/name', 'value': 'new'}]
    >>> apply_patch(apply_patch(base, move), rebased)
    {'rows': [{'id': 'r2', 'name': 'ok'}, {'id': 'r1', 'name': 'new'}]}
    """
    result = rebase_result(base, patch, onto, key=key, key_paths=key_paths,
                           pointer_cls=pointer_cls, check_tests=check_tests)
    if result.conflicts:
        raise RebaseConflict.from_result(result)
    return result.patch


def merge_patches(base, patch, onto, key=None, key_paths=None,
                  pointer_cls=JsonPointer, check_tests=True):
    """Rebase patch onto onto and apply the result to the onto document.

    Returns the merged document.  Raises RebaseConflict on conflicts.
    """
    result = rebase_result(base, patch, onto, key=key, key_paths=key_paths,
                           pointer_cls=pointer_cls, check_tests=check_tests)
    if result.conflicts:
        raise RebaseConflict.from_result(result)
    return result.merge_document()


# Descriptive aliases for the common entry points.
rebase_json_patch = rebase_patch
rebase_two_patches = rebase_patch
rebase = rebase_patch

# Alternative names for the rebaser and its conflict exception.
JsonPatchRebaser = PatchRebaser
PatchRebaseConflict = RebaseConflict
RebaseError = RebaseConflict
