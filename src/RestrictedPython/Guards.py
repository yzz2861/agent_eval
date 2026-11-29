##############################################################################
#
# Copyright (c) 2002 Zope Foundation and Contributors.
#
# This software is subject to the provisions of the Zope Public License,
# Version 2.1 (ZPL).  A copy of the ZPL should accompany this distribution.
# THIS SOFTWARE IS PROVIDED "AS IS" AND ANY AND ALL EXPRESS OR IMPLIED
# WARRANTIES ARE DISCLAIMED, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
# WARRANTIES OF TITLE, MERCHANTABILITY, AGAINST INFRINGEMENT, AND FITNESS
# FOR A PARTICULAR PURPOSE
#
##############################################################################

# This tiny set of safe builtins is extended by users of the module.
# AccessControl.ZopeGuards contains a large set of wrappers for builtins.
# DocumentTemplate.DT_UTil contains a few.

import builtins
import string
import sys
import threading

from RestrictedPython.transformer import INSPECT_ATTRIBUTES


safe_builtins = {}

_safe_names = [
    '__build_class__',
    'None',
    'False',
    'True',
    'Ellipsis',
    'abs',
    'bool',
    'callable',
    'chr',
    'complex',
    'divmod',
    'float',
    'hash',
    'hex',
    'id',
    'int',
    'isinstance',
    'issubclass',
    'len',
    'oct',
    'ord',
    'pow',
    'range',
    'repr',
    'round',
    'slice',
    'str',
]

_safe_exceptions = [
    'ArithmeticError',
    'AssertionError',
    'AttributeError',
    'BaseException',
    'BufferError',
    'BytesWarning',
    'DeprecationWarning',
    'EOFError',
    'EnvironmentError',
    'Exception',
    'FloatingPointError',
    'FutureWarning',
    'GeneratorExit',
    'IOError',
    'ImportError',
    'ImportWarning',
    'IndentationError',
    'IndexError',
    'KeyError',
    'KeyboardInterrupt',
    'LookupError',
    'MemoryError',
    'NameError',
    'NotImplementedError',
    'OSError',
    'OverflowError',
    'PendingDeprecationWarning',
    'ReferenceError',
    'RuntimeError',
    'RuntimeWarning',
    'StopIteration',
    'SyntaxError',
    'SyntaxWarning',
    'SystemError',
    'SystemExit',
    'TabError',
    'TypeError',
    'UnboundLocalError',
    'UnicodeDecodeError',
    'UnicodeEncodeError',
    'UnicodeError',
    'UnicodeTranslateError',
    'UnicodeWarning',
    'UserWarning',
    'ValueError',
    'Warning',
    'ZeroDivisionError',
]

for name in _safe_names:
    safe_builtins[name] = getattr(builtins, name)

for name in _safe_exceptions:
    safe_builtins[name] = getattr(builtins, name)


class ClassConstructionError(TypeError):
    """A class definition does not satisfy the construction contract."""


_TYPE_MRO = type.__dict__['__mro__']
_TYPE_DICT = type.__dict__['__dict__']


def _type_mro(cls):
    return _TYPE_MRO.__get__(cls, type)


def _type_dict(cls):
    return _TYPE_DICT.__get__(cls, type)


def _identity_contains(values, candidate):
    return any(value is candidate for value in values)


def _default_allowed_bases():
    return (object,) + tuple(
        value for value in safe_builtins.values()
        if isinstance(value, type))


def _as_allowlist(value):
    if isinstance(value, (type, str, bytes)):
        return (value,)
    try:
        return tuple(value)
    except TypeError:
        return (value,)


class ClassConstructionContract:
    """Explicit policy for classes declared by restricted code.

    ``allowed_bases`` contains class objects which may be used as a base.
    Classes built under this contract are approved as bases automatically.

    ``allowed_metaclasses`` contains the exact metaclass or callable objects
    which may be passed to ``__build_class__``.  An allow-listed metaclass is
    trusted to run its own ``__prepare__``/construction callbacks.

    ``allowed_descriptor_sources`` contains classes whose instances may
    implement ``__set_name__``.  Exact descriptor objects may also be listed.
    A subclass of an allowed source is accepted as well.
    """

    def __init__(
            self,
            allowed_bases=None,
            allowed_metaclasses=None,
            allowed_descriptor_sources=None,
            **aliases):
        if allowed_bases is None:
            allowed_bases = aliases.pop('bases', None)
        if allowed_bases is None:
            allowed_bases = aliases.pop('base_classes', None)
        if allowed_metaclasses is None:
            allowed_metaclasses = aliases.pop('metaclasses', None)
        if allowed_descriptor_sources is None:
            allowed_descriptor_sources = aliases.pop(
                'descriptor_sources', None)
        if allowed_descriptor_sources is None:
            allowed_descriptor_sources = aliases.pop(
                'allowed_descriptor_types', None)
        if allowed_descriptor_sources is None:
            allowed_descriptor_sources = aliases.pop(
                'allowed_descriptors', None)
        if allowed_descriptor_sources is None:
            allowed_descriptor_sources = aliases.pop('descriptor_types', None)
        if aliases:
            raise TypeError(
                'Unknown class construction contract option(s): '
                + ', '.join(sorted(aliases)))

        if allowed_bases is None:
            allowed_bases = _default_allowed_bases()
        if allowed_metaclasses is None:
            allowed_metaclasses = (type,)
        if allowed_descriptor_sources is None:
            allowed_descriptor_sources = ()

        self.allowed_bases = _as_allowlist(allowed_bases)
        for base in self.allowed_bases:
            if not isinstance(base, type):
                raise ClassConstructionError(
                    'Allowed base classes must be class objects.')

        self.allowed_metaclasses = _as_allowlist(allowed_metaclasses)
        self.allowed_descriptor_sources = _as_allowlist(
            allowed_descriptor_sources)

        self._built_classes = []
        self._lock = threading.RLock()

    def _is_built_class(self, candidate):
        with self._lock:
            return _identity_contains(self._built_classes, candidate)

    def approve_class(self, cls):
        """Remember a class successfully built under this contract."""
        if not isinstance(cls, type):
            return
        with self._lock:
            if not _identity_contains(self._built_classes, cls):
                self._built_classes.append(cls)

    def is_base_allowed(self, base):
        if not isinstance(base, type):
            return False
        if _identity_contains(self.allowed_bases, base):
            return True
        return self._is_built_class(base)

    def is_metaclass_allowed(self, metaclass):
        return _identity_contains(self.allowed_metaclasses, metaclass)

    def is_descriptor_source_allowed(self, descriptor):
        descriptor_type = type(descriptor)
        for source in self.allowed_descriptor_sources:
            if source is descriptor:
                return True
            if isinstance(source, type):
                if descriptor_type is source:
                    return True
                if _identity_contains(_type_mro(descriptor_type), source):
                    return True
        return False

    @staticmethod
    def has_set_name(descriptor):
        """Return whether CPython would consider the value a descriptor."""
        descriptor_type = type(descriptor)
        for cls in _type_mro(descriptor_type):
            if '__set_name__' in _type_dict(cls):
                return _type_dict(cls)['__set_name__'] is not None
        return False

    def require_base(self, base):
        if not self.is_base_allowed(base):
            raise ClassConstructionError(
                'Base class is not allowed by the class construction '
                'contract.')
        return base

    def require_metaclass(self, metaclass):
        if not self.is_metaclass_allowed(metaclass):
            raise ClassConstructionError(
                'Metaclass is not allowed by the class construction contract.')
        return metaclass

    def require_descriptor_source(self, descriptor):
        if not self.is_descriptor_source_allowed(descriptor):
            raise ClassConstructionError(
                'Descriptor source is not allowed by the class construction '
                'contract.')
        return descriptor


# Names kept for applications which prefer to describe this as a policy.
ClassConstructionPolicy = ClassConstructionContract
ClassBuildPolicy = ClassConstructionContract


_CLASS_CONTRACT_NAMES = (
    '__class_contract__',
    '_class_contract_',
    '__class_construction_contract__',
)


def _coerce_contract(value):
    if isinstance(value, ClassConstructionContract):
        return value
    if isinstance(value, dict):
        return ClassConstructionContract(**value)
    raise ClassConstructionError(
        'Invalid class construction contract supplied by the host.')


def _contract_for_globals(globals_):
    for name in _CLASS_CONTRACT_NAMES:
        value = globals_.get(name)
        if value is not None:
            contract = _coerce_contract(value)
            globals_['__class_contract__'] = contract
            return contract
    contract = ClassConstructionContract()
    globals_['__class_contract__'] = contract
    return contract


def guarded_class_base(base):
    """Compiler hook validating a base before class creation starts."""
    contract = _contract_for_globals(sys._getframe(1).f_globals)
    return contract.require_base(base)


def guarded_class_metaclass(metaclass):
    """Compiler hook validating the host metaclass before ``__prepare__``."""
    contract = _contract_for_globals(sys._getframe(1).f_globals)
    return contract.require_metaclass(metaclass)


def guarded_class_namespace():
    """Compiler hook checking descriptors before the metaclass is called."""
    frame = sys._getframe(1)
    contract = _contract_for_globals(frame.f_globals)
    namespace = frame.f_locals
    for name in tuple(namespace):
        descriptor = namespace[name]
        if contract.has_set_name(descriptor):
            contract.require_descriptor_source(descriptor)


_original_build_class = builtins.__build_class__


def guarded_build_class(func, name, /, *bases, metaclass=None, **kwds):
    """``__build_class__`` replacement enforcing the class contract."""
    if kwds:
        raise ClassConstructionError(
            'Class keyword arguments are not allowed by the class '
            'construction contract.')
    globals_ = getattr(func, '__globals__', None)
    if globals_ is None:
        raise ClassConstructionError(
            'Class body has no globals for the class construction contract.')
    contract = _contract_for_globals(globals_)
    if metaclass is None:
        raise ClassConstructionError(
            'A metaclass must be supplied for restricted class definitions.')
    contract.require_metaclass(metaclass)
    for base in bases:
        contract.require_base(base)
    cls = _original_build_class(
        func, name, *bases, metaclass=metaclass, **kwds)
    contract.approve_class(cls)
    return cls


# Wrappers provided by this module:
# delattr
# setattr

# Wrappers provided by ZopeGuards:
# __import__
# apply
# dict
# enumerate
# filter
# getattr
# hasattr
# iter
# list
# map
# max
# min
# sum
# all
# any

# Builtins that are intentionally disabled
# bytes     - iterates its argument in C, bypassing the `_getiter_` guard
# compile   - don't let them produce new code
# reversed  - iterates its argument in C, bypassing the `_getiter_` guard
# sorted    - iterates its argument in C, bypassing the `_getiter_` guard
# tuple     - iterates its argument in C, bypassing the `_getiter_` guard
# zip       - iterates its arguments in C, bypassing the `_getiter_` guard
# dir       - a general purpose introspector, probably hard to wrap
# execfile  - no direct I/O
# file      - no direct I/O
# globals   - uncontrolled namespace access
# input     - no direct I/O
# locals    - uncontrolled namespace access
# open      - no direct I/O
# raw_input - no direct I/O
# vars      - uncontrolled namespace access

# There are several strings that describe Python.  I think there's no
# point to including these, although they are obviously safe:
# copyright, credits, exit, help, license, quit

# Not provided anywhere.  Do something about these?  Several are
# related to new-style classes, which we are too scared of to support
# <0.3 wink>.  coerce, buffer, and reload are esoteric enough that no
# one should care.

# buffer
# bytearray
# classmethod
# coerce
# eval
# intern
# memoryview
# object
# property
# reload
# staticmethod
# super
# type


def _write_wrapper():
    # Construct the write wrapper class
    def _handler(secattr, error_msg):
        # Make a class method.
        def handler(self, *args):
            try:
                f = getattr(self.ob, secattr)
            except AttributeError:
                raise TypeError(error_msg)
            f(*args)
        return handler

    class Wrapper:
        def __init__(self, ob):
            self.__dict__['ob'] = ob

        __setitem__ = _handler(
            '__guarded_setitem__',
            'object does not support item or slice assignment')

        __delitem__ = _handler(
            '__guarded_delitem__',
            'object does not support item or slice assignment')

        __setattr__ = _handler(
            '__guarded_setattr__',
            'attribute-less object (assign or del)')

        __delattr__ = _handler(
            '__guarded_delattr__',
            'attribute-less object (assign or del)')
    return Wrapper


def _full_write_guard():
    # Nested scope abuse!
    # safetypes and Wrapper variables are used by guard()
    safetypes = {dict, list}
    Wrapper = _write_wrapper()

    def guard(ob):
        # Don't bother wrapping simple types, or objects that claim to
        # handle their own write security.
        if type(ob) in safetypes or hasattr(ob, '_guarded_writes'):
            return ob
        # Hand the object to the Wrapper instance, then return the instance.
        return Wrapper(ob)
    return guard


full_write_guard = _full_write_guard()  # type: ignore[no-untyped-call]


def guarded_setattr(object, name, value):
    setattr(full_write_guard(object), name, value)


safe_builtins['setattr'] = guarded_setattr


def guarded_delattr(object, name):
    delattr(full_write_guard(object), name)


safe_builtins['delattr'] = guarded_delattr


raise_ = object()
_FORMATTER_UNSAFE_METHODS = frozenset(('format', 'get_field', 'get_value',
                                       'vformat'))


def safer_getattr(object, name, default=None, getattr=getattr):
    """Getattr implementation which prevents using format on string objects.

    format() is considered harmful:
    http://lucumr.pocoo.org/2016/12/29/careful-with-str-format/

    """
    if type(name) is not str:
        raise TypeError('type(name) must be str')
    if name in ('format', 'format_map') and (
            isinstance(object, str) or
            (isinstance(object, type) and issubclass(object, str))):
        raise NotImplementedError(
            'Using the format*() methods of `str` is not safe')
    if object is string and name == 'Formatter':
        raise NotImplementedError('string.Formatter is not safe')
    if name in _FORMATTER_UNSAFE_METHODS and (
            isinstance(object, string.Formatter) or
            (isinstance(object, type) and
             issubclass(object, string.Formatter))):
        raise NotImplementedError(
            'Using string.Formatter methods is not safe')
    if name in INSPECT_ATTRIBUTES:
        raise AttributeError(
            f'"{name}" is a restricted name,'
            ' that is forbidden to access in RestrictedPython.')
    if name.startswith('_'):
        raise AttributeError(
            '"{name}" is an invalid attribute name because it '
            'starts with "_"'.format(name=name)
        )
    args = (object, name) + (() if default is raise_ else (default,))
    return getattr(*args)


safe_builtins['_getattr_'] = safer_getattr
safe_builtins['__build_class__'] = guarded_build_class
safe_builtins['__class_base__'] = guarded_class_base
safe_builtins['__class_metaclass__'] = guarded_class_metaclass
safe_builtins['__class_namespace_guard__'] = guarded_class_namespace


def safer_getattr_raise(object, name, default=raise_):
    """like ``safer_getattr`` but raising ``AttributeError`` if failing."""
    return safer_getattr(object, name, default)


def guarded_iter_unpack_sequence(it, spec, _getiter_):
    """Protect sequence unpacking of targets in a 'for loop'.

    The target of a for loop could be a sequence.
    For example "for a, b in it"
    => Each object from the iterator needs guarded sequence unpacking.
    """
    # The iteration itself needs to be protected as well.
    for ob in _getiter_(it):
        yield guarded_unpack_sequence(ob, spec, _getiter_)


def guarded_unpack_sequence(it, spec, _getiter_):
    """Protect nested sequence unpacking.

    Protect the unpacking of 'it' by wrapping it with '_getiter_'.
    Furthermore for each child element, defined by spec,
    guarded_unpack_sequence is called again.

    Have a look at transformer.py 'gen_unpack_spec' for a more detailed
    explanation.
    """
    # Do the guarded unpacking of the sequence.
    ret = list(_getiter_(it))

    # If the sequence is shorter then expected the interpreter will raise
    # 'ValueError: need more than X value to unpack' anyway
    # => No childs are unpacked => nothing to protect.
    if len(ret) < spec['min_len']:
        return ret

    # For all child elements do the guarded unpacking again.
    for (idx, child_spec) in spec['childs']:
        ret[idx] = guarded_unpack_sequence(ret[idx], child_spec, _getiter_)

    return ret


safe_globals = {'__builtins__': safe_builtins}
