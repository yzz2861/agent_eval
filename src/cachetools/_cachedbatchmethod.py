"""Batch method decorator helpers."""

# pyright: reportAttributeAccessIssue=false, reportArgumentType=false

__all__ = ()

import functools
import types

from ._cachedbatch import _BatchInfoWrapper, _BatchWrapper
from ._descriptor import _MethodDescriptor


class _BatchMethodMixin:
    def __init__(self, obj, descriptor):
        self.__obj = obj
        self.__descriptor = descriptor

    def __reduce__(self):
        return (self.__descriptor.__get__, (self.__obj,))

    def __repr__(self):
        wrapped = self.__wrapped__
        return f"<cachedbatchmethod {wrapped!r} of {object.__repr__(self.__obj)}>"


class _BatchMethodWrapper(_BatchMethodMixin, _BatchWrapper):
    def __init__(self, obj, descriptor, method, single):
        _BatchWrapper.__init__(self, types.MethodType(method, obj), single)
        _BatchMethodMixin.__init__(self, obj, descriptor)


class _BatchMethodInfoWrapper(_BatchMethodMixin, _BatchInfoWrapper):
    def __init__(self, obj, descriptor, method, single):
        _BatchInfoWrapper.__init__(self, types.MethodType(method, obj), single)
        _BatchMethodMixin.__init__(self, obj, descriptor)


def _wrapper(method, single_descriptor):
    def make_wrapper(obj, descriptor):
        single = single_descriptor.__get__(obj)
        if callable(getattr(single, "_info_state", None)):
            return _BatchMethodInfoWrapper(obj, descriptor, method, single)
        return _BatchMethodWrapper(obj, descriptor, method, single)

    descriptor = _MethodDescriptor(make_wrapper)
    return functools.update_wrapper(descriptor, method)
