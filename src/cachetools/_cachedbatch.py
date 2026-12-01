"""Batch function decorator helpers."""

# pyright: reportAttributeAccessIssue=false

__all__ = ()

import functools

from ._decorator import _ConditionState


class _WrapperBase:
    def __init__(self, func, wrapper):
        functools.update_wrapper(self, func)
        self._func = func
        self._single = wrapper

    @property
    def cache(self):
        return self._single.cache

    @property
    def cache_key(self):
        return self._single.cache_key

    @property
    def cache_lock(self):
        return self._single.cache_lock

    @property
    def cache_condition(self):
        return self._single.cache_condition

    def _condition_state(self):
        getter = getattr(self._single, "_condition_state", None)
        if getter is not None:
            return getter()
        state = getattr(self, "_condition_state_value", None)
        if state is None:
            state = _ConditionState()
            self._condition_state_value = state
        return state

    def cache_clear(self):
        self._single.cache_clear()

    def __copy__(self):
        return self

    def __deepcopy__(self, memo):
        return self

    def __reduce__(self):
        return self.__qualname__

    def __repr__(self):
        return f"<cachedbatch {self.__wrapped__!r}>"


class _BatchWrapper(_WrapperBase):
    def __call__(self, items):
        cache = self.cache
        key = self.cache_key
        lock = self.cache_lock
        cond = self.cache_condition

        entries = []
        cache_keys = []
        seen = set()
        for item in items:
            cache_key = key(item)
            cache_keys.append(cache_key)
            if cache_key not in seen:
                seen.add(cache_key)
                entries.append((cache_key, item))

        if cond is not None:
            return self._call_cond(entries, cache_keys, cache, lock, cond)
        if lock is not None:
            return self._call_lock(entries, cache_keys, cache, lock)
        return self._call_basic(entries, cache_keys, cache)

    def _call_basic(self, entries, cache_keys, cache):
        results = {}
        missing = []
        for cache_key, item in entries:
            try:
                results[cache_key] = cache[cache_key]
            except KeyError:
                missing.append(item)
        if missing:
            values = self._func(missing)
            self._store(cache, values, results)
        return self._results(cache_keys, entries, results)

    def _call_lock(self, entries, cache_keys, cache, lock):
        results = {}
        missing = []
        with lock:
            for cache_key, item in entries:
                try:
                    results[cache_key] = cache[cache_key]
                except KeyError:
                    missing.append(item)
        if missing:
            values = self._func(missing)
            with lock:
                self._store(cache, values, results)
        return self._results(cache_keys, entries, results)

    def _call_cond(self, entries, cache_keys, cache, lock, cond):
        state = self._condition_state()
        pending = state.pending
        get_ident = state.get_ident
        thread_id = get_ident()
        recursive = []

        with lock:
            results = {}
            missing = []
            for cache_key, item in entries:
                while True:
                    if cache_key in pending:
                        if pending[cache_key] == thread_id:
                            recursive.append(item)
                            break
                        cond.wait()
                        continue
                    try:
                        results[cache_key] = cache[cache_key]
                    except KeyError:
                        pending[cache_key] = thread_id
                        missing.append((cache_key, item))
                    break

        requested = [item for cache_key, item in missing]
        requested.extend(recursive)
        try:
            if requested:
                values = self._func(requested)
            else:
                values = {}
            with lock:
                if missing:
                    self._store(cache, values, results)
                for item in recursive:
                    cache_key = self.cache_key(item)
                    try:
                        results[cache_key] = values[item]
                    except KeyError:
                        pass
        finally:
            with lock:
                for cache_key, item in missing:
                    pending.pop(cache_key, None)
                cond.notify_all()
        return self._results(cache_keys, entries, results)

    def _store(self, cache, values, results):
        if not hasattr(values, "items"):
            try:
                values = dict(values)
            except (TypeError, ValueError) as e:
                msg = "batch result must be a mapping or key-value pairs"
                raise TypeError(msg) from e

        key = self.cache_key
        for item, value in values.items():
            cache_key = key(item)
            results[cache_key] = value
            try:
                cache[cache_key] = value
            except ValueError:
                pass

    def _results(self, cache_keys, entries, results):
        original = dict(entries)
        values = []
        for cache_key in cache_keys:
            try:
                values.append(results[cache_key])
            except KeyError:
                raise KeyError(original[cache_key]) from None
        return values


class _InfoMixin:
    def _info_state(self):
        return self._single._info_state()

    def _call_basic(self, entries, cache_keys, cache):
        info = self._info_state()
        results = {}
        missing = []
        for cache_key, item in entries:
            try:
                results[cache_key] = cache[cache_key]
                info.hits += 1
            except KeyError:
                info.misses += 1
                missing.append(item)
        if missing:
            values = self._func(missing)
            self._store(cache, values, results)
        return self._results(cache_keys, entries, results)

    def _call_lock(self, entries, cache_keys, cache, lock):
        info = self._info_state()
        results = {}
        missing = []
        with lock:
            for cache_key, item in entries:
                try:
                    results[cache_key] = cache[cache_key]
                    info.hits += 1
                except KeyError:
                    info.misses += 1
                    missing.append(item)
        if missing:
            values = self._func(missing)
            with lock:
                self._store(cache, values, results)
        return self._results(cache_keys, entries, results)

    def _call_cond(self, entries, cache_keys, cache, lock, cond):
        state = self._condition_state()
        info = self._info_state()
        pending = state.pending
        get_ident = state.get_ident
        thread_id = get_ident()
        recursive = []

        with lock:
            results = {}
            missing = []
            for cache_key, item in entries:
                while True:
                    if cache_key in pending:
                        if pending[cache_key] == thread_id:
                            info.misses += 1
                            recursive.append(item)
                            break
                        cond.wait()
                        continue
                    try:
                        results[cache_key] = cache[cache_key]
                        info.hits += 1
                    except KeyError:
                        info.misses += 1
                        pending[cache_key] = thread_id
                        missing.append((cache_key, item))
                    break

        requested = [item for cache_key, item in missing]
        requested.extend(recursive)
        try:
            if requested:
                values = self._func(requested)
            else:
                values = {}
            with lock:
                if missing:
                    self._store(cache, values, results)
                for item in recursive:
                    cache_key = self.cache_key(item)
                    try:
                        results[cache_key] = values[item]
                    except KeyError:
                        pass
        finally:
            with lock:
                for cache_key, item in missing:
                    pending.pop(cache_key, None)
                cond.notify_all()
        return self._results(cache_keys, entries, results)

    def cache_info(self):
        state = self._info_state()
        if self.cache_lock is not None:
            with self.cache_lock:
                return state.info(self.cache, state.hits, state.misses)
        return state.info(self.cache, state.hits, state.misses)


class _BatchInfoWrapper(_InfoMixin, _BatchWrapper):
    pass


def _wrapper(func, wrapper):
    if callable(getattr(wrapper, "_info_state", None)):
        return _BatchInfoWrapper(func, wrapper)
    return _BatchWrapper(func, wrapper)
