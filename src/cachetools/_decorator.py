"""Mixin helpers.

At least for now, the implementation prefers clarity and performance
over ease of maintenance, thus providing separate wrappers for all
valid combinations of parameters lock, condition and info.

"""

# pyright: reportAttributeAccessIssue=false

__all__ = ()


class _ConditionState:
    def __init__(self):
        from threading import get_ident

        self.get_ident = get_ident
        self.pending = {}


class _InfoState:
    def __init__(self, info):
        self.info = info
        self.hits = self.misses = 0


class _BasicMixin:
    def __init__(self, func):
        self.__func = func

    def __call__(self, /, *args, **kwargs):
        cache = self.cache
        key = self.cache_key(*args, **kwargs)

        try:
            return cache[key]
        except KeyError:
            pass  # key not found
        val = self.__func(*args, **kwargs)
        try:
            cache[key] = val
        except ValueError:
            pass  # value too large
        return val

    def cache_clear(self):
        self.cache.clear()


class _LockedMixin:
    def __init__(self, func):
        self.__func = func

    def __call__(self, /, *args, **kwargs):
        cache = self.cache
        lock = self.cache_lock
        key = self.cache_key(*args, **kwargs)

        with lock:
            try:
                return cache[key]
            except KeyError:
                pass  # key not found
        val = self.__func(*args, **kwargs)
        with lock:
            try:
                # In case of a race condition, i.e. if another thread
                # stored a value for this key while we were calling
                # self.__func(), prefer the cached value.
                return cache.setdefault(key, val)
            except ValueError:
                return val  # value too large

    def cache_clear(self):
        with self.cache_lock:
            self.cache.clear()


class _ConditionMixin:
    def __init__(self, func, condition_state=None):
        self.__func = func
        self.__condition_state = condition_state or _ConditionState()

    def _condition_state(self):
        return self.__condition_state

    def __call__(self, /, *args, **kwargs):
        cache = self.cache
        lock = self.cache_lock
        cond = self.cache_condition
        key = self.cache_key(*args, **kwargs)
        pending = self.__condition_state.pending
        get_ident = self.__condition_state.get_ident

        with lock:
            while key in pending:
                if pending[key] == get_ident():
                    # A recursive call would wait for its own pending
                    # call forever, so it calls the function again.
                    recursive = True
                    break
                cond.wait()
            else:
                try:
                    return cache[key]
                except KeyError:
                    pending[key] = get_ident()
                    recursive = False
        if recursive:
            return self.__func(*args, **kwargs)
        try:
            val = self.__func(*args, **kwargs)
            with lock:
                try:
                    cache[key] = val
                except ValueError:
                    pass  # value too large
                return val
        finally:
            with lock:
                del pending[key]
                cond.notify_all()

    def cache_clear(self):
        with self.cache_lock:
            self.cache.clear()


class _InfoMixin:
    def __init__(self, func, info, info_state=None):
        self.__func = func
        self.__info_state = info_state or _InfoState(info)

    def _info_state(self):
        return self.__info_state

    def __call__(self, /, *args, **kwargs):
        cache = self.cache
        key = self.cache_key(*args, **kwargs)

        try:
            result = cache[key]
            self.__info_state.hits += 1
            return result
        except KeyError:
            self.__info_state.misses += 1
        val = self.__func(*args, **kwargs)
        try:
            cache[key] = val
        except ValueError:
            pass  # value too large
        return val

    def cache_clear(self):
        self.cache.clear()
        self.__info_state.hits = self.__info_state.misses = 0

    def cache_info(self):
        state = self.__info_state
        return state.info(self.cache, state.hits, state.misses)


class _LockedInfoMixin:
    def __init__(self, func, info, info_state=None):
        self.__func = func
        self.__info_state = info_state or _InfoState(info)

    def _info_state(self):
        return self.__info_state

    def __call__(self, /, *args, **kwargs):
        cache = self.cache
        lock = self.cache_lock
        key = self.cache_key(*args, **kwargs)

        with lock:
            try:
                result = cache[key]
                self.__info_state.hits += 1
                return result
            except KeyError:
                self.__info_state.misses += 1
        val = self.__func(*args, **kwargs)
        with lock:
            try:
                # In case of a race condition, i.e. if another thread
                # stored a value for this key while we were calling
                # self.__func(), prefer the cached value.
                return cache.setdefault(key, val)
            except ValueError:
                return val  # value too large

    def cache_clear(self):
        with self.cache_lock:
            self.cache.clear()
            self.__info_state.hits = self.__info_state.misses = 0

    def cache_info(self):
        state = self.__info_state
        with self.cache_lock:
            return state.info(self.cache, state.hits, state.misses)


class _ConditionInfoMixin:
    def __init__(self, func, info, condition_state=None, info_state=None):
        self.__func = func
        self.__condition_state = condition_state or _ConditionState()
        self.__info_state = info_state or _InfoState(info)

    def _condition_state(self):
        return self.__condition_state

    def _info_state(self):
        return self.__info_state

    def __call__(self, /, *args, **kwargs):
        cache = self.cache
        lock = self.cache_lock
        cond = self.cache_condition
        key = self.cache_key(*args, **kwargs)
        pending = self.__condition_state.pending
        get_ident = self.__condition_state.get_ident

        with lock:
            while key in pending:
                if pending[key] == get_ident():
                    # A recursive call would wait for its own pending
                    # call forever, so it calls the function again.
                    self.__info_state.misses += 1
                    recursive = True
                    break
                cond.wait()
            else:
                try:
                    result = cache[key]
                    self.__info_state.hits += 1
                    return result
                except KeyError:
                    pending[key] = get_ident()
                    self.__info_state.misses += 1
                    recursive = False
        if recursive:
            return self.__func(*args, **kwargs)
        try:
            val = self.__func(*args, **kwargs)
            with lock:
                try:
                    cache[key] = val
                except ValueError:
                    pass  # value too large
                return val
        finally:
            with lock:
                del pending[key]
                cond.notify_all()

    def cache_clear(self):
        with self.cache_lock:
            self.cache.clear()
            self.__info_state.hits = self.__info_state.misses = 0

    def cache_info(self):
        state = self.__info_state
        with self.cache_lock:
            return state.info(self.cache, state.hits, state.misses)
