import copy
import threading

from redis.exceptions import ConnectionError

# Various mocks for testing


class MockSocket:
    """
    A class simulating an readable socket, optionally raising a
    special exception every other read.
    """

    class TestError(BaseException):
        pass

    def __init__(self, data, interrupt_every=0):
        self.data = data
        self.counter = 0
        self.pos = 0
        self.interrupt_every = interrupt_every

    def tick(self):
        self.counter += 1
        if not self.interrupt_every:
            return
        if (self.counter % self.interrupt_every) == 0:
            raise self.TestError()

    def recv(self, bufsize):
        self.tick()
        bufsize = min(5, bufsize)  # truncate the read size
        result = self.data[self.pos : self.pos + bufsize]
        self.pos += len(result)
        return result

    def recv_into(self, buffer, nbytes=0, flags=0):
        self.tick()
        if nbytes == 0:
            nbytes = len(buffer)
        nbytes = min(5, nbytes)  # truncate the read size
        result = self.data[self.pos : self.pos + nbytes]
        self.pos += len(result)
        buffer[: len(result)] = result
        return len(result)


class MeteringFakeScript:
    def __init__(self, client, script):
        self.client = client
        self.script = script

    def __call__(self, keys=None, args=None, client=None):
        return self.client.run_script(keys or (), args or (), self)


class MeteringFakeRedis:
    """Deterministic Lua-compatible store for durable metering tests."""

    def __init__(self, state=None):
        self.state = state or {}
        self.scripts = {}
        self.commands = []
        self.lock = threading.RLock()
        self.fail_once_after_commit = set()
        self.fail_query_once = set()

    def register_script(self, script):
        fake_script = MeteringFakeScript(self, script)
        self.scripts[script] = fake_script
        return fake_script

    def run_script(self, keys, args, script):
        with self.lock:
            self.commands.append("EVAL")
            if "INCRBY" in script.script:
                return self._run_submit(keys, args)
            return self._run_query(keys, args)

    def snapshot(self):
        with self.lock:
            return copy.deepcopy(self.state)

    def restore(self, snapshot):
        with self.lock:
            self.state = copy.deepcopy(snapshot)
            self.scripts = {}
            self.commands = []
            self.fail_once_after_commit.clear()
            self.fail_query_once.clear()

    def smembers(self, key):
        with self.lock:
            self.commands.append("SMEMBERS")
            return set(self.state.get(key, set()))

    def _run_submit(self, keys, args):
        counter_key, batch_key, index_key = keys
        amount = int(args[0])
        batch_id = self._value(args[1])
        receipt = self.state.get(batch_key)
        if receipt is not None:
            stored_amount = receipt[b"amount"]
            if stored_amount != amount:
                return [
                    0,
                    b"conflict",
                    stored_amount,
                    receipt[b"counter"],
                ]
            return [
                1,
                b"committed",
                stored_amount,
                receipt[b"counter"],
            ]

        current = self._counter(counter_key) + amount
        self.state[counter_key] = current
        self.state[batch_key] = {b"amount": amount, b"counter": current}
        self.state.setdefault(index_key, set()).add(batch_id)
        if batch_id in self.fail_once_after_commit:
            self.fail_once_after_commit.remove(batch_id)
            raise ConnectionError("response lost after durable commit")
        return [0, b"committed", amount, current]

    def _run_query(self, keys, args):
        _, batch_key, index_key = keys
        batch_id = self._value(args[0])
        if batch_id in self.fail_query_once:
            self.fail_query_once.remove(batch_id)
            raise ConnectionError("query unavailable")
        receipt = self.state.get(batch_key)
        if receipt is None:
            self.state.setdefault(index_key, set()).discard(batch_id)
            return [0, b"not_committed", False, None, None]
        return [
            1,
            b"committed",
            True,
            receipt[b"amount"],
            receipt[b"counter"],
        ]

    def _counter(self, key):
        return int(self.state.get(key, 0))

    def _value(self, value):
        if isinstance(value, memoryview):
            return value.tobytes()
        if isinstance(value, str):
            return value.encode()
        return value


class AsyncMeteringFakeScript(MeteringFakeScript):
    async def __call__(self, keys=None, args=None, client=None):
        return super().__call__(keys=keys, args=args, client=client)


class AsyncMeteringFakeRedis(MeteringFakeRedis):
    def register_script(self, script):
        fake_script = AsyncMeteringFakeScript(self, script)
        self.scripts[script] = fake_script
        return fake_script

    async def smembers(self, key):
        return super().smembers(key)
