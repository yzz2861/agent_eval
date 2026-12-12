import heapq
from typing import Iterable, Tuple
from threading import Thread, Event
from weakref import WeakMethod


def merge_iterables(*iterables: Iterable[Tuple[str, str]]):
    """
    Read each iterable side-by-side, look at the first key on each file,
    copy the lowest key, and repeat. Discart equals keys.

    This produces a new merged iterable, also sorted by key.
    """

    streams = []
    for precedence, table in enumerate(iterables):
        iterator = iter(table)
        try:
            first_pair = next(iterator)
        except StopIteration:
            continue
        key, value = first_pair
        streams.append((key, precedence, value, iterator))

    heapq.heapify(streams)
    previous_key = None

    while streams:
        key, precedence, value, iterator = heapq.heappop(streams)
        if key != previous_key:
            yield key, value
            previous_key = key

        try:
            next_pair = next(iterator)
        except StopIteration:
            continue

        next_key, next_value = next_pair
        heapq.heappush(streams, (next_key, precedence, next_value, iterator))


class MergeThread(Thread):
    def __init__(self, merge_fn, sleep_interval=5, initial_delay=None):
        super().__init__(None, daemon=True)
        self._kill = Event()
        self._interval = sleep_interval
        self._initial_delay = sleep_interval if initial_delay is None else initial_delay

        # Weak ref to avoid keeping the SoonerDB instance in memory due to circular references.
        self._ref_to_fn = WeakMethod(merge_fn)

    def run(self):
        if self._kill.wait(self._initial_delay):
            return

        while True:
            still_alive = self._run_target()
            if not still_alive:
                break

            # Sleep and watch for the kill event
            is_killed = self._kill.wait(self._interval)
            if is_killed:
                break

    def _run_target(self):
        method = self._ref_to_fn()
        if method is None:
            return False

        method()
        return True

    def kill(self):
        self._kill.set()
