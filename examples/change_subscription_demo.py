"""Cross-process cache invalidation with commit and rollback.

Run with::

    python examples/change_subscription_demo.py

Two processes share one DiskCache directory.  The parent subscribes to the
durable change log, while the child commits one key and rolls back another.
Only the committed key appears in the parent's invalidation batch.
"""

import multiprocessing
import os
import shutil
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import diskcache as dc


def writer(directory, queue):
    with dc.Cache(directory) as cache:
        with cache.transact():
            cache.set('committed', 'visible to subscribers')

        try:
            with cache.transact():
                cache.set('rolled-back', 'must never invalidate')
                raise RuntimeError('intentional rollback')
        except RuntimeError:
            pass

    queue.put('writer finished')


def main():
    directory = tempfile.mkdtemp(prefix='diskcache-change-demo-')
    ctx = multiprocessing.get_context('spawn')
    queue = ctx.Queue()

    try:
        with dc.Cache(directory) as cache:
            subscription = cache.subscribe()
            checkpoint = subscription.cursor
            print('subscriber starts at sequence', checkpoint)

            process = ctx.Process(target=writer, args=(directory, queue))
            process.start()

            batch = subscription.poll(timeout=5)
            process.join(5)
            assert process.exitcode == 0

            print('committed invalidation batch:', batch)
            print('next checkpoint:', batch.cursor)
            print('no follow-up invalidation:', subscription.poll())

            assert batch.keys == ['committed']
            assert subscription.poll() == []
            assert queue.get(timeout=1) == 'writer finished'

            # A stale checkpoint is never silently skipped.
            cache.change_log_size = 1
            for number in range(3):
                cache.set('retained-%d' % number, number)
            stale = batch.cursor
            try:
                cache.poll_changes(since=stale)
            except dc.HistoryTooShort as error:
                print('stale checkpoint requires rescan:', error)
            else:  # pragma: no cover - depends on retention timing
                print('checkpoint is still within retained history:', stale)
    finally:
        shutil.rmtree(directory, ignore_errors=True)


if __name__ == '__main__':
    main()
