"""Demonstrate atomic range moves with diskcache.Deque.

Run from the repository root:

    python examples/deque_move_demo.py

The script shows negative indexes, moving a range across the front and back
ends, and the actual popleft order observed by a separate reader process.
"""

import os
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from diskcache import Deque


READER = """
import sys
from diskcache import Deque

deque = Deque(directory=sys.argv[1])
order = []
while True:
    try:
        order.append(deque.popleft())
    except IndexError:
        break
deque.cache.close()
print(','.join(order))
"""


def main():
    labels = ['OUT-{0:02d}'.format(number) for number in range(1, 11)]

    prefix = 'diskcache-deque-move-'
    with tempfile.TemporaryDirectory(prefix=prefix) as directory:
        deque = Deque(labels, directory=directory)

        print('initial order:', list(deque))

        deque.move(-3, None, side='front')
        print('negative-index move to front:', list(deque))

        deque.move(0, 2, side='back')
        print('front range moved to back:', list(deque))

        deque.cache.close()

        output = subprocess.check_output(
            [sys.executable, '-c', READER, directory],
            env=dict(os.environ, PYTHONPATH=ROOT),
            text=True,
        )
        print('other process popleft order:', output.strip().split(','))


if __name__ == '__main__':
    main()
