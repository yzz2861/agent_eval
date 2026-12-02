"""Projector diagnostics: trigger-chain protection for queued transitions.

This runnable scenario mirrors the reported problem:

* a projector diagnostic ``after`` callback re-triggers focusing;
* with a test lens, the ``focus`` and ``diagnose`` callbacks re-trigger each
  other in a two-step ring (``diagnosing -> focusing -> diagnosing``);
* without protection the queued drain would never return to the caller.

It demonstrates the optional ``chain_guard`` protection:

1. a cross-model acyclic handoff (projector model <-> lens model) is recorded
   and executed in full;
2. a two-step cycle is traversed once and the repeated self-trigger is blocked
   with a recorded trigger chain;
3. a normal ``stop`` command queued after the cyclic path is still drained;
4. after the chain settles, a fresh button press from idle starts a new chain.

Run with::

    python examples/projector_chain_guard.py
"""

from __future__ import print_function

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from transitions import Machine  # noqa: E402


class Projector(object):
    """Projector model with diagnostic/focus state and callback log."""

    def __init__(self, test_lens=True, queue_stop=False, stop_dest='stopped'):
        self.state = 'idle'
        self.test_lens = test_lens
        self.queue_stop = queue_stop
        self.stop_dest = stop_dest
        self.log = []

    def after_start(self, event_data):
        self.log.append('start -> focus')
        self.focus()

    def after_focus(self, event_data):
        self.log.append('focus -> diagnose')
        if self.test_lens:
            self.diagnose()

    def after_diagnose(self, event_data):
        self.log.append('diagnose -> focus')
        self.focus()  # repeats the ring edge; the guard blocks this hop
        if self.queue_stop:
            self.log.append('queue stop')
            self.stop()


class Lens(object):
    """Lens model used by the cross-model handoff scenario."""

    def __init__(self):
        self.state = 'idle'
        self.log = []
        self.projector = None

    def after_align(self, event_data):
        self.log.append('lens aligned -> projector complete')
        self.projector.complete()


class CrossProjector(object):
    def __init__(self, lens):
        self.state = 'idle'
        self.lens = lens
        self.log = []

    def after_start(self, event_data):
        self.log.append('projector start -> lens align')
        self.lens.align()

    def after_complete(self, event_data):
        self.log.append('projector complete')


def print_chain(machine, title):
    chain = machine.trigger_chains[-1]
    print('\n%s' % title)
    print('  chain %s: %d node(s), %d blocked' % (chain.id, chain.length, chain.blocked_count))
    for line in chain.path():
        print('    - %s' % line)
    return chain


def cross_model_handoff():
    print('=== 1. cross-model acyclic handoff ===')
    lens = Lens()
    projector = CrossProjector(lens)
    lens.projector = projector
    machine = Machine(
        model=[projector, lens],
        states=['idle', 'diagnosing', 'done', 'aligned'],
        initial='idle',
        queued=True,
        chain_guard=True,
        send_event=True,
        transitions=[
            {'trigger': 'start', 'source': 'idle', 'dest': 'diagnosing',
             'after': 'after_start'},
            {'trigger': 'align', 'source': 'idle', 'dest': 'aligned',
             'after': 'after_align'},
            {'trigger': 'complete', 'source': 'diagnosing', 'dest': 'done',
             'after': 'after_complete'},
        ],
    )
    projector.start()
    chain = print_chain(machine, 'recorded chain (projector <-> lens, no cycle):')
    assert projector.state == 'done'
    assert lens.state == 'aligned'
    assert chain.event_names == ['start', 'align', 'complete']
    assert chain.blocked_count == 0
    print('  OK: both models reached their terminal states; no hop blocked.')


def two_step_cycle_and_stop():
    print('\n=== 2. two-step cycle with queued stop ===')
    projector = Projector(test_lens=True, queue_stop=True, stop_dest='stopped')
    machine = Machine(
        model=projector,
        states=['idle', 'diagnosing', 'focusing', 'stopped'],
        initial='idle',
        queued=True,
        chain_guard=True,
        send_event=True,
        transitions=[
            {'trigger': 'start', 'source': 'idle', 'dest': 'diagnosing',
             'after': 'after_start'},
            {'trigger': 'focus', 'source': 'diagnosing', 'dest': 'focusing',
             'after': 'after_focus'},
            {'trigger': 'diagnose', 'source': 'focusing', 'dest': 'diagnosing',
             'after': 'after_diagnose'},
            {'trigger': 'stop', 'source': '*', 'dest': 'stopped'},
        ],
    )
    projector.start()  # returns instead of spinning forever
    chain = print_chain(machine, 'recorded chain (two-step ring cut, stop drained):')
    assert projector.state == 'stopped', projector.state
    assert chain.blocked_count == 1
    assert chain.blocked_nodes[0].event == 'focus'
    assert chain.blocked_nodes[0].reason == 'cycle'
    stop_node = [node for node in chain.nodes if node.event == 'stop'][0]
    assert stop_node.executed and not stop_node.blocked
    assert len(machine._transition_queue) == 0
    print('  callback log: %s' % projector.log)
    print('  OK: ring repeated focus blocked; queued stop reached %s.' % projector.state)


def idle_restart():
    print('\n=== 3. idle restart starts a fresh chain ===')
    projector = Projector(test_lens=True, queue_stop=False, stop_dest='idle')
    machine = Machine(
        model=projector,
        states=['idle', 'diagnosing', 'focusing', 'stopped'],
        initial='idle',
        queued=True,
        chain_guard={'max_chain_length': 8},
        send_event=True,
        transitions=[
            {'trigger': 'start', 'source': 'idle', 'dest': 'diagnosing',
             'after': 'after_start'},
            {'trigger': 'focus', 'source': 'diagnosing', 'dest': 'focusing',
             'after': 'after_focus'},
            {'trigger': 'diagnose', 'source': 'focusing', 'dest': 'diagnosing',
             'after': 'after_diagnose'},
            {'trigger': 'stop', 'source': '*', 'dest': 'idle'},
        ],
    )
    projector.start()
    first = machine.trigger_chains[-1]
    assert first.blocked_count == 1
    projector.stop()  # normal stop after the chain settled -> back to idle
    assert projector.state == 'idle'
    projector.start()  # ordinary button press at rest
    second = machine.trigger_chains[-1]
    assert second.id != first.id
    assert second.root.event == 'start'
    assert second.blocked_count == 1
    print('  first chain %s blocked %d hop(s); restart chain %s blocked %d hop(s)'
          % (first.id, first.blocked_count, second.id, second.blocked_count))
    print('  OK: idle button press starts an independent chain with full budget.')


def main():
    cross_model_handoff()
    two_step_cycle_and_stop()
    idle_restart()
    print('\nAll projector chain-guard scenarios passed.')
    return 0


if __name__ == '__main__':
    sys.exit(main())
