import json
import unittest

from transitions import Machine, MachineError, TriggerChainError, TriggerChainGuard
from transitions.extensions.locking import LockedMachine


PROJECTOR_STATES = ['idle', 'diagnosing', 'focusing', 'stopped']


class ProjectorRig(object):
    """Projector diagnostic model with the focus/diagnose after-callback loop.

    The ``start`` transition's after callback re-triggers ``focus``. When a test
    lens is present, ``focus`` re-triggers ``diagnose`` and ``diagnose``
    re-triggers ``focus`` -- the two callbacks can otherwise feed each other
    forever through the queued event loop.
    """

    def __init__(self, test_lens=True, queue_stop=False, stop_dest='stopped'):
        self.state = 'idle'
        self.test_lens = test_lens
        self.queue_stop = queue_stop
        self.stop_dest = stop_dest
        self.calls = []

    def after_start(self, event_data):
        self.calls.append('start')
        self.focus()

    def after_focus(self, event_data):
        self.calls.append('focus')
        if self.test_lens:
            self.diagnose()

    def after_diagnose(self, event_data):
        self.calls.append('diagnose')
        # This repeats the already traversed focus edge and would close the
        # two-step ring forever without chain protection.
        self.focus()
        if self.queue_stop:
            # A normal stop command queued right after the cyclic self-trigger.
            self.stop()


class LensRig(object):
    """Second model participating in a cross-model acyclic handoff."""

    def __init__(self, projector=None):
        self.state = 'idle'
        self.calls = []
        self.projector = projector

    def after_align(self, event_data):
        self.calls.append('align')
        self.projector.complete()


class ProjectorCrossRig(object):
    """Projector model that hands the chain to a lens model and back."""

    def __init__(self, lens):
        self.state = 'idle'
        self.lens = lens
        self.calls = []

    def after_start(self, event_data):
        self.calls.append('start')
        self.lens.align()

    def after_complete(self, event_data):
        self.calls.append('complete')


def projector_transitions(stop_dest='stopped'):
    return [
        {'trigger': 'start', 'source': 'idle', 'dest': 'diagnosing', 'after': 'after_start'},
        {'trigger': 'focus', 'source': 'diagnosing', 'dest': 'focusing', 'after': 'after_focus'},
        {'trigger': 'diagnose', 'source': 'focusing', 'dest': 'diagnosing', 'after': 'after_diagnose'},
        {'trigger': 'stop', 'source': '*', 'dest': stop_dest},
    ]


class TestTriggerChainGuard(unittest.TestCase):

    def build_projector_machine(self, rig=None, guard=True, machine_cls=Machine, stop_dest='stopped'):
        rig = rig or ProjectorRig(stop_dest=stop_dest)
        machine = machine_cls(
            model=rig,
            states=list(PROJECTOR_STATES),
            initial='idle',
            queued=True,
            chain_guard=guard,
            send_event=True,
            transitions=projector_transitions(stop_dest=stop_dest),
        )
        return machine, rig

    def test_guard_disabled_by_default(self):
        rig = ProjectorRig(test_lens=False)
        machine, rig = self.build_projector_machine(rig=rig, guard=None)
        self.assertIsNone(machine.chain_guard)
        self.assertIsNone(machine.current_chain)
        self.assertEqual(len(machine.trigger_chains), 0)
        self.assertTrue(rig.start())
        self.assertEqual(rig.state, 'focusing')
        self.assertEqual(rig.calls, ['start', 'focus'])
        self.assertIsNone(machine.current_chain)

    def test_cross_model_acyclic_handoff_chain_recorded(self):
        projector = ProjectorCrossRig(lens=None)
        lens = LensRig()
        projector.lens = lens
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

        self.assertTrue(projector.start())

        self.assertEqual(projector.state, 'done')
        self.assertEqual(lens.state, 'aligned')
        self.assertEqual(projector.calls, ['start', 'complete'])
        self.assertEqual(lens.calls, ['align'])

        self.assertEqual(len(machine.trigger_chains), 1)
        chain = machine.trigger_chains[0]
        self.assertTrue(chain.finished)
        self.assertEqual(chain.event_names, ['start', 'align', 'complete'])
        self.assertEqual([node.model for node in chain.nodes], [projector, lens, projector])
        self.assertEqual([node.seq for node in chain.nodes], [0, 1, 2])
        self.assertEqual([node.parent_seq for node in chain.nodes], [None, 0, 1])
        self.assertEqual([node.depth for node in chain.nodes], [0, 1, 2])
        self.assertTrue(all(node.executed for node in chain.nodes))
        self.assertEqual(chain.blocked_nodes, [])
        self.assertEqual(chain.blocked_count, 0)
        self.assertIsNone(machine.current_chain)

        # The chain is parent-linked and serializable for diagnostics.
        tree = chain.tree()
        self.assertEqual(len(tree), 1)
        self.assertEqual(tree[0]['node']['event'], 'start')
        self.assertEqual(len(tree[0]['children']), 1)
        self.assertEqual(tree[0]['children'][0]['node']['event'], 'align')
        payload = chain.to_dict()
        self.assertEqual(payload['length'], 3)
        json.dumps(payload)

    def test_two_step_cycle_repeat_is_blocked(self):
        rig = ProjectorRig(queue_stop=False)
        machine, rig = self.build_projector_machine(rig=rig)

        self.assertTrue(rig.start())

        # The two-step ring focus -> diagnose -> focus is traversed once; the
        # second lap's repeated focus edge is cut.
        self.assertEqual(rig.state, 'diagnosing')
        self.assertEqual(rig.calls, ['start', 'focus', 'diagnose'])

        chain = machine.trigger_chains[-1]
        self.assertEqual(chain.event_names, ['start', 'focus', 'diagnose', 'focus'])
        blocked = chain.blocked_nodes
        self.assertEqual(len(blocked), 1)
        node = blocked[0]
        self.assertEqual(node.seq, 3)
        self.assertEqual(node.event, 'focus')
        self.assertEqual(node.reason, 'cycle')
        self.assertTrue(node.cycle_blocked)
        self.assertFalse(node.executed)
        self.assertEqual(node.parent_seq, 2)
        self.assertEqual(chain.blocked_count, 1)
        self.assertEqual(machine.chain_guard.blocked_count, 1)
        self.assertEqual([n.event for n in chain.executed_nodes],
                         ['start', 'focus', 'diagnose'])
        self.assertIsNone(machine.current_chain)

        payload = chain.to_dict()
        self.assertTrue(payload['nodes'][3]['blocked'])
        self.assertEqual(payload['nodes'][3]['reason'], 'cycle')

    def test_queued_stop_after_cycle_is_not_swallowed(self):
        rig = ProjectorRig(queue_stop=True, stop_dest='stopped')
        machine, rig = self.build_projector_machine(rig=rig, stop_dest='stopped')

        self.assertTrue(rig.start())

        # The cyclic self-trigger was suppressed but the normal stop command
        # that was queued afterwards still drained.
        self.assertEqual(rig.state, 'stopped')
        self.assertTrue(rig.is_stopped())
        self.assertEqual(rig.calls, ['start', 'focus', 'diagnose'])

        chain = machine.trigger_chains[-1]
        self.assertEqual(chain.event_names, ['start', 'focus', 'diagnose', 'focus', 'stop'])
        stop_nodes = [node for node in chain.nodes if node.event == 'stop']
        self.assertEqual(len(stop_nodes), 1)
        stop_node = stop_nodes[0]
        self.assertTrue(stop_node.executed)
        self.assertFalse(stop_node.blocked)
        self.assertEqual(stop_node.source, 'diagnosing')
        self.assertEqual(stop_node.dest, 'stopped')
        blocked = chain.blocked_nodes
        self.assertEqual(len(blocked), 1)
        self.assertEqual(blocked[0].event, 'focus')
        self.assertLess(blocked[0].seq, stop_node.seq)
        self.assertEqual(len(machine._transition_queue), 0)

    def test_idle_restart_starts_fresh_root_chain(self):
        rig = ProjectorRig(queue_stop=False, stop_dest='idle')
        machine, rig = self.build_projector_machine(rig=rig, stop_dest='idle')

        rig.start()
        first_chain = machine.trigger_chains[-1]
        self.assertEqual(first_chain.blocked_count, 1)
        self.assertEqual(rig.state, 'diagnosing')

        # A normal stop pressed after the chain settled starts a new root chain.
        self.assertTrue(rig.stop())
        self.assertEqual(rig.state, 'idle')
        stop_chain = machine.trigger_chains[-1]
        self.assertEqual(stop_chain.root.event, 'stop')
        self.assertEqual(stop_chain.length, 1)

        # An ordinary person pressing the start button at rest starts a fresh
        # chain with a full cycle budget instead of inheriting the old block.
        rig.start()
        second_start_chain = machine.trigger_chains[-1]
        self.assertEqual(len(machine.trigger_chains), 3)
        self.assertNotEqual(second_start_chain.id, first_chain.id)
        self.assertEqual(second_start_chain.root.event, 'start')
        self.assertEqual(second_start_chain.blocked_count, 1)
        self.assertEqual(machine.chain_guard.blocked_count, 2)
        self.assertEqual(rig.state, 'diagnosing')
        self.assertIsNone(machine.current_chain)

    def test_raise_policy_records_chain_and_clears_queue(self):
        rig = ProjectorRig(queue_stop=False)
        guard = TriggerChainGuard(on_cycle='raise')
        machine, rig = self.build_projector_machine(rig=rig, guard=guard)

        with self.assertRaises(TriggerChainError) as ctx:
            rig.start()
        self.assertIsInstance(ctx.exception, MachineError)
        assert ctx.exception.node is not None
        assert ctx.exception.chain is not None
        self.assertEqual(ctx.exception.node.reason, 'cycle')
        self.assertEqual(len(machine._transition_queue), 0)

        self.assertEqual(len(machine.trigger_chains), 1)
        chain = machine.trigger_chains[-1]
        self.assertEqual(chain.blocked_count, 1)
        self.assertEqual(chain.blocked_nodes[0].reason, 'cycle')
        self.assertTrue(chain.finished)
        self.assertIsNone(machine.current_chain)

    def test_max_chain_length_policy(self):
        class LinearRig(object):
            def __init__(self):
                self.state = 'A'

            def hop_after(self, event_data):
                # The transition trigger name is available via the event.
                current = event_data.event.name
                following = {'hop1': 'hop2', 'hop2': 'hop3',
                             'hop3': 'hop4', 'hop4': 'hop1'}[current]
                getattr(self, following)()

        rig = LinearRig()
        machine = Machine(
            model=rig,
            states=['A', 'B', 'C', 'D', 'E'],
            initial='A',
            queued=True,
            chain_guard=TriggerChainGuard(detect_cycles=False, max_chain_length=3),
            send_event=True,
            transitions=[
                {'trigger': 'hop1', 'source': 'A', 'dest': 'B', 'after': 'hop_after'},
                {'trigger': 'hop2', 'source': 'B', 'dest': 'C', 'after': 'hop_after'},
                {'trigger': 'hop3', 'source': 'C', 'dest': 'D', 'after': 'hop_after'},
                {'trigger': 'hop4', 'source': 'D', 'dest': 'E', 'after': 'hop_after'},
            ],
        )

        rig.hop1()

        self.assertEqual(rig.state, 'D')
        chain = machine.trigger_chains[-1]
        self.assertEqual(chain.length, 4)
        blocked = chain.blocked_nodes
        self.assertEqual(len(blocked), 1)
        self.assertEqual(blocked[0].event, 'hop4')
        self.assertEqual(blocked[0].reason, 'max_chain_length')
        self.assertEqual([n.event for n in chain.executed_nodes],
                         ['hop1', 'hop2', 'hop3'])

    def test_guard_accepts_dict_and_default_true(self):
        rig = ProjectorRig()
        machine = Machine(
            model=rig, states=list(PROJECTOR_STATES), initial='idle',
            queued=True, chain_guard={'detect_cycles': True, 'on_cycle': 'block'},
            send_event=True, transitions=projector_transitions())
        self.assertIsInstance(machine.chain_guard, TriggerChainGuard)
        guard = machine.chain_guard
        assert guard is not None
        self.assertTrue(guard.detect_cycles)
        rig.start()
        self.assertEqual(machine.trigger_chains[-1].blocked_count, 1)

        machine_true, rig_true = self.build_projector_machine(rig=ProjectorRig(), guard=True)
        self.assertIsInstance(machine_true.chain_guard, TriggerChainGuard)
        rig_true.start()
        self.assertEqual(machine_true.trigger_chains[-1].blocked_count, 1)

    def test_invalid_guard_configuration(self):
        with self.assertRaises(TypeError):
            Machine(states=['A'], initial='A', queued=True,
                    chain_guard='not-a-guard')  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            TriggerChainGuard(on_cycle='bogus')
        with self.assertRaises(ValueError):
            TriggerChainGuard(max_chain_length=0)
        with self.assertRaises(ValueError):
            Machine(states=['A'], initial='A', queued=False, chain_guard=True)

    def test_guard_integrates_with_locked_machine(self):
        rig = ProjectorRig(queue_stop=True, stop_dest='stopped')
        machine, rig = self.build_projector_machine(
            rig=rig, guard=True, machine_cls=LockedMachine, stop_dest='stopped')

        self.assertTrue(rig.start())
        self.assertEqual(rig.state, 'stopped')
        chain = machine.trigger_chains[-1]
        self.assertEqual(chain.blocked_count, 1)
        self.assertEqual(chain.event_names[-1], 'stop')
        self.assertIsNone(machine.current_chain)


if __name__ == '__main__':
    unittest.main()
