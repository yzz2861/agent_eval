# -*- coding: utf-8 -*-
from unittest import TestCase

from transitions.extensions.nesting import HierarchicalMachine, MigrationError


OLD_STATES = [
    {'name': 'factory', 'parallel': [
        {'name': 'collect', 'children': ['idle', 'running'], 'initial': 'idle',
         'transitions': [['start_collect', 'idle', 'running']]},
        {'name': 'clean', 'children': ['idle', 'washing', 'done'], 'initial': 'idle',
         'transitions': [['start_clean', 'idle', 'washing'], ['finish_clean', 'washing', 'done']]},
    ]},
]

NEW_STATES = [
    {'name': 'factory', 'parallel': [
        {'name': 'intake', 'children': ['waiting', {'name': 'receiving', 'on_enter': 'intake_entered'}],
         'initial': 'waiting'},
        {'name': 'purify', 'children': ['queued', {'name': 'washing', 'on_enter': 'purify_entered'}, 'done'],
         'initial': 'queued'},
        {'name': 'audit', 'children': [{'name': 'pending', 'on_enter': 'audit_entered'}],
         'initial': 'pending'},
    ]},
]

NEW_TRANSITIONS = [
    {'trigger': 'finish_purify', 'source': 'factory_purify_washing',
     'dest': 'factory_purify_done'},
]

OLD_STATE = ['factory_collect_running', 'factory_clean_washing']
FULL_MAP = {'factory_collect_running': 'factory_intake_receiving',
            'factory_clean_washing': 'factory_purify_washing'}
EVENT_MAP = {'finish_clean': 'finish_purify'}


class Device(object):

    def __init__(self):
        self.machine = None
        self.entered = []
        self.failures = 0
        self.state = None

    def intake_entered(self):
        self.entered.append('intake')

    def purify_entered(self):
        self.entered.append('purify')

    def audit_entered(self):
        self.entered.append('audit')

    def on_kick(self):
        # This event is queued while 'kick' is still being processed.  The
        # first migration attempt deliberately fails and must leave the old
        # definition - including the queued event - intact.
        self.trigger('finish_clean')
        try:
            self.machine.migrate(states=NEW_STATES, transitions=NEW_TRANSITIONS,
                                 initial='factory',
                                 state_map={'factory_collect_running': 'factory_intake_receiving'},
                                 event_map=EVENT_MAP)
        except MigrationError:
            self.failures += 1
        self.machine.migrate(states=NEW_STATES, transitions=NEW_TRANSITIONS,
                             initial='factory', state_map=FULL_MAP, event_map=EVENT_MAP)


class TestHierarchicalMigration(TestCase):

    def setUp(self):
        self.device = Device()
        self.machine = HierarchicalMachine(self.device, states=OLD_STATES,
                                           initial='factory', queued=True)
        self.device.machine = self.machine
        self.device.start_collect()
        self.device.start_clean()
        self.assertEqual(OLD_STATE, self.device.state)

    def test_unmapped_leaf_keeps_original_machine(self):
        with self.assertRaises(MigrationError):
            self.machine.migrate(states=NEW_STATES, transitions=NEW_TRANSITIONS,
                                 initial='factory',
                                 state_map={'factory_collect_running':
                                            'factory_intake_receiving'},
                                 event_map=EVENT_MAP)
        self.assertEqual(OLD_STATE, self.device.state)
        self.assertIn('finish_clean', self.machine.get_nested_triggers())
        self.assertEqual([], self.device.entered)

    def test_exclusive_conflict_keeps_original_machine(self):
        conflicting = {'factory_collect_running': 'factory_intake_receiving',
                       'factory_clean_washing': 'factory_intake_waiting'}
        with self.assertRaises(MigrationError):
            self.machine.migrate(states=NEW_STATES, transitions=NEW_TRANSITIONS,
                                 initial='factory', state_map=conflicting,
                                 event_map=EVENT_MAP)
        self.assertEqual(OLD_STATE, self.device.state)
        self.assertEqual([], self.device.entered)

    def test_mapped_leaves_are_not_entered_again_and_new_regions_initialize(self):
        self.machine.migrate(states=NEW_STATES, transitions=NEW_TRANSITIONS,
                             initial='factory', state_map=FULL_MAP, event_map=EVENT_MAP)

        self.assertEqual(['factory_intake_receiving',
                          'factory_purify_washing',
                          'factory_audit_pending'], self.device.state)
        # intake and purify continue to be active and must not receive another enter callback.
        self.assertEqual(['audit'], self.device.entered)
        self.assertTrue(self.device.finish_clean())
        self.assertEqual(['factory_intake_receiving',
                          'factory_purify_done',
                          'factory_audit_pending'], self.device.state)

    def test_queued_event_is_mapped_when_it_leaves_the_queue(self):
        self.machine.add_transition('kick', 'factory_clean_washing', None, after='on_kick')

        self.device.kick()

        self.assertEqual(1, self.device.failures)
        self.assertEqual(['factory_intake_receiving',
                          'factory_purify_done',
                          'factory_audit_pending'], self.device.state)
        self.assertEqual(['audit'], self.device.entered)

    def test_source_machine_can_provide_new_definition(self):
        new_machine = HierarchicalMachine(states=NEW_STATES,
                                          transitions=NEW_TRANSITIONS,
                                          initial='factory')
        self.machine.migrate(new_machine, state_map=FULL_MAP, event_map=EVENT_MAP)
        self.assertEqual(['factory_intake_receiving',
                          'factory_purify_washing',
                          'factory_audit_pending'], self.device.state)
