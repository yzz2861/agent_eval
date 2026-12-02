"""Deterministic tests for the injectable Timeout clock/scheduler capability.

The brake-inspection waiting state (``waiting``) supports a pausable countdown
and a legal re-entry into the same state name that starts a fresh timer. The
tests below drive timeout delivery with :class:`ManualClock` and
:class:`ManualScheduler` only; this module intentionally never calls ``sleep``.

Scenarios covered:

* injected clock/scheduler drive the deadline exactly;
* a callback queued by an earlier entry is recognized as stale after a legal
  same-name re-entry or after the state was left;
* the timeout trigger and the manual leave happen at the same simulated moment,
  with their delivery order swapped and executed twice;
* pause/resume keeps the remaining countdown and rejects superseded arms;
* machine-level injection and constructor aliases work;
* a legacy (no-injection, real ``threading.Timer``) control path stays working,
  synchronized with an ``Event`` instead of sleeping.
"""

import threading
from unittest import TestCase
from unittest.mock import MagicMock

from transitions import Machine
from transitions.extensions.states import (
    Clock,
    ManualClock,
    ManualScheduler,
    ThreadScheduler,
    Timeout,
    add_state_features,
)


@add_state_features(Timeout)
class TimeoutMachine(Machine):
    pass


IDLE = 'idle'
WAITING = 'waiting'
DONE = 'done'


def build_machine(clock=None, scheduler=None, on_timeout=None, timeout=10,
                  transitions=None, machine_kwargs=None, state_overrides=None):
    """Build a machine with a deterministic waiting timeout state."""
    if clock is None:
        clock = ManualClock()
    if scheduler is None:
        scheduler = ManualScheduler(clock)
    if on_timeout is None:
        on_timeout = MagicMock(name='on_timeout')

    waiting_config = {
        'name': WAITING,
        'timeout': timeout,
        'on_timeout': on_timeout,
        'clock': clock,
        'scheduler': scheduler,
    }
    if state_overrides:
        waiting_config.update(state_overrides)

    if transitions is None:
        transitions = [
            ['leave', WAITING, IDLE],
            ['restart', WAITING, WAITING],
            ['escalate', WAITING, DONE],
        ]

    machine = TimeoutMachine(
        states=[IDLE, waiting_config, DONE],
        transitions=transitions,
        initial=IDLE,
        **(machine_kwargs or {}),
    )
    return machine, on_timeout, clock, scheduler


class TestTimeoutInjection(TestCase):

    def test_deadline_delivery_is_driven_by_injected_clock(self):
        machine, on_timeout, clock, scheduler = build_machine()
        state = machine.get_state(WAITING)

        machine.to_waiting()
        entry = state.get_entry(machine)

        self.assertEqual(len(scheduler.jobs), 1)
        job = scheduler.jobs[0]
        self.assertEqual(job.delay, 10)
        self.assertEqual(job.due, 10)
        self.assertIs(state.scheduler, scheduler)
        self.assertIs(state.clock, clock)

        clock.advance(9.9)
        self.assertEqual(scheduler.run_due(), 0)
        on_timeout.assert_not_called()
        self.assertFalse(entry.fired)

        clock.advance(0.1)
        self.assertEqual(scheduler.run_due(), 1)
        on_timeout.assert_called_once_with()
        self.assertTrue(entry.fired)

    def test_callback_before_deadline_is_not_delivered(self):
        machine, on_timeout, clock, scheduler = build_machine(timeout=5)
        machine.to_waiting()

        clock.advance(4.999)
        scheduler.run_due()
        on_timeout.assert_not_called()

        clock.advance(0.001)
        scheduler.run_due()
        on_timeout.assert_called_once()

    def test_same_name_reentry_creates_new_entry_and_old_callback_is_stale(self):
        machine, on_timeout, _clock, scheduler = build_machine()
        state = machine.get_state(WAITING)

        machine.to_waiting()
        first_job = scheduler.jobs[-1]
        first_entry = state.get_entry(machine)
        self.assertEqual(first_entry.generation, 1)

        # The brake inspection legally re-enters the same waiting state and
        # starts a brand new countdown.
        machine.restart()
        second_job = scheduler.jobs[-1]
        second_entry = state.get_entry(machine)

        self.assertIsNot(first_job, second_job)
        self.assertIsNot(first_entry, second_entry)
        self.assertEqual(second_entry.generation, 2)
        self.assertTrue(first_job.cancelled)

        # The earlier queued callback is still received (e.g. an executor that
        # already dequeued it) but must recognize it belongs to the old entry.
        first_job.run()
        on_timeout.assert_not_called()

        # The current entry's callback belongs to the current entry record.
        second_job.run()
        on_timeout.assert_called_once_with()
        self.assertTrue(second_entry.fired)

    def _run_same_moment_race(self, order):
        clock = ManualClock()
        scheduler = ManualScheduler(clock)
        on_timeout = MagicMock(name='on_timeout')
        machine = TimeoutMachine(
            states=[IDLE,
                    {'name': WAITING, 'timeout': 10, 'on_timeout': on_timeout,
                     'clock': clock, 'scheduler': scheduler},
                    DONE],
            transitions=[['leave', WAITING, IDLE]],
            initial=IDLE,
        )
        machine.to_waiting()

        # Trigger and manual leave are arranged at the exact same moment:
        # the injected clock reaches the deadline.
        clock.advance(10)
        queued_job = scheduler.jobs[-1]

        if order == 'timeout_first':
            queued_job.run()       # the timeout trigger is delivered first
            machine.leave()        # the operator manually leaves at the same time
        else:
            machine.leave()        # the manual leave is processed first
            queued_job.run()       # the earlier queued timeout callback arrives later
        return machine, on_timeout, queued_job

    def test_same_moment_timeout_before_manual_leave(self):
        machine, on_timeout, queued_job = self._run_same_moment_race('timeout_first')

        self.assertTrue(queued_job.delivered)
        on_timeout.assert_called_once_with()
        self.assertEqual(machine.state, IDLE)

    def test_same_moment_manual_leave_before_timeout(self):
        machine, on_timeout, queued_job = self._run_same_moment_race('leave_first')

        self.assertEqual(machine.state, IDLE)
        # Cancellation was attempted on exit, but the already queued callback
        # is still delivered; the entry-record check must reject it.
        self.assertTrue(queued_job.cancelled)
        self.assertTrue(queued_job.delivered)
        on_timeout.assert_not_called()

    def test_same_moment_race_both_orders_as_two_runs(self):
        expectations = {
            'timeout_first': 1,
            'leave_first': 0,
        }
        for order, expected_calls in expectations.items():
            with self.subTest(order=order):
                machine, on_timeout, _job = self._run_same_moment_race(order)
                self.assertEqual(machine.state, IDLE)
                self.assertEqual(on_timeout.call_count, expected_calls)

    def test_timeout_callback_can_trigger_transition_under_injected_scheduler(self):
        timeout_callback = MagicMock(name='timeout_callback')
        machine, _on_timeout, clock, scheduler = build_machine(
            on_timeout=['escalate', timeout_callback],
        )

        machine.to_waiting()
        clock.advance(10)
        scheduler.run_due()

        self.assertTrue(machine.is_done())
        timeout_callback.assert_called_once()

    def test_pause_and_resume_keep_remaining_countdown(self):
        machine, on_timeout, clock, scheduler = build_machine(timeout=10)
        state = machine.get_state(WAITING)

        machine.to_waiting()
        clock.advance(4)

        remaining = state.pause(machine)
        self.assertAlmostEqual(remaining, 6.0, places=9)
        entry = state.get_entry(machine)
        self.assertTrue(entry.paused)
        self.assertIsNone(entry.handle)

        # Lots of simulated time passes while the countdown is paused.
        clock.advance(100)
        self.assertEqual(scheduler.run_due(), 0)

        # The callback of the arm that was superseded by pause is stale too.
        previous_job = scheduler.jobs[0]
        previous_job.run()
        on_timeout.assert_not_called()

        resumed_delay = state.resume(machine)
        self.assertAlmostEqual(resumed_delay, 6.0, places=9)
        self.assertFalse(entry.paused)
        self.assertEqual(len(scheduler.jobs), 2)

        clock.advance(5)
        self.assertEqual(scheduler.run_due(), 0)
        on_timeout.assert_not_called()

        clock.advance(1)
        self.assertEqual(scheduler.run_due(), 1)
        on_timeout.assert_called_once_with()

    def test_pause_without_active_timeout_returns_none(self):
        machine, _on_timeout, _clock, _scheduler = build_machine()
        state = machine.get_state(WAITING)

        self.assertIsNone(state.pause(machine))
        self.assertIsNone(state.resume(machine))

    def test_resume_without_pause_is_noop(self):
        machine, _on_timeout, _clock, scheduler = build_machine()
        state = machine.get_state(WAITING)
        machine.to_waiting()

        self.assertIsNone(state.resume(machine))
        self.assertEqual(len(scheduler.jobs), 1)

    def test_paused_entry_becomes_invalid_after_leave(self):
        machine, on_timeout, _clock, _scheduler = build_machine()
        state = machine.get_state(WAITING)
        machine.to_waiting()
        state.pause(machine)

        machine.leave()
        self.assertIsNone(state.resume(machine))
        on_timeout.assert_not_called()

    def test_inject_clock_and_scheduler_via_state_instance(self):
        clock = ManualClock()
        scheduler = ManualScheduler(clock)
        on_timeout = MagicMock()
        waiting_state = Timeout(
            WAITING, timeout=5, on_timeout=on_timeout,
            clock=clock, scheduler=scheduler,
        )
        machine = TimeoutMachine(
            states=[IDLE, waiting_state, DONE],
            transitions=[['leave', WAITING, IDLE]],
            initial=IDLE,
        )

        machine.to_waiting()
        self.assertIs(machine.get_state(WAITING), waiting_state)
        clock.advance(5)
        scheduler.run_due()
        on_timeout.assert_called_once()

    def test_callable_clock_and_scheduler_callable_aliases(self):
        current_time = [0.0]
        queued = []

        def schedule_function(delay, callback):
            job = {'delay': delay, 'callback': callback, 'cancelled': False}
            queued.append(job)

            class Handle(object):
                def cancel(self):
                    job['cancelled'] = True

            return Handle()

        on_timeout = MagicMock()
        machine = TimeoutMachine(
            states=[IDLE,
                    {'name': WAITING, 'timeout': 10, 'on_timeout': on_timeout,
                     'time_source': lambda: current_time[0],
                     'executor': schedule_function},
                    DONE],
            transitions=[['leave', WAITING, IDLE]],
            initial=IDLE,
        )

        machine.to_waiting()
        self.assertEqual(queued[0]['delay'], 10)
        current_time[0] = 10
        queued[0]['callback']()
        on_timeout.assert_called_once()

    def test_machine_level_injection_applies_to_timeout_states(self):
        clock = ManualClock()
        scheduler = ManualScheduler(clock)
        on_timeout = MagicMock()
        machine = TimeoutMachine(
            states=[IDLE, {'name': WAITING, 'timeout': 3, 'on_timeout': on_timeout}],
            transitions=[['leave', WAITING, IDLE]],
            initial=IDLE,
            timeout_clock=clock,
            timeout_scheduler=scheduler,
        )

        waiting_state = machine.get_state(WAITING)
        self.assertIs(waiting_state.clock, clock)
        self.assertIs(waiting_state.scheduler, scheduler)

        machine.to_waiting()
        clock.advance(3)
        scheduler.run_due()
        on_timeout.assert_called_once()

    def test_machine_level_bare_clock_scheduler_kwargs(self):
        clock = ManualClock()
        scheduler = ManualScheduler(clock)
        on_timeout = MagicMock()
        machine = TimeoutMachine(
            states=[IDLE, {'name': WAITING, 'timeout': 2, 'on_timeout': on_timeout}],
            transitions=[['leave', WAITING, IDLE]],
            initial=IDLE,
            clock=clock,
            scheduler=scheduler,
        )

        machine.to_waiting()
        clock.advance(2)
        scheduler.run_due()
        on_timeout.assert_called_once()

    def test_state_level_injection_overrides_machine_level(self):
        machine_clock = ManualClock()
        machine_scheduler = ManualScheduler(machine_clock)
        state_clock = ManualClock()
        state_scheduler = ManualScheduler(state_clock)
        on_timeout = MagicMock()
        machine = TimeoutMachine(
            states=[IDLE,
                    {'name': WAITING, 'timeout': 10, 'on_timeout': on_timeout,
                     'clock': state_clock, 'scheduler': state_scheduler}],
            transitions=[['leave', WAITING, IDLE]],
            initial=IDLE,
            timeout_clock=machine_clock,
            timeout_scheduler=machine_scheduler,
        )

        waiting_state = machine.get_state(WAITING)
        self.assertIs(waiting_state.clock, state_clock)
        self.assertIs(waiting_state.scheduler, state_scheduler)

        machine.to_waiting()
        state_clock.advance(10)
        state_scheduler.run_due()
        on_timeout.assert_called_once()
        self.assertEqual(len(machine_scheduler.jobs), 0)

    def test_legacy_real_timer_control_uses_default_wiring(self):
        # The old usage (no injection) must keep working with the default
        # daemon Timer scheduler. Synchronize on an Event instead of sleep.
        fired = threading.Event()

        def legacy_on_timeout():
            fired.set()

        legacy_waiting_state = {
            'name': WAITING,
            'timeout': 0.05,
            'on_timeout': legacy_on_timeout,
        }
        machine = TimeoutMachine(
            states=[IDLE, legacy_waiting_state],
            transitions=[['leave', WAITING, IDLE]],
            initial=IDLE,
        )
        waiting_state = machine.get_state(WAITING)
        self.assertIsInstance(waiting_state.clock, Clock)
        self.assertIsInstance(waiting_state.scheduler, ThreadScheduler)

        machine.to_waiting()
        self.assertTrue(fired.wait(2.0), 'legacy real-timer timeout did not fire')
        self.assertEqual(machine.state, WAITING)
