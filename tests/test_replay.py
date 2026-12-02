import json
from unittest import TestCase

from transitions.experimental.replay import (
    ReplayMachine,
    ReplayModel,
    replay_with_current_inputs,
    replay_with_recorded_inputs,
)


class TestReplay(TestCase):
    def test_replay_does_not_restore_operation_side_effects(self):
        class Controller(ReplayModel):
            state = "idle"
            operation_count = 0

            def operate(self):
                self.operation_count += 1

        machine = ReplayMachine(
            model=Controller(),
            states=["idle", "done"],
            initial="idle",
            auto_transitions=False,
            transitions=[
                ["prepare", "idle", None, None, None, None, "operate"],
                ["finish", "idle", "done"],
            ],
            observed_attributes=["operation_count"],
        )
        self.assertTrue(machine.model.prepare())
        self.assertTrue(machine.model.finish())

        replay_model = Controller.from_recording(machine.recorder.to_dict())
        result = replay_with_recorded_inputs(machine.recorder.to_dict(), replay_model)

        self.assertTrue(result.matched)
        self.assertEqual("done", replay_model.state)
        self.assertEqual(0, replay_model.operation_count)
        self.assertEqual(0, result.operation_count)

    def test_custom_model_attribute_is_replayed_without_state_placeholder(self):
        class Controller(ReplayModel):
            phase = "idle"

        machine = ReplayMachine(
            model=Controller(),
            states=["idle", "done"],
            initial="idle",
            auto_transitions=False,
            model_attribute="phase",
            transitions=[["finish", "idle", "done"]],
        )
        self.assertTrue(machine.model.finish())
        recording = machine.recorder.to_dict()

        replay_model = Controller.from_recording(recording)
        result = replay_with_recorded_inputs(recording, replay_model)

        self.assertTrue(result.matched)
        self.assertEqual("done", replay_model.phase)
        self.assertNotIn("state", recording["events"][0]["input"]["attributes"])

    def test_guard_exception_leaves_serializable_failed_record(self):
        class Controller(ReplayModel):
            state = "idle"

            def broken(self):
                raise RuntimeError("broken")

        machine = ReplayMachine(
            model=Controller(),
            states=["idle", "done"],
            initial="idle",
            auto_transitions=False,
            transitions=[["finish", "idle", "done", "broken"]],
        )

        with self.assertRaises(RuntimeError):
            machine.model.finish()

        recording = machine.recorder.to_dict()
        json.dumps(recording)
        self.assertFalse(recording["events"][-1]["result"])
        self.assertIsNone(recording["events"][-1]["effective_transition"])

    def test_property_guard_can_be_replayed_with_current_inputs(self):
        class Controller(ReplayModel):
            state = "idle"
            ready = True

        machine = ReplayMachine(
            model=Controller(),
            states=["idle", "done"],
            initial="idle",
            auto_transitions=False,
            transitions=[["finish", "idle", "done", "ready"]],
            observed_attributes=["ready"],
        )
        self.assertTrue(machine.model.finish())
        recording = machine.recorder.to_dict()

        same_inputs = Controller.from_recording(recording)
        self.assertTrue(replay_with_current_inputs(recording, same_inputs).matched)

        changed_inputs = Controller.from_recording(recording)
        changed_inputs.ready = False
        result = replay_with_current_inputs(recording, changed_inputs)
        self.assertFalse(result.matched)
        self.assertEqual("idle", changed_inputs.state)

    def test_first_difference_reports_candidate_and_condition_location(self):
        class Controller(ReplayModel):
            state = "idle"
            mode = "wait"

            def can_wait(self):
                return self.mode == "wait"

        recording = {
            "model_attribute": "state",
            "operation_attributes": ["operation_count"],
            "events": [{
                "trigger": "route",
                "source": "idle",
                "input": {"args": [], "kwargs": {}, "attributes": {}},
                "candidates": [
                    {"index": 0, "source": "idle", "dest": "wait",
                     "conditions": [{"index": 0, "name": "can_wait", "func": "can_wait",
                                      "target": True, "value": True, "result": True,
                                      "input": {"args": [], "kwargs": {}, "attributes": {}}}],
                     "passed": True},
                    {"index": 1, "source": "idle", "dest": "bypass", "conditions": [], "passed": True},
                ],
                "effective_transition": {"index": 0, "source": "idle", "dest": "wait"},
                "result": True,
                "dest": "wait",
            }],
        }
        model = Controller.from_recording(recording)
        model.mode = "bypass"
        result = replay_with_current_inputs(recording, model)

        self.assertFalse(result.matched)
        self.assertEqual(0, result.first_difference.event_index)
        self.assertEqual(0, result.first_difference.candidate_index)
        self.assertEqual(0, result.first_difference.condition_index)
        self.assertEqual("bypass", model.state)

    def test_records_effective_transition_and_necessary_inputs(self):
        class Controller(ReplayModel):
            state = "idle"
            mode = "wait"
            blocked = True

            def can_wait(self, request):
                return self.mode == request

            def can_bypass(self, request):
                return not self.blocked

        machine = ReplayMachine(
            model=Controller(),
            states=["idle", "waiting", "bypassed"],
            initial="idle",
            auto_transitions=False,
            transitions=[
                ["route", "idle", "waiting", "can_wait"],
                {"trigger": "route", "source": "idle", "dest": "bypassed", "unless": "can_bypass"},
            ],
            observed_attributes=["mode", "blocked"],
        )

        self.assertTrue(machine.model.route("bypass"))
        self.assertEqual("bypassed", machine.model.state)
        machine.model.state = "idle"
        self.assertTrue(machine.model.route("wait"))
        self.assertEqual("waiting", machine.model.state)

        bypass_record = machine.recorder.events[0]
        record = machine.recorder.events[-1]
        self.assertEqual("route", record.trigger)
        self.assertEqual("idle", record.source)
        self.assertEqual("waiting", record.effective_transition.dest)
        self.assertEqual(0, record.effective_transition.index)
        self.assertEqual("wait", record.input["args"][0])
        self.assertEqual({"mode": "wait", "blocked": True}, record.input["attributes"])
        self.assertEqual(False, bypass_record.candidates[1].conditions[0].target)
        self.assertEqual(False, bypass_record.candidates[1].conditions[0].value)
        self.assertEqual(False, bypass_record.candidates[0].conditions[0].result)
        self.assertEqual(True, bypass_record.candidates[1].conditions[0].result)
        self.assertEqual(True, record.candidates[0].conditions[0].result)
        self.assertEqual(1, len(record.candidates))
        json.dumps(machine.recorder.to_dict())

    def test_replay_reproduces_state_and_reports_first_different_choice(self):
        class Controller(ReplayModel):
            state = "idle"
            mode = "wait"

            def can_wait(self, request):
                return self.mode == request

        machine = ReplayMachine(
            model=Controller(),
            states=["idle", "waiting", "bypassed"],
            initial="idle",
            auto_transitions=False,
            transitions=[
                ["route", "idle", "waiting", "can_wait"],
                ["route", "idle", "bypassed"],
            ],
            observed_attributes=["mode"],
        )
        self.assertTrue(machine.model.route("wait"))
        recording = machine.recorder.to_dict()

        same_inputs = Controller.from_recording(recording)
        result = replay_with_recorded_inputs(recording, same_inputs)
        self.assertTrue(result.matched)
        self.assertEqual("waiting", same_inputs.state)
        self.assertIsNone(result.first_difference)

        changed_inputs = Controller.from_recording(recording)
        changed_inputs.mode = "bypass"
        result = replay_with_current_inputs(recording, changed_inputs)
        self.assertFalse(result.matched)
        self.assertEqual(0, result.first_difference.event_index)
        self.assertEqual(0, result.first_difference.candidate_index)
        self.assertEqual(True, result.first_difference.recorded_result)
        self.assertEqual(False, result.first_difference.current_result)
        self.assertEqual("idle", changed_inputs.state)

    def test_parent_fallback_replay_does_not_operate_device(self):
        class Device(ReplayModel):
            state = "operating_waiting"
            queued = True
            operation_count = 0

            def can_wait(self):
                return not self.queued

            def bypass(self):
                self.operation_count += 1

        machine = ReplayMachine(
            model=Device(),
            states=[
                "idle",
                {"name": "operating", "children": ["waiting", "ready"]},
                "bypassed",
            ],
            initial="operating_waiting",
            auto_transitions=False,
            transitions=[
                ["route", "operating_waiting", "operating_ready", "can_wait"],
                {"trigger": "route", "source": "operating", "dest": "bypassed", "after": "bypass"},
            ],
            observed_attributes=["queued", "operation_count"],
        )

        self.assertTrue(machine.model.route())
        self.assertEqual("bypassed", machine.model.state)
        self.assertEqual(1, machine.model.operation_count)

        replay_model = ReplayModel.from_recording(machine.recorder.to_dict())
        result = replay_with_recorded_inputs(machine.recorder.to_dict(), replay_model)

        self.assertTrue(result.matched)
        self.assertEqual("bypassed", replay_model.state)
        self.assertEqual(0, replay_model.operation_count)
        self.assertEqual(0, result.operation_count)
        self.assertEqual("operating", result.events[0].effective_transition.source)
