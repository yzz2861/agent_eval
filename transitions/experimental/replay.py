from copy import copy

from six import string_types

from ..core import Condition, Transition
from ..extensions.nesting import HierarchicalMachine, NestedEvent, NestedTransition, resolve_order


def _safe_value(value):
    if isinstance(value, (string_types, bool, int, float)) or value is None:
        return value
    if isinstance(value, (list, tuple)):
        return [_safe_value(item) for item in value]
    if isinstance(value, dict):
        return {str(key): _safe_value(item) for key, item in value.items()}
    return repr(value)


class DictRecord(object):

    def to_dict(self):
        result = {}
        for name, value in self.__dict__.items():
            if isinstance(value, DictRecord):
                result[name] = value.to_dict()
            elif isinstance(value, list):
                result[name] = [item.to_dict() if isinstance(item, DictRecord) else item for item in value]
            else:
                result[name] = value
        return result


class ConditionRecord(DictRecord):

    def __init__(self, index, name, func, target, value, result, event_input):
        self.index = index
        self.name = name
        self.func = func
        self.target = target
        self.value = value
        self.result = result
        self.input = event_input


class CandidateRecord(DictRecord):

    def __init__(self, index, source, dest):
        self.index = index
        self.source = source
        self.dest = dest
        self.conditions = []
        self.passed = False


class TransitionRecord(DictRecord):

    def __init__(self, index, source, dest):
        self.index = index
        self.source = source
        self.dest = dest


class EventRecord(DictRecord):

    def __init__(self, trigger, source, event_input):
        self.trigger = trigger
        self.source = source
        self.input = event_input
        self.candidates = []
        self.effective_transition = None
        self.result = False
        self.dest = None


class RecordingCondition(Condition):

    def __init__(self, func, target=True, index=0, name=None):
        super(RecordingCondition, self).__init__(func, target)
        self.index = index
        self.name = name or self._default_name(func)

    @staticmethod
    def _default_name(func):
        if isinstance(func, string_types):
            return func
        return getattr(func, "__name__", repr(func))

    def check(self, event_data):
        recorder = event_data.machine.recorder
        predicate = event_data.machine.resolve_callable(self.func, event_data)
        if event_data.machine.send_event:
            value = predicate(event_data)
        else:
            value = predicate(*event_data.args, **event_data.kwargs)
        result = value == self.target
        recorder.record_condition(self, value, result, event_data)
        return result


class RecordingTransition(Transition):
    condition_cls = RecordingCondition

    def __init__(self, source, dest, conditions=None, unless=None, before=None, after=None, prepare=None,
                 candidate_index=0):
        super(RecordingTransition, self).__init__(source, dest, conditions, unless, before, after, prepare)
        self.candidate_index = candidate_index
        for index, condition in enumerate(self.conditions):
            condition.index = index
            condition.name = condition._default_name(condition.func)

    def _eval_conditions(self, event_data):
        event_data.machine.recorder.begin_candidate(self, event_data)
        result = True
        for condition in self.conditions:
            if not condition.check(event_data):
                result = False
                break
        if result:
            event_data.machine.recorder.mark_effective(self)
        return result


class NestedRecordingTransition(NestedTransition, RecordingTransition):
    pass


class NestedRecordingEvent(NestedEvent):
    def _process(self, event_data):
        for transition in self.transitions[event_data.source_name]:
            event_data.transition = transition
            event_data.result = transition.execute(event_data)
            if event_data.result:
                break

    def trigger_nested(self, event_data):
        machine = event_data.machine
        model = event_data.model
        state_tree = machine.build_state_tree(getattr(model, machine.model_attribute),
                                              machine.state_cls.separator)
        state_tree = _reduce_tree(state_tree, machine.get_global_name(join=False))
        ordered_states = resolve_order(state_tree)
        done = set()
        event_data.event = self
        for state_path in ordered_states:
            state_name = machine.state_cls.separator.join(state_path)
            if state_name not in done and state_name in self.transitions:
                event_data.state = machine.get_state(state_name)
                event_data.source_name = state_name
                event_data.source_path = copy(state_path)
                self._process(event_data)
                if event_data.result:
                    elements = list(state_path)
                    while elements:
                        done.add(machine.state_cls.separator.join(elements))
                        elements.pop()
        return event_data.result


def _reduce_tree(tree, path):
    current = tree
    for element in path:
        current = current[element]
    return current


def _get_model_state(model, model_attribute):
    return getattr(model, model_attribute)


def _set_model_state(model, model_attribute, state):
    setattr(model, model_attribute, state)


class Recorder(object):

    def __init__(self, observed_attributes=None, operation_attributes=None):
        self.observed_attributes = list(observed_attributes or [])
        self.operation_attributes = list(operation_attributes or ["operation_count"])
        self.send_event = False
        self.model_attribute = "state"
        self.events = []
        self._event = None
        self._candidate = None
        self._candidate_index = 0
        self.model = None

    def begin_event(self, trigger, model, args, kwargs, machine):
        self.model = model
        state = _get_model_state(model, machine.model_attribute)
        self._candidate_index = 0
        event_input = self._input_summary(model, args, kwargs, machine)
        event_input["_recording"] = {"send_event": machine.send_event}
        self._event = EventRecord(trigger, _safe_value(state), event_input)
        self.events.append(self._event)

    def begin_candidate(self, transition, event_data):
        transition.candidate_index = self._candidate_index
        self._candidate = CandidateRecord(self._candidate_index, transition.source, transition.dest)
        self._candidate_index += 1
        self._event.candidates.append(self._candidate)

    def mark_effective(self, transition):
        self._event.effective_transition = TransitionRecord(transition.candidate_index,
                                                             transition.source, transition.dest)

    def record_condition(self, condition, value, result, event_data):
        self._candidate.conditions.append(ConditionRecord(
            condition.index, condition.name, condition._default_name(condition.func), condition.target,
            _safe_value(value), result, self._event.input))

    def end_event(self, result):
        if self._event is None:
            return
        for candidate in self._event.candidates:
            candidate.passed = all(condition.result for condition in candidate.conditions)
        self._event.result = result
        if self.model is not None:
            self._event.dest = _safe_value(_get_model_state(self.model, self.model_attribute))
        self._event = None
        self._candidate = None
        self.model = None

    def _input_summary(self, model, args, kwargs, machine):
        attributes = self.observed_attributes or self._default_attributes(model, machine)
        return {
            "args": _safe_value(list(args)),
            "kwargs": _safe_value(dict(kwargs)),
            "attributes": {
                name: _safe_value(getattr(model, name, None)) for name in attributes
            },
        }

    @staticmethod
    def _default_attributes(model, machine):
        names = []
        for name in dir(model):
            if name.startswith("_") or name in (machine.model_attribute, "state") \
                    or callable(getattr(model, name, None)):
                continue
            names.append(name)
        return names

    def to_dict(self):
        return {
            "model_attribute": self.model_attribute,
            "send_event": self.send_event,
            "observed_attributes": list(self.observed_attributes),
            "operation_attributes": list(self.operation_attributes),
            "events": [event.to_dict() for event in self.events],
        }


class ReplayMachine(HierarchicalMachine):
    transition_cls = NestedRecordingTransition
    event_cls = NestedRecordingEvent

    def __init__(self, model=HierarchicalMachine.self_literal, states=None, initial="initial", transitions=None,
                 observed_attributes=None, operation_attributes=None, **kwargs):
        self.recorder = Recorder(observed_attributes, operation_attributes)
        super(ReplayMachine, self).__init__(model=model, states=states, initial=initial,
                                            transitions=transitions, **kwargs)
        self.recorder.send_event = self.send_event
        self.recorder.model_attribute = self.model_attribute

    def _create_transition(self, *args, **kwargs):
        transition = super(ReplayMachine, self)._create_transition(*args, **kwargs)
        transition.candidate_index = self._next_candidate_index()
        return transition

    def _next_candidate_index(self):
        return sum(len(event.transitions) for event in self.events.values())

    def trigger_event(self, model, trigger, *args, **kwargs):
        if trigger not in self.events:
            raise AttributeError("Do not know event named '%s'." % trigger)
        self.recorder.begin_event(trigger, model, args, kwargs, self)
        try:
            result = super(ReplayMachine, self).trigger_event(model, trigger, *args, **kwargs)
            self.recorder.events[-1].result = result
            return result
        finally:
            self.recorder.end_event(self.recorder.events[-1].result)


class ReplayModel(object):

    def __init__(self, state=None, model_attribute="state", **attributes):
        setattr(self, model_attribute, state)
        for name, value in attributes.items():
            setattr(self, name, value)

    @classmethod
    def from_recording(cls, recording):
        if not recording["events"]:
            return cls()
        first = recording["events"][0]
        model = cls()
        model_attribute = recording.get("model_attribute", "state")
        _set_model_state(model, model_attribute, first["source"])
        for name in recording.get("operation_attributes") or ["operation_count"]:
            setattr(model, name, 0)
        _restore_input(model, first["input"], recording)
        model.replay_inputs = [dict(event["input"]) for event in recording["events"]]
        return model


class ReplayDifference(object):

    def __init__(self, event_index, candidate_index, condition_index, recorded_result, current_result):
        self.event_index = event_index
        self.candidate_index = candidate_index
        self.condition_index = condition_index
        self.recorded_result = recorded_result
        self.current_result = current_result

    def to_dict(self):
        return self.__dict__.copy()


class ReplayResult(object):

    def __init__(self, events, first_difference=None, operation_count=0):
        self.events = events
        self.first_difference = first_difference
        self.matched = first_difference is None
        self.operation_count = operation_count


def replay_recording(recording, model=None):
    recorder = _as_recorder(recording)
    recording = _as_recording_dict(recording)
    model = model or ReplayModel.from_recording(recording)
    model_attribute = recording.get("model_attribute", "state")
    operation_count = _operation_count(model, recording)
    for event in recording["events"]:
        _set_model_state(model, model_attribute, event["source"])
        _restore_input(model, event["input"], recording)
        effective = event["effective_transition"]
        if effective is not None and effective["dest"] is not None:
            _set_model_state(model, model_attribute, effective["dest"])
        else:
            _set_model_state(model, model_attribute, event["source"])
    return ReplayResult(recorder.events, None,
                        _operation_count(model, recording) - operation_count)


def replay_recording_with_current_inputs(recording, model):
    recorder = _as_recorder(recording)
    recording = _as_recording_dict(recording)
    model_attribute = recording.get("model_attribute", "state")
    first_difference = None
    operation_count = _operation_count(model, recording)
    for event_index, event in enumerate(recording["events"]):
        _set_model_state(model, model_attribute, event["source"])
        selected = None
        for candidate in event["candidates"]:
            candidate_passed = True
            for condition in candidate["conditions"]:
                current = _evaluate_condition(model, condition, event["input"])
                if current != condition["result"] and first_difference is None:
                    first_difference = ReplayDifference(
                        event_index, candidate["index"], condition["index"],
                        condition["result"], current)
                if not current:
                    candidate_passed = False
                    break
            if candidate_passed != candidate["passed"] and first_difference is None:
                condition_index = candidate["conditions"][0]["index"] if candidate["conditions"] else -1
                first_difference = ReplayDifference(
                    event_index, candidate["index"], condition_index,
                    candidate["passed"], candidate_passed)
            if candidate_passed:
                selected = candidate
                break
        if selected is None:
            _set_model_state(model, model_attribute, event["source"])
        elif selected["dest"] is not None:
            _set_model_state(model, model_attribute, selected["dest"])
        else:
            _set_model_state(model, model_attribute, selected["source"])
        if first_difference is not None:
            break
    return ReplayResult(recorder.events, first_difference,
                        _operation_count(model, recording) - operation_count)


replay_with_recorded_inputs = replay_recording
replay_with_current_inputs = replay_recording_with_current_inputs


def _as_recording_dict(recording):
    if hasattr(recording, "to_dict"):
        return recording.to_dict()
    return recording


def _as_recorder(recording):
    if hasattr(recording, "events"):
        return recording
    restored = Recorder(recording.get("observed_attributes"), recording.get("operation_attributes"))
    restored.model_attribute = recording.get("model_attribute", "state")
    restored.send_event = recording.get("send_event", False)
    for event in recording["events"]:
        event_record = EventRecord(event["trigger"], event["source"], event["input"])
        event_record.result = event["result"]
        event_record.dest = event["dest"]
        effective = event["effective_transition"]
        if effective is not None:
            event_record.effective_transition = TransitionRecord(effective["index"], effective["source"],
                                                                  effective["dest"])
        for candidate in event["candidates"]:
            candidate_record = CandidateRecord(candidate["index"], candidate["source"], candidate["dest"])
            candidate_record.passed = candidate["passed"]
            for condition in candidate["conditions"]:
                candidate_record.conditions.append(ConditionRecord(
                    condition["index"], condition["name"], condition["func"], condition["target"],
                    condition["value"], condition["result"], condition["input"]))
            event_record.candidates.append(candidate_record)
        restored.events.append(event_record)
    return restored


def _restore_input(model, event_input, recording):
    ignored = set(recording.get("operation_attributes", ["operation_count"]))
    for name, value in event_input.get("attributes", {}).items():
        if name in ignored:
            continue
        setattr(model, name, value)


def _operation_count(model, recording):
    names = recording.get("operation_attributes", ["operation_count"]) or ["operation_count"]
    return sum(getattr(model, name, 0) for name in names)


def _evaluate_condition(model, condition, event_input):
    recording = event_input.get("_recording", {})
    func = getattr(model, condition["name"], None)
    if func is None:
        return condition["result"]
    if not callable(func):
        value = func
    elif recording.get("send_event", False):
        value = func(_RecordedEventData(model, event_input))
    else:
        value = func(*event_input["args"], **event_input["kwargs"])
    return value == condition["target"]


class _RecordedEventData(object):

    def __init__(self, model, event_input):
        self.model = model
        self.args = event_input["args"]
        self.kwargs = event_input["kwargs"]
