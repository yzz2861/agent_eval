from typing import Any, Dict, List, Optional

from ..extensions.nesting import HierarchicalMachine

JsonValue = Any
InputSummary = Dict[str, Any]
RecordingDict = Dict[str, Any]

class DictRecord:
    def to_dict(self) -> RecordingDict: ...

class ConditionRecord(DictRecord):
    index: int
    name: str
    func: str
    target: bool
    value: JsonValue
    result: bool
    input: InputSummary

class CandidateRecord(DictRecord):
    index: int
    source: str
    dest: Optional[str]
    conditions: List[ConditionRecord]
    passed: bool

class TransitionRecord(DictRecord):
    index: int
    source: str
    dest: Optional[str]

class EventRecord(DictRecord):
    trigger: str
    source: str
    input: InputSummary
    candidates: List[CandidateRecord]
    effective_transition: Optional[TransitionRecord]
    result: bool
    dest: Optional[str]

class Recorder:
    model_attribute: str
    observed_attributes: List[str]
    operation_attributes: List[str]
    events: List[EventRecord]
    def __init__(self, observed_attributes: Optional[List[str]] = ...,
                 operation_attributes: Optional[List[str]] = ...) -> None: ...
    def to_dict(self) -> RecordingDict: ...

class ReplayMachine(HierarchicalMachine):
    recorder: Recorder
    def __init__(self, model: Any = ..., states: Any = ..., initial: Any = ...,
                 transitions: Any = ..., observed_attributes: Optional[List[str]] = ...,
                 operation_attributes: Optional[List[str]] = ...,
                 **kwargs: Any) -> None: ...

class ReplayModel:
    replay_inputs: List[InputSummary]
    def __init__(self, state: Optional[str] = ..., model_attribute: str = ...,
                 **attributes: Any) -> None: ...
    @classmethod
    def from_recording(cls, recording: RecordingDict) -> "ReplayModel": ...

class ReplayDifference:
    event_index: int
    candidate_index: int
    condition_index: int
    recorded_result: bool
    current_result: bool
    def __init__(self, event_index: int, candidate_index: int, condition_index: int,
                 recorded_result: bool, current_result: bool) -> None: ...
    def to_dict(self) -> RecordingDict: ...

class ReplayResult:
    events: List[EventRecord]
    first_difference: Optional[ReplayDifference]
    matched: bool
    operation_count: int

def replay_recording(recording: Any, model: Optional[ReplayModel] = ...) -> ReplayResult: ...
def replay_recording_with_current_inputs(recording: Any, model: ReplayModel) -> ReplayResult: ...
replay_with_recorded_inputs = replay_recording
replay_with_current_inputs = replay_recording_with_current_inputs
