"""Specimen batch pipeline with reusable, record-bound stages on Huey."""

from .pipeline import (
    ACTION_COMPUTE,
    ACTION_REUSE,
    CRASH_EXIT_CODE,
    DeliveryReport,
    DeliveryRequest,
    MachineRestartedError,
    SpecimenPipeline,
    StageDecision,
    StageExecutionError,
    StageJob,
    build_input_detail,
    evaluate_stage_decision,
    run_delivery,
)
from .records import (
    STAGE_COLOR_INDEX,
    STAGE_LABELS_ZH,
    STAGE_ORDER,
    STAGE_SAMPLE_RECOGNIZE,
    STAGE_TRANSCODE,
    RunRecord,
    StageRecord,
    StageRecordStore,
)
from .stages import (
    ColorIndexConfig,
    SamplingConfig,
    TranscodeConfig,
    validate_stage_output,
    verify_manifest,
)

__version__ = "0.1.0"

__all__ = [
    "__version__",
    "ACTION_COMPUTE",
    "ACTION_REUSE",
    "CRASH_EXIT_CODE",
    "ColorIndexConfig",
    "DeliveryReport",
    "DeliveryRequest",
    "MachineRestartedError",
    "RunRecord",
    "SamplingConfig",
    "SpecimenPipeline",
    "STAGE_COLOR_INDEX",
    "STAGE_LABELS_ZH",
    "STAGE_ORDER",
    "STAGE_SAMPLE_RECOGNIZE",
    "STAGE_TRANSCODE",
    "StageDecision",
    "StageExecutionError",
    "StageJob",
    "StageRecord",
    "StageRecordStore",
    "TranscodeConfig",
    "build_input_detail",
    "evaluate_stage_decision",
    "run_delivery",
    "validate_stage_output",
    "verify_manifest",
]
