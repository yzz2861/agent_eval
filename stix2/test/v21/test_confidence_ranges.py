import pytest

from stix2 import Environment
from stix2.confidence.ranges import (
    ConfidenceRange, ConfidenceRangeMapping, common_confidence_range,
    reconcile_confidence_levels,
)


def test_confidence_level_conversion_preserves_provenance():
    mapping = ConfidenceRangeMapping(
        team="legacy",
        version="2026.1",
        ranges={
            "High": (70, 89, "legacy-handbook#confidence"),
            "Medium": {
                "minimum": 40,
                "maximum": 69,
                "source": "legacy-handbook#confidence",
            },
        },
    )

    assert mapping.convert("High") == ConfidenceRange(
        "High", 70, 89, "legacy-handbook#confidence", "2026.1",
    )


def test_unknown_confidence_level_is_preserved_without_range():
    mapping = ConfidenceRangeMapping(
        team="partner", version="2", ranges={"High": (80, 95, "partner-spec#high")},
    )

    assert mapping.convert("Very High") == ConfidenceRange(
        "Very High", None, None, None, "2",
    )


def test_team_and_version_select_distinct_mappings():
    environment = Environment(confidence_range_mappings=[
        ConfidenceRangeMapping("team-a", "1", {"High": (70, 89, "a-v1")}),
        ConfidenceRangeMapping("team-a", "2", {"High": (75, 94, "a-v2")}),
        ConfidenceRangeMapping("team-b", "1", {"Likely": (65, 90, "b-v1")}),
    ])

    assert environment.convert_confidence_level("High", "team-a", "1").minimum == 70
    assert environment.convert_confidence_level("High", "team-a", "2").maximum == 94
    result = environment.convert_confidence_level("Likely", "team-b", "1")
    assert result.source == "b-v1"


def test_common_confidence_range_uses_intersection():
    environment = Environment(confidence_range_mappings=[
        ConfidenceRangeMapping("legacy", "1", {"High": (70, 95, "legacy#high")}),
        ConfidenceRangeMapping("partner", "3", {"Likely": (60, 85, "partner#likely")}),
    ])

    result = environment.common_confidence_range(
        "High", "legacy", "1", "Likely", "partner", "3",
    )

    assert result == ConfidenceRange(
        None, 70, 85, ["legacy#high", "partner#likely"], ["1", "3"],
    )


def test_common_range_preserves_unknown_level():
    mapping = ConfidenceRangeMapping("team", "1", {"High": (70, 90)})

    assert common_confidence_range(
        mapping.convert("Unknown"), mapping.convert("High"),
    ) == ConfidenceRange("Unknown", None, None, None, "1")


@pytest.mark.parametrize("minimum,maximum", [(-1, 50), (50, 101), (80, 70)])
def test_invalid_confidence_range(minimum, maximum):
    with pytest.raises(ValueError):
        ConfidenceRangeMapping("team", "1", {"High": (minimum, maximum)})


def test_invalid_dictionary_confidence_range():
    with pytest.raises(ValueError):
        ConfidenceRangeMapping(
            "team", "1", {"High": {"minimum": None, "maximum": 50}},
        )


def test_invalid_tuple_confidence_range():
    with pytest.raises(ValueError):
        common_confidence_range(
            ("High", 101, 110, None, None),
            ConfidenceRange("Low", 0, 30, None, None),
        )


def test_non_overlapping_confidence_ranges_fail():
    with pytest.raises(ValueError):
        common_confidence_range(
            ConfidenceRange("High", 80, 95, None, None),
            ConfidenceRange("Low", 0, 30, None, None),
        )


def test_numeric_confidence_is_treated_as_point_range():
    result = common_confidence_range(
        85,
        ConfidenceRange("Likely", 70, 95, "partner#likely", "3"),
    )

    assert result == ConfidenceRange(
        None, 85, 85, ["partner#likely"], ["3"],
    )


def test_tuple_confidence_range_preserves_provenance():
    result = common_confidence_range(
        ("High", 70, 90, "legacy#high", "1"),
        ("Likely", 80, 95, "partner#likely", "3"),
    )

    assert result == ConfidenceRange(
        None, 80, 90, ["legacy#high", "partner#likely"], ["1", "3"],
    )


def test_common_confidence_range_deduplicates_provenance():
    result = common_confidence_range(
        ConfidenceRange("High", 70, 90, "same-source", "1"),
        ConfidenceRange("Likely", 80, 95, "same-source", "1"),
    )

    assert result.source == ["same-source"]
    assert result.version == ["1"]


def test_reconcile_confidence_levels_without_environment():
    legacy_mapping = ConfidenceRangeMapping(
        "legacy", "1", {"High": (70, 95, "legacy#high")},
    )
    partner_mapping = ConfidenceRangeMapping(
        "partner", "3", {"Likely": (60, 85, "partner#likely")},
    )

    result = reconcile_confidence_levels(
        "High", legacy_mapping, "Likely", partner_mapping,
    )

    assert result.minimum == 70
    assert result.maximum == 85
    assert result.source == ["legacy#high", "partner#likely"]


def test_missing_environment_mapping_fails():
    with pytest.raises(KeyError):
        Environment().get_confidence_range_mapping("team", "1")


def test_environment_conversion_preserves_unknown_mapping_level():
    result = Environment().convert_confidence_level("High", "team", "1")
    assert result == ConfidenceRange("High", None, None, None, "1")


def test_environment_common_range_preserves_unknown_mapping():
    environment = Environment(confidence_range_mappings=[
        ConfidenceRangeMapping("known", "1", {"High": (70, 95, "known#high")}),
    ])

    result = environment.common_confidence_range(
        "Custom", "unknown", "9", "High", "known", "1",
    )

    assert result == ConfidenceRange("Custom", None, None, None, "9")
