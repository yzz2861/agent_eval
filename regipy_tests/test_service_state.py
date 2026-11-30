import datetime as dt

from regipy.plugins.system.service_state import ServiceStatePlugin
from regipy_tests.control_set_fixtures import FakeRegistryHive


def _service_report(registry_hive, investigation_time=None):
    plugin = ServiceStatePlugin(registry_hive, as_json=True)
    plugin.run(investigation_time=investigation_time)
    return plugin.entries


def test_missing_selector_uses_investigation_time_and_keeps_each_source():
    registry_hive = FakeRegistryHive(
        {
            "ControlSet001": {"Spooler": {"Start": 4}},
            "ControlSet002": {"Spooler": {"Start": 4}},
        },
        selector=None,
        timestamps={
            "ControlSet001": dt.datetime(2024, 1, 2, tzinfo=dt.timezone.utc),
            "ControlSet002": dt.datetime(2024, 1, 3, tzinfo=dt.timezone.utc),
        },
    )

    report = _service_report(registry_hive, investigation_time="2024-01-04T00:00:00Z")

    assert report["selector_present"] is False
    assert report["selector_missing"] is True
    assert report["selection"] == "inferred_from_investigation_time"
    assert report["selected_control_set"] == "ControlSet002"
    assert [(item["name"], item["source_control_set"]) for item in report["services"]] == [
        ("Spooler", "ControlSet001"),
        ("Spooler", "ControlSet002"),
    ]
    assert report["conclusion"] == "consistent"
    assert report["identical_control_sets"] is True


def test_selector_switches_to_trusted_default_when_current_is_missing():
    registry_hive = FakeRegistryHive(
        {
            "ControlSet001": {"Spooler": {"Start": 4}},
            "ControlSet002": {"Spooler": {"Start": 2}},
        },
        selector={"Current": 3, "Default": 2, "LastKnownGood": 1, "Failed": 0},
    )

    report = _service_report(registry_hive)

    assert report["selector_present"] is True
    assert report["selected_control_set"] == "ControlSet002"
    assert report["selection"] == "select_default"
    assert report["trusted"] is True
    assert report["trusted_switch"] is True
    assert report["fallback_control_sets"] == ["ControlSet001"]
    assert report["conclusion"] == "different"
    assert report["summary"]["conflicting_services"] == ["Spooler"]


def test_identical_control_sets_are_reported_consistent_not_deduplicated():
    registry_hive = FakeRegistryHive(
        {
            "ControlSet001": {"Spooler": {"Start": 4}, "Shared": {"Start": 2}},
            "ControlSet002": {"Spooler": {"Start": 4}, "Shared": {"Start": 2}},
        },
        selector={"Current": 1, "Default": 1, "LastKnownGood": 2},
    )

    report = _service_report(registry_hive)

    assert report["summary"]["conclusion"] == "consistent"
    assert report["summary"]["identical_control_sets"] is True
    assert len(report["services"]) == 4
    assert {item["conclusion"] for item in report["comparisons"]} == {"consistent"}
