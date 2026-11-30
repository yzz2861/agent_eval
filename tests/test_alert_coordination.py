from datetime import datetime, timezone

from sigma.collection import SigmaCollection
from sigma.matching.coordination import AlertCoordinationSimulator
from sigma.matching.event import Event, EventLogSource

RULES_YAML = """
title: Register suspicious execution
name: register_execution
status: test
tags:
    - response.case
    - response.host-alpha
logsource:
    category: process_creation
    product: windows
detection:
    selection:
        CommandLine|contains: mimic
    condition: selection
---
title: Isolate suspicious execution
name: isolate_execution
status: test
tags:
    - response.case
    - response.host-alpha
logsource:
    category: process_creation
    product: windows
detection:
    selection:
        CommandLine|contains: mimic
    condition: selection
---
title: Separate host event
name: separate_host_event
status: test
tags:
    - response.host-beta
logsource:
    category: process_creation
    product: windows
detection:
    selection:
        CommandLine|contains: mimic
    condition: selection
"""


def _event(command_line: str) -> Event:
    return Event(
        timestamp=datetime(2026, 1, 1, tzinfo=timezone.utc),
        logsource=EventLogSource(category="process_creation", product="windows"),
        data={"CommandLine": command_line},
    )


def test_same_event_keeps_each_detection_evidence_and_separate_actions():
    collection = SigmaCollection.from_yaml(RULES_YAML)
    events = [_event("mimic.exe"), _event("C:\\tools\\mimic-demo.exe")]

    with AlertCoordinationSimulator(
        collection,
        mergeable_tags={"response.case", "response.host-alpha"},
        allowed_dispositions={"register", "isolate"},
        disposition_by_rule={
            "register_execution": "register",
            "isolate_execution": "isolate",
        },
    ) as simulator:
        result = simulator.simulate(events)

    assert len(result.alerts) == 2
    first_alert = result.alerts[0]
    assert first_alert.event_index == 0
    assert len(first_alert.evidence) == 2
    assert first_alert.shared_tags == frozenset({"response.case", "response.host-alpha"})
    assert first_alert.display_only is True
    assert "different dispositions require separate actions" in first_alert.display_only_reasons
    assert [action.disposition for action in first_alert.actions] == ["isolate", "register"]
    assert {evidence.rule_name for evidence in first_alert.actions[0].evidence} == {
        "isolate_execution"
    }
    assert {evidence.rule_name for evidence in first_alert.actions[1].evidence} == {
        "register_execution"
    }
    assert [evidence.condition for evidence in first_alert.evidence] == [
        ("selection",),
        ("selection",),
    ]
    assert all(
        evidence.event.data["CommandLine"] == "mimic.exe" for evidence in first_alert.evidence
    )


def test_same_disposition_can_be_executed_as_one_coordinated_action():
    collection = SigmaCollection.from_yaml(RULES_YAML)

    with AlertCoordinationSimulator(
        collection,
        mergeable_tags={"response.host-alpha"},
        allowed_dispositions={"register"},
        disposition_by_rule={
            "register_execution": "register",
            "isolate_execution": "register",
        },
    ) as simulator:
        result = simulator.simulate([_event("mimic.exe")])

    alert = result.alerts[0]
    assert alert.display_only is False
    assert alert.display_only_reasons == ()
    assert len(alert.actions) == 1
    assert alert.actions[0].disposition == "register"
    assert len(alert.actions[0].evidence) == 2


def test_unmergeable_tag_remains_independent_evidence():
    collection = SigmaCollection.from_yaml(RULES_YAML)

    with AlertCoordinationSimulator(
        collection,
        mergeable_tags={"response.host-alpha"},
        allowed_dispositions={"register", "isolate"},
        disposition_by_rule={
            "register_execution": "register",
            "isolate_execution": "isolate",
            "separate_host_event": "register",
        },
    ) as simulator:
        result = simulator.simulate([_event("mimic.exe")])

    assert len(result.alerts) == 1
    assert {evidence.rule_name for evidence in result.alerts[0].evidence} == {
        "register_execution",
        "isolate_execution",
    }
    assert len(result.uncoordinated_evidence) == 1
    assert result.uncoordinated_evidence[0].rule_name == "separate_host_event"
    assert result.evidence[-1].match.rule.name == "separate_host_event"


def test_different_mergeable_tags_without_shared_tag_do_not_form_group():
    rules_yaml = """
title: First tagged rule
name: first_tagged_rule
status: test
tags:
    - response.alpha
logsource:
    category: process_creation
    product: windows
detection:
    selection:
        CommandLine|contains: mimic
    condition: selection
---
title: Second tagged rule
name: second_tagged_rule
status: test
tags:
    - response.beta
logsource:
    category: process_creation
    product: windows
detection:
    selection:
        CommandLine|contains: mimic
    condition: selection
"""
    collection = SigmaCollection.from_yaml(rules_yaml)

    with AlertCoordinationSimulator(
        collection,
        mergeable_tags={"response.alpha", "response.beta"},
        allowed_dispositions={"register"},
        disposition_by_rule={
            "first_tagged_rule": "register",
            "second_tagged_rule": "register",
        },
    ) as simulator:
        result = simulator.simulate([_event("mimic.exe")])

    assert result.alerts == ()
    assert {evidence.rule_name for evidence in result.uncoordinated_evidence} == {
        "first_tagged_rule",
        "second_tagged_rule",
    }


def test_disposition_outside_allowed_scope_is_display_only():
    collection = SigmaCollection.from_yaml(RULES_YAML)

    with AlertCoordinationSimulator(
        collection,
        mergeable_tags={"response.host-alpha"},
        allowed_dispositions={"register"},
        disposition_by_rule={
            "register_execution": "register",
            "isolate_execution": "isolate",
        },
    ) as simulator:
        result = simulator.simulate([_event("mimic.exe")])

    alert = result.alerts[0]
    assert alert.display_only is True
    assert any(
        reason == "disposition outside allowed scope: isolate"
        for reason in alert.display_only_reasons
    )
    assert [action.disposition for action in alert.actions] == ["register"]
    assert {evidence.rule_name for evidence in alert.evidence} == {
        "register_execution",
        "isolate_execution",
    }


def test_rule_custom_disposition_keeps_single_detection_independent():
    rule_yaml = """
title: Custom disposition rule
name: custom_disposition_rule
status: test
disposition: register
tags:
    - response.case
logsource:
    category: process_creation
    product: windows
detection:
    selection:
        CommandLine|contains: mimic
    condition: selection
"""
    collection = SigmaCollection.from_yaml(rule_yaml)

    with AlertCoordinationSimulator(
        collection,
        mergeable_tags={"response.case"},
        allowed_dispositions={"register"},
    ) as simulator:
        result = simulator.simulate([_event("mimic.exe")])

    assert result.alerts == ()
    evidence = result.uncoordinated_evidence[0]
    assert evidence.disposition == "register"
    assert evidence.match.rule.custom_attributes["disposition"] == "register"
