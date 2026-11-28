from __future__ import annotations

import json
from typing import TYPE_CHECKING

from defusedxml import ElementTree as ET

from dissect.eventlog import Evt, Evtx
from dissect.eventlog.provenance import (
    DiagnosticReference,
    DisclosureRule,
    FieldKind,
    OfflineExport,
    ProvenanceEvent,
    corroborate,
)
from dissect.eventlog.utils import KeyValueCollection
from dissect.eventlog.wevtutil import WevtutilWrapper

if TYPE_CHECKING:
    from collections.abc import Callable
    from pathlib import Path


XML_EVENT = """<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
  <System>
    <Provider Name="ProviderX" Guid="{00000000-0000-0000-0000-000000000001}"/>
    <EventID Qualifiers="0">1</EventID>
    <Computer>HOST</Computer>
  </System>
  <EventData>
    <Data Name="Foo">bar</Data>
    <Data Name="Foo">baz</Data>
    <Data Name="EventID">999</Data>
  </EventData>
</Event>"""


def test_evtx_field_provenance(get_absolute_path: Callable[[str], Path]) -> None:
    with get_absolute_path("_data/TestLogX.evtx").open("rb") as fh:
        record = next(iter(Evtx(fh)))

    event_id = record.field_dependencies["EventID"]
    assert not event_id.derived
    assert {FieldKind.HEADER, FieldKind.TEMPLATE, FieldKind.SUBSTITUTION} <= set(event_id.kinds)

    provider = record.field_dependencies["Provider_Name"]
    assert provider.synthetic
    assert FieldKind.TEMPLATE in provider.kinds
    assert FieldKind.HEADER in provider.kinds

    data = record.field_dependencies["Data"]
    assert data.derived
    assert {FieldKind.TEMPLATE, FieldKind.SUBSTITUTION, FieldKind.DERIVED} <= set(data.kinds)

    evidence = record.evidence_for("EventID")
    assert evidence.selected is not None
    assert evidence.selected.value == 1
    assert evidence.corroborated


def test_xml_export_duplicate_and_conflict() -> None:
    export = OfflineExport.from_xml(XML_EVENT)
    assert len(export) == 1
    event = export[0]

    assert event.values["Foo"] == "bar"
    assert event.values["Foo_1"] == "baz"
    assert event.values["EventID"] == "1"
    assert event.values["EventID_1"] == "999"

    foo = event.evidence_for("Foo")
    assert foo.conflicts
    assert foo.selected is None
    assert {item.value for item in foo.usable} == {"bar", "baz"}
    assert {source.value for source in foo.conflicting_sources} == {"bar", "baz"}

    event_id = event.evidence_for("EventID")
    assert event_id.conflicts
    assert {source.value for source in event_id.conflicting_sources} == {"1", "999"}


def test_disclosure_includes_derived_dependencies() -> None:
    event = OfflineExport.from_xml(XML_EVENT)[0]

    default = event.disclose()
    assert set(default.visible) == {"Provider_Name", "EventID", "Computer"}

    derived = event.disclose(DisclosureRule.only("Foo_1"))
    assert set(derived.visible) == {"Foo", "Foo_1"}
    assert derived.dependencies["Foo_1"] == ("Foo",)

    denied = event.disclose(DisclosureRule.only("Foo_1", include_derived=False))
    assert "Foo_1" not in denied.visible
    assert denied.denied["Foo_1"] == "derived_not_allowed"

    exceeds = event.disclose(DisclosureRule.only("Foo_1", "EventID", "Computer"))
    assert "Foo_1" not in exceeds.visible
    assert exceeds.denied["Foo_1"] == "exceeds_max_fields"


def test_diagnostic_reference_proof() -> None:
    event = OfflineExport.from_xml(XML_EVENT)[0]

    proof = event.prove(DiagnosticReference("EventID", "1", statement="Event ID one"))
    assert proof.proven
    assert proof.disclosed
    assert proof.public_value == "1"

    conflict = event.prove(DiagnosticReference("Foo", "bar"))
    assert conflict.proven
    assert conflict.conflicted
    assert "conflicting_sources" in conflict.reasons

    hidden = event.prove(DiagnosticReference("Foo_1", "baz"), DisclosureRule.only("EventID"))
    assert hidden.public_value is None
    assert "not_disclosed" in hidden.reasons


def test_reviewer_view_redacts_conflicting_hidden_values() -> None:
    event = OfflineExport.from_xml(XML_EVENT)[0]
    proof = event.prove(DiagnosticReference("EventID", "1"))

    reviewer = json.dumps(proof.to_dict(), default=str)
    assert "999" not in reviewer

    analyst = json.dumps(proof.to_dict(include_hidden=True), default=str)
    assert "999" in analyst


def test_xml_fullmap_does_not_duplicate_nested_fields() -> None:
    element = ET.fromstring(XML_EVENT)
    collection = KeyValueCollection()
    WevtutilWrapper("export.xml").fullmap(element, [], collection)

    assert list(collection) == [
        "Provider_Name",
        "Provider_Guid",
        "EventID",
        "EventID_Qualifiers",
        "Computer",
        "Foo",
        "Foo_1",
        "EventID_1",
    ]
    assert collection.field_dependencies["EventID"].logical_name == "EventID"


def test_legacy_evt_field_provenance(get_absolute_path: Callable[[str], Path]) -> None:
    with get_absolute_path("_data/TestLog.evt").open("rb") as fh:
        record = next(iter(Evt(fh)))

    dependencies = record.field_dependencies
    assert FieldKind.HEADER in dependencies["EventID"].kinds
    assert dependencies["EventCode"].derived
    assert dependencies["EventCode"].depends_on == ["EventID"]
    assert dependencies["Strings"].derived
    assert dependencies["Strings"].evidence_sets()[0].kinds == (FieldKind.SUBSTITUTION,)

    event = ProvenanceEvent(dependencies, values=record._asdict(), source_format="evt")
    assert event.evidence_for("EventCode").selected.value == 1


def test_cross_format_corroboration(get_absolute_path: Callable[[str], Path]) -> None:
    with get_absolute_path("_data/TestLogX.evtx").open("rb") as fh:
        evtx_event = next(Evtx(fh).provenance())

    record = evtx_event
    xml = f"""<Event>
      <System>
        <Provider Name="{record["Provider_Name"]}"/>
        <EventID Qualifiers="0">{record["EventID"]}</EventID>
        <Computer>{record["Computer"]}</Computer>
      </System>
    </Event>"""
    xml_event = OfflineExport.from_xml(xml)[0]

    resolution = corroborate(evtx_event, xml_event, field_name="EventID")
    assert resolution.selected is not None
    assert resolution.selected.value == 1
    assert not resolution.conflicts
    assert len([item for item in resolution.usable if item.has_value]) >= 2
