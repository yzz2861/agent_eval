from __future__ import annotations

from datetime import datetime, timezone
from io import BytesIO
from uuid import UUID

import pytest

import dissect.etl.etl as etl_module
from dissect.etl.c_etl import c_etl
from dissect.etl.etl import ETL, Buffer
from dissect.etl.field_history import EventSample, FieldHistory, ValidityWindow, samples_from_etl, statistics_to_csv

from .testutils import FIRST_BUFFER

PROVIDER_GUID = UUID("11111111-1111-1111-1111-111111111111")


def ts(year: int, month: int, day: int) -> datetime:
    return datetime(year, month, day, tzinfo=timezone.utc)


OLD_XML = f"""\
<instrumentationManifest xmlns="http://schemas.microsoft.com/win/2004/08/events">
  <instrumentation>
    <events>
      <provider name="Contoso-Test" guid="{{{PROVIDER_GUID}}}" symbol="CONTOSO_TEST">
        <events>
          <event value="100" version="0" symbol="ChangedEvent" template="old_tpl"/>
        </events>
        <templates>
          <template tid="old_tpl">
            <field name="Item" inType="win:UInt32"/>
            <field name="Payload" inType="win:UInt32"/>
            <field name="State" inType="win:UInt16"/>
          </template>
        </templates>
      </provider>
    </events>
  </instrumentation>
</instrumentationManifest>
"""

NEW_XML = f"""\
<instrumentationManifest xmlns="http://schemas.microsoft.com/win/2004/08/events">
  <instrumentation>
    <events>
      <provider name="Contoso-Test" guid="{{{PROVIDER_GUID}}}" symbol="CONTOSO_TEST">
        <events>
          <event value="100" version="1" symbol="ChangedEvent" template="new_tpl"/>
        </events>
        <templates>
          <template tid="new_tpl">
            <field name="Item" inType="win:UInt32"/>
            <field name="Payload" inType="win:UnicodeString"/>
            <field name="State" inType="win:UInt32"/>
          </template>
        </templates>
      </provider>
    </events>
  </instrumentation>
</instrumentationManifest>
"""


@pytest.fixture
def history() -> FieldHistory:
    history = FieldHistory()
    history.register_manifest(OLD_XML, valid_from=ts(2020, 1, 1), valid_to=ts(2022, 6, 30))
    history.register_manifest(NEW_XML, valid_from=ts(2022, 1, 1), valid_to=ts(2024, 12, 31))
    return history


def test_query_binds_provider_version_and_template(history: FieldHistory) -> None:
    occurrences = history.query("Payload", provider=PROVIDER_GUID, event_id=100)

    assert [item.binding.event_version for item in occurrences] == [0, 1]
    assert [item.binding.template_id for item in occurrences] == ["old_tpl", "new_tpl"]
    assert [item.field.in_type for item in occurrences] == ["win:UInt32", "win:UnicodeString"]
    assert [item.field.offset for item in occurrences] == [4, 4]
    assert len({item.binding.fingerprint for item in occurrences}) == 2


def test_overlapping_windows_return_both_templates(history: FieldHistory) -> None:
    at_overlap = history.query("Payload", at=ts(2022, 3, 1))
    at_old = history.query("Payload", at=ts(2020, 6, 1))
    at_new = history.query("Payload", at=ts(2024, 6, 1))

    assert [item.binding.event_version for item in at_overlap] == [0, 1]
    assert [item.binding.event_version for item in at_old] == [0]
    assert [item.binding.event_version for item in at_new] == [1]
    assert ValidityWindow(ts(2020, 1, 1), ts(2022, 6, 30)).overlaps(ValidityWindow(ts(2022, 1, 1), ts(2024, 12, 31)))


def test_verify_template_mapping(history: FieldHistory) -> None:
    bindings = history.bindings

    assert all(history.verify(binding) for binding in bindings)
    assert not history.verify(bindings[0], "0" * 64)

    tampered = OLD_XML.replace('name="State" inType="win:UInt16"', 'name="State" inType="win:UInt64"')
    results = history.verify_source([bindings[0]], tampered)

    assert [result.verified for result in results] == [False]
    assert "fingerprint" in results[0].reason


def test_verify_source_does_not_mutate_history(history: FieldHistory) -> None:
    before = len(history)

    results = history.verify_source([history.bindings[0]], OLD_XML)

    assert results[0].verified
    assert len(history) == before


def test_statistics_keep_same_named_fields_in_separate_columns(history: FieldHistory) -> None:
    old_sample = EventSample(
        provider_guid=PROVIDER_GUID,
        event_id=100,
        event_version=0,
        offset=0x120,
        timestamp=ts(2021, 6, 1),
        payload=b"\x00" * 10,
        label="old",
    )
    new_sample = EventSample(
        provider_guid=PROVIDER_GUID,
        event_id=100,
        event_version=1,
        offset=0x2A0,
        timestamp=ts(2023, 6, 1),
        payload=b"\x00" * 16,
        label="new",
    )

    statistics = history.statistics([old_sample, new_sample], field_name="Payload")

    assert len(statistics) == 2
    assert [item.count for item in statistics] == [1, 1]
    assert [item.event_offsets for item in statistics] == [(0x120,), (0x2A0,)]
    assert statistics[0].column_key != statistics[1].column_key


def test_compare_two_samples_for_same_event(history: FieldHistory) -> None:
    old_sample = EventSample(PROVIDER_GUID, 100, 0, 0x120, ts(2021, 6, 1), b"\x00" * 10)
    new_sample = EventSample(PROVIDER_GUID, 100, 1, 0x2A0, ts(2023, 6, 1), b"\x00" * 16)

    comparisons = history.compare_samples([old_sample], [new_sample])
    payload_rows = [item for item in comparisons if item.occurrence.field.name == "Payload"]

    assert len(payload_rows) == 2
    assert [(row.left_count, row.right_count) for row in payload_rows] == [(1, 0), (0, 1)]
    assert [row.left_event_offsets for row in payload_rows] == [(0x120,), ()]
    assert [row.right_event_offsets for row in payload_rows] == [(), (0x2A0,)]


def test_overlapping_same_version_keeps_both_columns() -> None:
    history = FieldHistory()
    overlap_old = OLD_XML.replace('version="0"', 'version="0"')
    overlap_new = NEW_XML.replace('version="1" symbol="ChangedEvent"', 'version="0" symbol="ChangedEvent"')
    history.register_manifest(overlap_old, valid_from=ts(2020, 1, 1), valid_to=ts(2023, 12, 31))
    history.register_manifest(overlap_new, valid_from=ts(2022, 1, 1), valid_to=ts(2024, 12, 31))
    sample = EventSample(PROVIDER_GUID, 100, 0, 0x300, ts(2023, 6, 1), label="overlap")

    statistics = history.statistics([sample], field_name="Payload", verify_payload=False)

    assert len(statistics) == 2
    assert {item.occurrence.binding.template_id for item in statistics} == {"old_tpl", "new_tpl"}


def test_csv_output_contains_offsets(history: FieldHistory) -> None:
    sample = EventSample(PROVIDER_GUID, 100, 0, 0x120, ts(2021, 6, 1), b"\x00" * 10)
    csv_text = statistics_to_csv(history.statistics([sample], field_name="Payload"))

    assert "event_offsets" in csv_text
    assert "288" in csv_text


def test_buffer_records_expose_absolute_offsets(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(etl_module, "c_etl", c_etl)

    class FakeETL:
        fh = BytesIO(FIRST_BUFFER)

    buffer = Buffer(FakeETL(), 0)
    records = list(buffer.records_with_offsets())

    assert len(records) == 3
    assert [record.offset for record, _ in records] == [0, 0x1C8, 0x210]
    assert [offset for _, offset in records] == [0x48, 0x210, 0x258]


def test_samples_from_etl_keep_absolute_offsets(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(etl_module, "c_etl", c_etl)
    etl = ETL(BytesIO(FIRST_BUFFER))
    etl.logfile_header.header.BuffersWritten = 1

    samples = list(samples_from_etl(etl))

    assert [sample.offset for sample in samples] == [0x48, 0x210, 0x258]
