from __future__ import annotations

import json
import typing

import pytest

from dissect.eventlog.credential import (
    MessageCredential,
    MessageFormat,
    diff_field_positions,
    digest_record,
)
from dissect.eventlog.evtx import Evtx

if typing.TYPE_CHECKING:
    from collections.abc import Callable
    from pathlib import Path

EN_MESSAGE = "The %1 service entered the %2 state."
NL_MESSAGE = "De service %1 is in de status %2 gekomen."

RECORD = {"ServiceName": "FooService", "State": 4, "Computer": "HOST"}
FIELD_NAMES = ["ServiceName", "State"]


def create_credential(message: str = EN_MESSAGE, record: dict | None = None) -> MessageCredential:
    return MessageCredential.create(RECORD if record is None else record, message, FIELD_NAMES)


def test_message_format_parse() -> None:
    fmt = MessageFormat.parse("The %1 service entered the %2 state. 100%%")
    assert fmt.field_positions == (1, 2)
    assert fmt.render({1: "Foo", 2: "running"}) == "The Foo service entered the running state. 100%"


def test_message_format_parse_format_specifiers() -> None:
    fmt = MessageFormat.parse("Error %1!u! at %2")
    assert fmt.placeholders[0].format == "u"
    assert fmt.placeholders[1].format is None
    assert fmt.field_positions == (1, 2)


def test_message_format_percent_zero_is_literal() -> None:
    fmt = MessageFormat.parse("%0 %1")
    assert fmt.field_positions == (1,)
    assert fmt.render({1: "x"}) == "%0 x"


def test_message_format_render_missing_value() -> None:
    fmt = MessageFormat.parse("%1 %2")
    with pytest.raises(KeyError):
        fmt.render({1: "x"})


def test_translations_share_field_set() -> None:
    en = MessageFormat.parse(EN_MESSAGE)
    nl = MessageFormat.parse(NL_MESSAGE)
    assert en.field_positions == nl.field_positions == (1, 2)
    assert en.structure_digest == nl.structure_digest


def test_diff_field_positions() -> None:
    changes = diff_field_positions((1, 2, 3), (2, 1, 4))
    by_index = {change.index: change for change in changes}
    assert by_index[1].change == "moved"
    assert by_index[1].old_position == 0
    assert by_index[1].new_position == 1
    assert by_index[2].change == "moved"
    assert by_index[3].change == "removed"
    assert by_index[3].new_position is None
    assert by_index[4].change == "added"
    assert by_index[4].old_position is None


def test_digest_record_is_canonical() -> None:
    assert digest_record({"b": 1, "a": 2}) == digest_record({"a": 2, "b": 1})
    assert digest_record({"a": 1}) != digest_record({"a": 2})


def test_credential_verify_roundtrip() -> None:
    credential = create_credential()
    result = credential.verify(RECORD, EN_MESSAGE)
    assert result.ok
    assert result.record
    assert result.template
    assert result.localization
    assert result.rendered
    assert result.field_changes == []


def test_credential_create_unknown_placeholder() -> None:
    with pytest.raises(ValueError, match="no field name"):
        MessageCredential.create(RECORD, "No field for %3 here", FIELD_NAMES)


def test_credential_create_missing_record_field() -> None:
    with pytest.raises(KeyError):
        MessageCredential.create({"ServiceName": "Foo"}, EN_MESSAGE, FIELD_NAMES)


def test_structure_verify_survives_rewording() -> None:
    credential = create_credential()

    result = credential.verify_structure(record=RECORD, message=NL_MESSAGE)
    assert result.ok
    assert result.template

    full = credential.verify(RECORD, NL_MESSAGE)
    assert full.template
    assert not full.localization
    assert not full.rendered
    assert not full.ok


def test_structure_verify_message_only() -> None:
    credential = create_credential()
    assert credential.verify_structure(message=NL_MESSAGE).ok


def test_field_position_change_exposed() -> None:
    credential = create_credential()
    swapped = "The %2 state was reached by service %1."

    result = credential.verify_structure(record=RECORD, message=swapped)
    assert not result.ok
    assert not result.template
    assert result.record
    assert {change.index for change in result.field_changes} == {1, 2}
    assert all(change.change == "moved" for change in result.field_changes)

    changes = credential.field_changes("Service %1, state %2, extra %3.")
    assert [(change.index, change.change) for change in changes] == [(3, "added")]


def test_tampered_record_detected() -> None:
    credential = create_credential()
    tampered = dict(RECORD, State=5)

    result = credential.verify_structure(record=tampered)
    assert not result.record

    full = credential.verify(tampered, EN_MESSAGE)
    assert not full.ok
    assert not full.record
    assert not full.rendered


def test_credential_json_roundtrip() -> None:
    credential = create_credential()
    restored = MessageCredential.from_json(credential.to_json())
    assert restored == credential
    assert restored.verify(RECORD, EN_MESSAGE).ok
    assert json.loads(credential.to_json())["algorithm"] == "sha256"


def test_credential_from_dict_rejects_unknown_algorithm() -> None:
    data = create_credential().to_dict()
    data["algorithm"] = "md5"
    with pytest.raises(ValueError, match="algorithm"):
        MessageCredential.from_dict(data)


def test_credential_from_evtx_record(get_absolute_path: Callable[[str], Path]) -> None:
    log_file_path = get_absolute_path("_data/TestLogX.evtx")
    with log_file_path.open("rb") as f:
        record = next(iter(Evtx(f)))

    credential = MessageCredential.create(record, "%1", ["Data"])
    assert credential.verify(record, "%1").ok
    assert credential.verify_structure(record=record, message="Data: %1").ok
    assert not credential.verify_structure(record=record, message="%1 %2").ok
