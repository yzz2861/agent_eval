#    This file is part of python-evtx.
#
#   Licensed under the Apache License, Version 2.0 (the "License");
#   you may not use this file except in compliance with the License.
#   You may obtain a copy of the License at
#
#       http://www.apache.org/licenses/LICENSE-2.0
#
#   Unless required by applicable law or agreed to in writing, software
#   distributed under the License is distributed on an "AS IS" BASIS,
#   WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
#   See the License for the specific language governing permissions and
#   limitations under the License.
import json

import Evtx.Roles as roles


def make_event(provider, event_id, version, data_fields):
    """
    build a normal, well-formed synthetic event with the given EventData fields.

    Args:
      provider (str): the Provider Name.
      event_id (int): the event ID.
      version (int): the event version.
      data_fields (list[tuple[str, str]]): (Name, value) pairs, in order.

    Returns:
      str: the event XML document.
    """
    data = "".join('<Data Name="%s">%s</Data>\n' % (name, value) for name, value in data_fields)
    return (
        '<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">'
        "<System>"
        '<Provider Name="%s" Guid="{11111111-2222-3333-4444-555555555555}"></Provider>'
        "<EventID>%d</EventID>"
        "<Version>%d</Version>"
        "<Computer>TESTHOST</Computer>"
        "</System>"
        "<EventData>%s</EventData>"
        "</Event>" % (provider, event_id, version, data)
    )


SECURITY = "Microsoft-Windows-Security-Auditing"
SID_ALICE = "S-1-5-21-1004336348-1177238915-682003330-1104"
SID_BOB = "S-1-5-21-1004336348-1177238915-682003330-1105"
SID_SERVICE = "S-1-5-21-1004336348-1177238915-682003330-2100"

# a synthetic provider whose events carry an agent principal in addition to
# subject and target, bound explicitly by (provider, event id, version).
AGENT_PATTERNS = [
    roles.EventPattern(
        provider="Contoso.Auth",
        event_id=100,
        version=1,
        bindings=(
            roles.FieldBinding(path="EventData/Data[@Name='SubjectUserSid']", role=roles.Role.INITIATOR),
            roles.FieldBinding(path="EventData/Data[@Name='TargetUserSid']", role=roles.Role.TARGET),
            roles.FieldBinding(path="EventData/Data[@Name='AgentUserSid']", role=roles.Role.AGENT),
        ),
    ),
]


def by_role(extraction):
    return {a.role: a for a in extraction.assignments}


def test_target_and_initiator_may_share_one_sid():
    # the same account is both initiator and target; each role must still be
    # resolved from its own field, not from the first SID in document order.
    xml = make_event(
        SECURITY,
        4624,
        2,
        [
            ("SubjectUserSid", SID_ALICE),
            ("TargetUserSid", SID_ALICE),
        ],
    )
    extraction = roles.extract_roles(xml)
    assert extraction.status == "resolved"
    assignments = by_role(extraction)
    assert assignments["initiator"].raw_sid == SID_ALICE
    assert assignments["target"].raw_sid == SID_ALICE
    # same identity, but the original field positions differ and are kept.
    assert assignments["initiator"].field_position == 0
    assert assignments["target"].field_position == 1
    assert assignments["initiator"].field_path != assignments["target"].field_path


def test_first_sid_in_document_order_is_not_the_operator():
    # Target appears before Subject in the payload; roles follow the pattern,
    # not the document order.
    xml = make_event(
        SECURITY,
        4624,
        2,
        [
            ("TargetUserSid", SID_BOB),
            ("SubjectUserSid", SID_ALICE),
        ],
    )
    extraction = roles.extract_roles(xml)
    assignments = by_role(extraction)
    assert assignments["initiator"].raw_sid == SID_ALICE
    assert assignments["target"].raw_sid == SID_BOB


def test_agent_principal_is_bound_explicitly():
    xml = make_event(
        "Contoso.Auth",
        100,
        1,
        [
            ("SubjectUserSid", SID_ALICE),
            ("AgentUserSid", SID_SERVICE),
            ("TargetUserSid", SID_BOB),
        ],
    )
    extraction = roles.extract_roles(xml, patterns=AGENT_PATTERNS)
    assert extraction.status == "resolved"
    assignments = by_role(extraction)
    assert assignments["initiator"].raw_sid == SID_ALICE
    assert assignments["agent"].raw_sid == SID_SERVICE
    assert assignments["target"].raw_sid == SID_BOB
    assert assignments["agent"].field_position == 1


def test_unknown_provider_stays_unresolved():
    xml = make_event("Contoso.Unknown", 100, 1, [("SubjectUserSid", SID_ALICE)])
    extraction = roles.extract_roles(xml, patterns=AGENT_PATTERNS)
    assert extraction.status == "unresolved"
    assert extraction.assignments == []
    assert any("no explicit pattern" in note for note in extraction.notes)


def test_unknown_version_stays_unresolved():
    # same provider and event id as a registered pattern, but a version the
    # pattern does not cover; semantics must not be guessed across versions.
    xml = make_event("Contoso.Auth", 100, 2, [("SubjectUserSid", SID_ALICE)])
    extraction = roles.extract_roles(xml, patterns=AGENT_PATTERNS)
    assert extraction.status == "unresolved"
    assert extraction.assignments == []


def test_duplicate_fields_stay_unresolved():
    xml = make_event(
        SECURITY,
        4624,
        2,
        [
            ("SubjectUserSid", SID_ALICE),
            ("SubjectUserSid", SID_SERVICE),
            ("TargetUserSid", SID_BOB),
        ],
    )
    extraction = roles.extract_roles(xml)
    assert extraction.status == "partial"
    assignments = by_role(extraction)
    initiator = assignments["initiator"]
    assert initiator.status == roles.Status.UNRESOLVED
    assert initiator.raw_sid is None
    assert "duplicate" in initiator.rationale
    # the unambiguous target role still resolves on its own.
    assert assignments["target"].raw_sid == SID_BOB


def test_empty_field_stays_unresolved():
    xml = make_event(SECURITY, 4624, 2, [("SubjectUserSid", ""), ("TargetUserSid", SID_BOB)])
    extraction = roles.extract_roles(xml)
    assignments = by_role(extraction)
    assert assignments["initiator"].status == roles.Status.UNRESOLVED
    assert assignments["initiator"].raw_sid is None


def test_display_name_does_not_drive_semantics():
    # a field merely named like a subject must not be picked up without an
    # explicit binding for its (provider, event id, version).
    xml = make_event("Contoso.Unknown", 7, 0, [("SubjectUserSid", SID_ALICE)])
    extraction = roles.extract_roles(xml)
    assert extraction.status == "unresolved"
    assert extraction.assignments == []


def test_export_supports_investigator_review():
    xml = make_event(
        "Contoso.Auth",
        100,
        1,
        [
            ("SubjectUserSid", SID_ALICE),
            ("AgentUserSid", SID_SERVICE),
            ("TargetUserSid", SID_BOB),
        ],
    )
    extraction = roles.extract_roles(xml, patterns=AGENT_PATTERNS)
    exported = extraction.to_dict()
    # the export must be JSON-serializable for downstream tooling.
    exported = json.loads(json.dumps(exported))
    assert exported["provider"] == "Contoso.Auth"
    assert exported["event_id"] == 100
    assert exported["version"] == 1
    assert exported["status"] == "resolved"
    assert len(exported["identities"]) == 3
    for identity in exported["identities"]:
        # every identity carries its raw SID, original field position, and a
        # rationale explaining why it was placed in the role.
        assert identity["raw_sid"].startswith("S-1-5-")
        assert isinstance(identity["field_position"], int)
        assert identity["field_path"]
        assert "explicit pattern binding" in identity["rationale"]
        assert "without any directory lookup" in identity["rationale"]
