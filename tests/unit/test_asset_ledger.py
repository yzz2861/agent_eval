# -*- coding: utf-8 -*-
from cpe.asset_ledger import (
    AssetLedger,
    BusinessNode,
    ComponentDeclaration,
    Exemption,
)


WIDGET_SELECTOR = '''<?xml version="1.0"?>
<cpe:platform-specification xmlns:cpe="http://cpe.mitre.org/language/2.0">
  <cpe:platform>
    <cpe:logical-test operator="OR" negate="FALSE">
      <cpe:fact-ref name="cpe:2.3:h:acme:widget:1.0:*:*:*:*:*:*:*" />
    </cpe:logical-test>
  </cpe:platform>
</cpe:platform-specification>'''


def _ledger():
    original = ComponentDeclaration(
        component_id="C-42",
        role="primary-cooling-slot",
        cpe_name="cpe:2.3:h:acme:widget:1.0:*:*:*:*:*:*:*",
        installed_at="2026-01-01T00:00:00",
        node_id="node-d",
        subassembly_id="subassembly-d-1",
    )
    primary = ComponentDeclaration(
        component_id="R-42",
        role="primary-cooling-slot",
        cpe_name="cpe:2.3:h:acme:widget:1.0:*:*:*:*:*:*:*",
        installed_at="2026-01-01T00:00:00",
        removed_at="2026-03-01T00:00:00",
        node_id="node-a",
        subassembly_id="subassembly-a-1",
    )
    redundant = ComponentDeclaration(
        component_id="R-42",
        role="redundant-cooling-slot",
        cpe_name="cpe:2.3:h:acme:widget:1.0:*:*:*:*:*:*:*",
        installed_at="2026-01-01T00:00:00",
        node_id="node-b",
        subassembly_id="subassembly-b-7",
    )
    different = ComponentDeclaration(
        component_id="R-42",
        role="primary-cooling-slot",
        cpe_name="cpe:2.3:h:acme:widget:1.1:*:*:*:*:*:*:*",
        installed_at="2026-01-01T00:00:00",
        node_id="node-c",
        subassembly_id="subassembly-c-2",
    )
    exemption = Exemption(
        exemption_id="EX-9",
        original_component_id="C-42",
        replacement_component_id="R-42",
        selector=WIDGET_SELECTOR,
        approved_role="primary-cooling-slot",
        effective_at="2026-02-01T00:00:00",
    )
    nodes = [
        BusinessNode("node-a", "owner-a", [primary]),
        BusinessNode("node-b", "owner-b", [redundant]),
        BusinessNode("node-c", "owner-c", [different]),
        BusinessNode("node-d", "owner-d", [original]),
    ]
    return AssetLedger(nodes, [exemption])


def test_selector_uses_each_real_assembly_role_not_approval_role():
    results = _ledger().recalculate_liability(
        "R-42", "2026-02-15T00:00:00")

    assert [(result.node_id, result.role, result.applies) for result in results] == [
        ("node-a", "primary-cooling-slot", True),
        ("node-b", "redundant-cooling-slot", True),
        ("node-c", "primary-cooling-slot", False),
    ]
    assert results[1].exemption_id == "EX-9"
    assert results[2].reason == "cpe_selector_did_not_match_role_declaration"


def test_replacement_window_controls_liability():
    before = _ledger().recalculate_liability(
        "R-42", "2026-01-31T23:59:59")

    assert [result.applies for result in before] == [False, False, False]
    assert all(result.reason == "no_effective_exemption" for result in before)


def test_removing_one_subassembly_keeps_second_node_in_scope():
    ledger = _ledger()

    removed_scope = ledger.explain_node_scope(
        "node-a", "R-42", "2026-03-02T00:00:00")
    second_scope = ledger.explain_node_scope(
        "node-b", "R-42", "2026-03-02T00:00:00")

    assert removed_scope == {
        "node_id": "node-a",
        "in_scope": False,
        "reason": "no_active_component_declaration",
        "active_roles": [],
        "active_subassembly_ids": [],
    }
    assert second_scope == {
        "node_id": "node-b",
        "in_scope": True,
        "reason": "node_has_another_active_assembly_role",
        "active_roles": ["redundant-cooling-slot"],
        "active_subassembly_ids": ["subassembly-b-7"],
    }
    assert ledger.recalculate_liability(
        "R-42", "2026-03-02T00:00:00")[0].node_id == "node-b"


def test_original_component_does_not_inherit_replacement_exemption():
    results = _ledger().recalculate_liability(
        "C-42", "2026-02-15T00:00:00")

    assert len(results) == 1
    assert results[0].node_id == "node-d"
    assert results[0].applies is False
    assert results[0].reason == "component_is_not_approved_replacement"


def test_selector_accepts_uri_style_declaration():
    ledger = _ledger()
    ledger.nodes[1].declarations[0].cpe_name = "cpe:/h:acme:widget:1.0"

    results = ledger.recalculate_liability(
        "R-42", "2026-02-15T00:00:00")

    assert results[1].applies is True
    assert results[1].role == "redundant-cooling-slot"
