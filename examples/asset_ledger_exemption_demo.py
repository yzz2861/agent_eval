# -*- coding: utf-8 -*-
from __future__ import print_function

from cpe.asset_ledger import (
    AssetLedger,
    BusinessNode,
    ComponentDeclaration,
    Exemption,
)


SELECTOR = '''<?xml version="1.0"?>
<cpe:platform-specification xmlns:cpe="http://cpe.mitre.org/language/2.0">
  <cpe:platform>
    <cpe:logical-test operator="OR" negate="FALSE">
      <cpe:fact-ref name="cpe:2.3:h:acme:widget:1.0:*:*:*:*:*:*:*" />
    </cpe:logical-test>
  </cpe:platform>
</cpe:platform-specification>'''


def main():
    first_slot = ComponentDeclaration(
        "R-42", "primary-slot",
        "cpe:2.3:h:acme:widget:1.0:*:*:*:*:*:*:*",
        "2026-01-01T00:00:00", "2026-03-01T00:00:00",
        node_id="node-a", subassembly_id="subassembly-a")
    second_slot = ComponentDeclaration(
        "R-42", "redundant-slot",
        "cpe:2.3:h:acme:widget:1.0:*:*:*:*:*:*:*",
        "2026-01-01T00:00:00",
        node_id="node-b", subassembly_id="subassembly-b")
    exemption = Exemption(
        "EX-9", "C-42", "R-42", SELECTOR, "primary-slot",
        "2026-02-01T00:00:00")
    ledger = AssetLedger(
        [BusinessNode("node-a", "owner-a", [first_slot]),
         BusinessNode("node-b", "owner-b", [second_slot])],
        [exemption])

    print("Liability after the substitution becomes effective:")
    for result in ledger.recalculate_liability(
            "R-42", "2026-02-15T00:00:00"):
        print(result.as_dict())

    print("\nAfter subassembly-a is removed:")
    print(ledger.explain_node_scope(
        "node-a", "R-42", "2026-03-02T00:00:00"))
    print(ledger.explain_node_scope(
        "node-b", "R-42", "2026-03-02T00:00:00"))


if __name__ == "__main__":
    main()
