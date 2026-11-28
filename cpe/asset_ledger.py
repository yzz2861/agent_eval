# -*- coding: utf-8 -*-
from datetime import datetime

from .cpe2_3_uri import CPE2_3_URI
from .cpe2_3_fs import CPE2_3_FS
from .cpe2_3_wfn import CPE2_3_WFN
from .cpelang2_3 import CPELanguage2_3
from .cpeset2_3 import CPESet2_3


def _parse_datetime(value):
    if value is None or isinstance(value, datetime):
        return value
    if isinstance(value, bytes):
        value = value.decode("utf-8")
    if "T" not in value:
        return datetime.strptime(value, "%Y-%m-%d")
    if value.endswith("Z"):
        value = value[:-1]
    return datetime.strptime(value.split(".")[0], "%Y-%m-%dT%H:%M:%S")


def _create_cpe(cpe_name):
    try:
        return CPE2_3_FS(cpe_name)
    except ValueError:
        try:
            return CPE2_3_URI(cpe_name)
        except ValueError:
            return CPE2_3_WFN(cpe_name)


class ComponentDeclaration(object):
    """CPE declaration made by one real assembly role."""

    def __init__(self, component_id, role, cpe_name, installed_at,
                 removed_at=None, node_id=None, subassembly_id=None):
        self.component_id = component_id
        self.role = role
        self.cpe_name = cpe_name
        self.installed_at = _parse_datetime(installed_at)
        self.removed_at = _parse_datetime(removed_at)
        self.node_id = node_id
        self.subassembly_id = subassembly_id

    def is_installed(self, observed_at):
        observed_at = _parse_datetime(observed_at)
        if observed_at < self.installed_at:
            return False
        return self.removed_at is None or observed_at < self.removed_at


class Exemption(object):
    """Supply-chain substitution exemption with a CPE applicability selector."""

    def __init__(self, exemption_id, original_component_id,
                 replacement_component_id, selector, approved_role,
                 effective_at, expires_at=None, selector_is_file=False,
                 selector_is_json=False):
        self.exemption_id = exemption_id
        self.original_component_id = original_component_id
        self.replacement_component_id = replacement_component_id
        self.selector = selector
        self.approved_role = approved_role
        self.effective_at = _parse_datetime(effective_at)
        self.expires_at = _parse_datetime(expires_at)
        self.selector_is_file = selector_is_file
        self.selector_is_json = selector_is_json

    def is_effective(self, observed_at):
        observed_at = _parse_datetime(observed_at)
        if observed_at < self.effective_at:
            return False
        return self.expires_at is None or observed_at < self.expires_at

    def matches_cpe(self, cpe_name):
        cpe_set = CPESet2_3()
        cpe_set.append(_create_cpe(cpe_name))
        if hasattr(self.selector, "language_match"):
            selector = self.selector
        else:
            selector = CPELanguage2_3(
                self.selector, self.selector_is_file, self.selector_is_json)
        return selector.language_match(cpe_set)


class BusinessNode(object):
    """Business node and the component declarations currently assembled in it."""

    def __init__(self, node_id, owner, declarations):
        self.node_id = node_id
        self.owner = owner
        self.declarations = list(declarations)

    def active_declarations(self, component_id, observed_at):
        return [
            declaration for declaration in self.declarations
            if declaration.component_id == component_id
            and declaration.node_id == self.node_id
            and declaration.is_installed(observed_at)
        ]


class LiabilityResult(object):
    def __init__(self, node_id, role, cpe_name, owner, exemption_id,
                 applies, reason):
        self.node_id = node_id
        self.role = role
        self.cpe_name = cpe_name
        self.owner = owner
        self.exemption_id = exemption_id
        self.applies = applies
        self.reason = reason

    def as_dict(self):
        return {
            "node_id": self.node_id,
            "role": self.role,
            "cpe_name": self.cpe_name,
            "owner": self.owner,
            "exemption_id": self.exemption_id,
            "applies": self.applies,
            "reason": self.reason,
        }


class AssetLedger(object):
    """Recompute exemption liability from actual assembly records."""

    def __init__(self, nodes, exemptions):
        self.nodes = list(nodes)
        self.exemptions = list(exemptions)

    def exemptions_for(self, component_id, observed_at):
        return [
            exemption for exemption in self.exemptions
            if exemption.original_component_id == component_id
            and exemption.is_effective(observed_at)
        ]

    def replacement_exemptions(self, component_id):
        return [
            exemption for exemption in self.exemptions
            if exemption.replacement_component_id == component_id
        ]

    def recalculate_liability(self, component_id, observed_at):
        observed_at = _parse_datetime(observed_at)
        results = []

        for node in self.nodes:
            declarations = node.active_declarations(component_id, observed_at)
            if not declarations:
                continue

            replacement_exemptions = self.replacement_exemptions(component_id)
            if not replacement_exemptions:
                for declaration in declarations:
                    results.append(LiabilityResult(
                        node_id=node.node_id,
                        role=declaration.role,
                        cpe_name=declaration.cpe_name,
                        owner=node.owner,
                        exemption_id=None,
                        applies=False,
                        reason="component_is_not_approved_replacement",
                    ))
                continue

            exemptions = [
                exemption for exemption in replacement_exemptions
                if exemption.is_effective(observed_at)
            ]
            for declaration in declarations:
                if not exemptions:
                    results.append(LiabilityResult(
                        node_id=node.node_id,
                        role=declaration.role,
                        cpe_name=declaration.cpe_name,
                        owner=node.owner,
                        exemption_id=None,
                        applies=False,
                        reason="no_effective_exemption",
                    ))
                    continue

                matching_exemptions = [
                    exemption for exemption in exemptions
                    if exemption.matches_cpe(declaration.cpe_name)
                ]

                if matching_exemptions:
                    exemption = matching_exemptions[0]
                    applies = True
                    reason = "matching_cpe_and_effective_window"
                    exemption_id = exemption.exemption_id
                else:
                    applies = False
                    exemption_id = None
                    reason = "cpe_selector_did_not_match_role_declaration"

                results.append(LiabilityResult(
                    node_id=node.node_id,
                    role=declaration.role,
                    cpe_name=declaration.cpe_name,
                    owner=node.owner,
                    exemption_id=exemption_id,
                    applies=applies,
                    reason=reason,
                ))

        return results

    def explain_node_scope(self, node_id, component_id, observed_at):
        observed_at = _parse_datetime(observed_at)
        node = self._get_node(node_id)
        declarations = node.active_declarations(component_id, observed_at)

        if not declarations:
            return {
                "node_id": node_id,
                "in_scope": False,
                "reason": "no_active_component_declaration",
                "active_roles": [],
                "active_subassembly_ids": [],
            }

        active_roles = [declaration.role for declaration in declarations]
        active_subassembly_ids = [
            declaration.subassembly_id for declaration in declarations
        ]
        return {
            "node_id": node_id,
            "in_scope": True,
            "reason": "node_has_another_active_assembly_role",
            "active_roles": active_roles,
            "active_subassembly_ids": active_subassembly_ids,
        }

    def _get_node(self, node_id):
        for node in self.nodes:
            if node.node_id == node_id:
                return node
        raise KeyError(node_id)
