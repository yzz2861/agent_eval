#!/usr/bin/env python3

# This file is part of CycloneDX Python Library
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
#
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) OWASP Foundation. All Rights Reserved.

"""
Offline handover reconciliation for split release packages.

When one release package is split into several hosted parts, each receiving
party needs to know exactly which component obligations (licenses) it still
carries. This tool reconciles a split plan against the *original* SBOM,
using the SBOM's existing reference objects (bom-ref) as testimony:

- split: every obligation item handed to a party cites the original bom-ref
  and the original SBOM serial number as evidence;
- supplementary packages: components are only accepted if they already exist
  in the original SBOM -- anything else is rejected as coverage expansion;
- missing items: original components that no party took over are listed, so
  responsibility for the gap stays traceable;
- merging parts back together must never expand coverage: the union of all
  handed-out obligations is verified to be a subset of the original SBOM.

Usage:
    python tools/sbom_handover.py --original sbom.json --plan split-plan.json
        [--supplementary extra-sbom.json ...] [--outdir out/]
        [--require-full-coverage]

Split plan format (JSON):
    {"parts": {"party-a": ["bom-ref-1", "bom-ref-2"], "party-b": ["bom-ref-3"]}}

Outputs per party 'obligations-<party>.json' (versioned obligation items)
and a machine-readable 'reconciliation.json' summary.
"""

import argparse
import json
import sys
from json import loads as json_loads
from pathlib import Path
from typing import Any, Dict, Iterable, Iterator, List, Optional, Set

from cyclonedx.model.bom import Bom
from cyclonedx.model.component import Component
from cyclonedx.model.license import DisjunctiveLicense, LicenseExpression

EXIT_OK = 0
EXIT_RECONCILIATION_FAILED = 2


def load_bom(path: Path) -> Bom:
    """Load a CycloneDX SBOM from JSON or XML, detected by content."""
    with open(path, 'rb') as f:
        data = f.read()
    if data.lstrip()[:1] == b'{':
        bom = Bom.from_json(json_loads(data))
    else:
        from defusedxml import ElementTree as SafeElementTree
        bom = Bom.from_xml(SafeElementTree.fromstring(data))
    if not isinstance(bom, Bom):
        raise ValueError(f'not a CycloneDX BOM: {path}')
    return bom


def iter_components(bom: Bom) -> Iterator[Component]:
    """Yield all components of a BOM, including nested sub-components."""
    stack = list(bom.components)
    while stack:
        component = stack.pop()
        yield component
        stack.extend(component.components)


def component_key(component: Component) -> Optional[str]:
    """
    The reference object used as testimony for a component.

    Prefers the existing bom-ref; falls back to purl, then name@version,
    so that components without a bom-ref remain addressable offline.
    """
    bom_ref = component.bom_ref.value
    if bom_ref:
        return bom_ref
    purl = component.purl
    if purl:
        return purl.to_string()
    if component.name:
        return f'{component.name}@{component.version}' if component.version else component.name
    return None


def license_labels(component: Component) -> List[str]:
    """Obligation-relevant license identifiers of a component, sorted."""
    labels: Set[str] = set()
    for lic in component.licenses:
        if isinstance(lic, LicenseExpression):
            labels.add(lic.value)
        elif isinstance(lic, DisjunctiveLicense):
            labels.add(lic.id or lic.name or repr(lic))
        else:  # pragma: no cover - defensive, unknown license model
            labels.add(repr(lic))
    return sorted(labels)


def bom_evidence(bom: Bom) -> Dict[str, Any]:
    """Testimony of the original SBOM itself."""
    return {
        'serial_number': bom.serial_number.urn,
        'version': bom.version,
    }


def obligation_item(component: Component, key: str, evidence: Dict[str, Any]) -> Dict[str, Any]:
    """A versioned obligation item handed to a receiving party."""
    return {
        'bom_ref': key,
        'name': component.name,
        'version': component.version,
        'purl': component.purl.to_string() if component.purl else None,
        'licenses': license_labels(component),
        'evidence': {
            'bom_ref': key,
            'source_serial_number': evidence['serial_number'],
            'source_version': evidence['version'],
        },
    }


def index_components(bom: Bom) -> Dict[str, Component]:
    """Index all components of a BOM by their reference key."""
    index: Dict[str, Component] = {}
    for component in iter_components(bom):
        key = component_key(component)
        if key is not None:
            index[key] = component
    return index


def load_plan(path: Path) -> Dict[str, List[str]]:
    """Load the split plan: {"parts": {"<party>": ["<bom-ref>", ...]}}."""
    with open(path) as f:
        plan = json_loads(f.read())
    parts = plan.get('parts')
    if not isinstance(parts, dict) or not parts:
        raise ValueError(f'split plan must define a non-empty "parts" object: {path}')
    normalized: Dict[str, List[str]] = {}
    for party, refs in parts.items():
        if not isinstance(refs, list) or not all(isinstance(r, str) for r in refs):
            raise ValueError(f'part "{party}" must be a list of bom-ref strings: {path}')
        normalized[str(party)] = list(refs)
    return normalized


def reconcile(
    original: Bom,
    parts: Dict[str, List[str]],
    supplementary: Iterable[Bom] = (),
) -> Dict[str, Any]:
    """
    Reconcile a split plan (and optional supplementary SBOMs) against the
    original SBOM. Never expands coverage: obligation items are only ever
    built from components found in the original SBOM.
    """
    evidence = bom_evidence(original)
    index = index_components(original)

    obligations: Dict[str, List[Dict[str, Any]]] = {}
    unknown_refs: Dict[str, List[str]] = {}
    assignment: Dict[str, List[str]] = {}
    for party in sorted(parts):
        items: List[Dict[str, Any]] = []
        missing: List[str] = []
        for ref in dict.fromkeys(parts[party]):  # dedupe, keep order
            component = index.get(ref)
            if component is None:
                missing.append(ref)
                continue
            items.append(obligation_item(component, ref, evidence))
            assignment.setdefault(ref, []).append(party)
        obligations[party] = items
        if missing:
            unknown_refs[party] = missing

    overlaps = {ref: parties for ref, parties in sorted(assignment.items()) if len(parties) > 1}
    assigned = set(assignment)
    unassigned = sorted(set(index) - assigned)

    supp_confirmed: List[Dict[str, Any]] = []
    supp_rejected: List[Dict[str, Any]] = []
    for supp_bom in supplementary:
        supp_evidence = bom_evidence(supp_bom)
        for component in iter_components(supp_bom):
            key = component_key(component)
            record: Dict[str, Any] = {
                'key': key,
                'name': component.name,
                'version': component.version,
                'supplementary_serial_number': supp_evidence['serial_number'],
            }
            if key is not None and key in index:
                record['evidence'] = {
                    'bom_ref': key,
                    'source_serial_number': evidence['serial_number'],
                    'source_version': evidence['version'],
                }
                supp_confirmed.append(record)
            else:
                supp_rejected.append(record)

    expansion_detected = bool(unknown_refs) or bool(supp_rejected)
    return {
        'evidence': evidence,
        'obligations': obligations,
        'unknown_refs': unknown_refs,
        'overlaps': overlaps,
        'unassigned': unassigned,
        'supplementary': {
            'confirmed': supp_confirmed,
            'rejected': supp_rejected,
        },
        'coverage': {
            'original_components': len(index),
            'assigned_components': len(assigned),
            'union_within_original': assigned <= set(index),
            'expansion_detected': expansion_detected,
        },
    }


def write_outputs(reconciliation: Dict[str, Any], outdir: Path) -> List[Path]:
    """Write per-party versioned obligation items and the reconciliation summary."""
    outdir.mkdir(parents=True, exist_ok=True)
    written: List[Path] = []
    evidence = reconciliation['evidence']
    for party, items in sorted(reconciliation['obligations'].items()):
        path = outdir / f'obligations-{party}.json'
        payload = {
            'party': party,
            'evidence': evidence,
            'obligations': items,
        }
        path.write_text(json.dumps(payload, indent=2, sort_keys=True) + '\n')
        written.append(path)
    summary = {k: v for k, v in reconciliation.items() if k != 'obligations'}
    summary['parts'] = {
        party: f'obligations-{party}.json' for party in sorted(reconciliation['obligations'])
    }
    path = outdir / 'reconciliation.json'
    path.write_text(json.dumps(summary, indent=2, sort_keys=True) + '\n')
    written.append(path)
    return written


def report(reconciliation: Dict[str, Any]) -> None:
    """Print a human-readable reconciliation summary to stderr."""
    coverage = reconciliation['coverage']
    print(f"original components: {coverage['original_components']}, "
          f"assigned: {coverage['assigned_components']}", file=sys.stderr)
    for party, items in sorted(reconciliation['obligations'].items()):
        print(f'  part "{party}": {len(items)} obligation item(s)', file=sys.stderr)
    for party, refs in sorted(reconciliation['unknown_refs'].items()):
        print(f'  ERROR part "{party}": {len(refs)} ref(s) not in original SBOM: '
              f'{", ".join(refs)}', file=sys.stderr)
    for ref, parties in reconciliation['overlaps'].items():
        print(f'  WARNING ref "{ref}" assigned to multiple parties: '
              f'{", ".join(parties)}', file=sys.stderr)
    rejected = reconciliation['supplementary']['rejected']
    if rejected:
        print(f'  ERROR supplementary: {len(rejected)} component(s) rejected '
              f'(not in original SBOM, would expand coverage)', file=sys.stderr)
    unassigned = reconciliation['unassigned']
    if unassigned:
        print(f'  WARNING {len(unassigned)} original component(s) not assigned '
              f'to any party (missing items): {", ".join(unassigned)}', file=sys.stderr)


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description='Offline handover reconciliation for split release packages, '
                    "based on the original SBOM's bom-ref testimony.")
    parser.add_argument('--original', required=True, type=Path,
                        help='path to the original release SBOM (CycloneDX JSON or XML)')
    parser.add_argument('--plan', required=True, type=Path,
                        help='split plan JSON: {"parts": {"<party>": ["<bom-ref>", ...]}}')
    parser.add_argument('--supplementary', type=Path, action='append', default=[],
                        help='supplementary SBOM(s); components not present in the original '
                             'SBOM are rejected as coverage expansion')
    parser.add_argument('--outdir', type=Path, default=Path('.'),
                        help='output directory (default: current directory)')
    parser.add_argument('--require-full-coverage', action='store_true',
                        help='fail if any original component is left unassigned (missing items)')
    args = parser.parse_args(argv)

    original = load_bom(args.original)
    parts = load_plan(args.plan)
    supplementary = [load_bom(path) for path in args.supplementary]

    reconciliation = reconcile(original, parts, supplementary)
    written = write_outputs(reconciliation, args.outdir)
    report(reconciliation)
    for path in written:
        print(f'wrote {path}', file=sys.stderr)

    coverage = reconciliation['coverage']
    if coverage['expansion_detected']:
        print('reconciliation FAILED: coverage expansion detected', file=sys.stderr)
        return EXIT_RECONCILIATION_FAILED
    if args.require_full_coverage and reconciliation['unassigned']:
        print('reconciliation FAILED: unassigned original components (missing items)',
              file=sys.stderr)
        return EXIT_RECONCILIATION_FAILED
    return EXIT_OK


if __name__ == '__main__':
    sys.exit(main())
