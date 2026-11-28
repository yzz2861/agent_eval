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

import json
import tempfile
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
from unittest import TestCase

from cyclonedx.contrib.license.factories import LicenseFactory
from cyclonedx.model.bom import Bom
from cyclonedx.model.component import Component
from cyclonedx.output.json import BY_SCHEMA_VERSION
from cyclonedx.schema import SchemaVersion

_TOOL_PATH = Path(__file__).parent.parent / 'tools' / 'sbom_handover.py'
_spec = spec_from_file_location('sbom_handover', _TOOL_PATH)
sbom_handover = module_from_spec(_spec)
_spec.loader.exec_module(sbom_handover)


def _make_original_bom() -> Bom:
    license_factory = LicenseFactory()
    comp_sub = Component(name='lib-sub', version='0.1.0', bom_ref='ref-sub',
                         licenses=[license_factory.make_from_string('BSD-3-Clause')])
    comp_a = Component(name='lib-a', version='1.2.3', bom_ref='ref-a',
                       licenses=[license_factory.make_from_string('Apache-2.0')])
    comp_a.components.add(comp_sub)
    comp_b = Component(name='lib-b', version='2.0.0', bom_ref='ref-b',
                       licenses=[license_factory.make_from_string('MIT')])
    comp_c = Component(name='lib-c', version='3.1.0', bom_ref='ref-c',
                       licenses=[license_factory.make_from_string('GPL-3.0-only')])
    return Bom(components=[comp_a, comp_b, comp_c])


class TestSbomHandoverReconcile(TestCase):

    def test_split_assigns_versioned_obligations_with_evidence(self) -> None:
        bom = _make_original_bom()
        result = sbom_handover.reconcile(bom, {
            'party-a': ['ref-a', 'ref-sub'],
            'party-b': ['ref-b'],
        })
        items_a = result['obligations']['party-a']
        self.assertEqual(2, len(items_a))
        item = next(i for i in items_a if i['bom_ref'] == 'ref-a')
        self.assertEqual('lib-a', item['name'])
        self.assertEqual('1.2.3', item['version'])
        self.assertEqual(['Apache-2.0'], item['licenses'])
        self.assertEqual(bom.serial_number.urn, item['evidence']['source_serial_number'])
        self.assertEqual('ref-a', item['evidence']['bom_ref'])
        # nested component is reachable and carries its own versioned obligation
        item_sub = next(i for i in items_a if i['bom_ref'] == 'ref-sub')
        self.assertEqual('0.1.0', item_sub['version'])
        self.assertEqual(['BSD-3-Clause'], item_sub['licenses'])
        # missing items: ref-c was not handed to any party
        self.assertEqual(['ref-c'], result['unassigned'])
        self.assertFalse(result['coverage']['expansion_detected'])
        self.assertTrue(result['coverage']['union_within_original'])
        self.assertEqual(4, result['coverage']['original_components'])
        self.assertEqual(3, result['coverage']['assigned_components'])

    def test_unknown_ref_is_coverage_expansion(self) -> None:
        bom = _make_original_bom()
        result = sbom_handover.reconcile(bom, {'party-a': ['ref-a', 'ref-unknown']})
        self.assertEqual(['ref-unknown'], result['unknown_refs']['party-a'])
        self.assertEqual(1, len(result['obligations']['party-a']))
        self.assertTrue(result['coverage']['expansion_detected'])

    def test_overlap_between_parties_is_reported(self) -> None:
        bom = _make_original_bom()
        result = sbom_handover.reconcile(bom, {
            'party-a': ['ref-a'],
            'party-b': ['ref-a', 'ref-b'],
        })
        self.assertEqual({'ref-a': ['party-a', 'party-b']}, result['overlaps'])

    def test_supplementary_confirmed_only_against_original(self) -> None:
        bom = _make_original_bom()
        license_factory = LicenseFactory()
        supp = Bom(components=[
            Component(name='lib-b', version='2.0.0', bom_ref='ref-b',
                      licenses=[license_factory.make_from_string('MIT')]),
            Component(name='lib-new', version='9.9.9', bom_ref='ref-new',
                      licenses=[license_factory.make_from_string('MIT')]),
        ])
        result = sbom_handover.reconcile(bom, {'party-a': ['ref-a']}, [supp])
        confirmed = result['supplementary']['confirmed']
        rejected = result['supplementary']['rejected']
        self.assertEqual(1, len(confirmed))
        self.assertEqual('ref-b', confirmed[0]['key'])
        # testimony still points at the original SBOM, not the supplementary one
        self.assertEqual(bom.serial_number.urn, confirmed[0]['evidence']['source_serial_number'])
        self.assertEqual(1, len(rejected))
        self.assertEqual('ref-new', rejected[0]['key'])
        self.assertTrue(result['coverage']['expansion_detected'])

    def test_component_key_fallbacks(self) -> None:
        from packageurl import PackageURL
        with_purl = Component(name='lib-p', version='1.0',
                              purl=PackageURL.from_string('pkg:pypi/lib-p@1.0'))
        with_purl.bom_ref.value = None
        self.assertEqual('pkg:pypi/lib-p@1.0', sbom_handover.component_key(with_purl))
        plain = Component(name='lib-n', version='4.2')
        plain.bom_ref.value = None
        self.assertEqual('lib-n@4.2', sbom_handover.component_key(plain))


class TestSbomHandoverCli(TestCase):

    def _write_inputs(self, tmp: Path) -> None:
        bom = _make_original_bom()
        json_out = BY_SCHEMA_VERSION[SchemaVersion.V1_5](bom).output_as_string(indent=2)
        (tmp / 'sbom.json').write_text(json_out)
        plan = {'parts': {'party-a': ['ref-a', 'ref-sub'], 'party-b': ['ref-b']}}
        (tmp / 'plan.json').write_text(json.dumps(plan))

    def test_cli_writes_versioned_obligations_per_party(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            self._write_inputs(tmp)
            outdir = tmp / 'out'
            exit_code = sbom_handover.main([
                '--original', str(tmp / 'sbom.json'),
                '--plan', str(tmp / 'plan.json'),
                '--outdir', str(outdir),
            ])
            self.assertEqual(0, exit_code)
            payload = json.loads((outdir / 'obligations-party-a.json').read_text())
            self.assertEqual('party-a', payload['party'])
            self.assertEqual(2, len(payload['obligations']))
            item = next(i for i in payload['obligations'] if i['bom_ref'] == 'ref-sub')
            self.assertEqual('lib-sub', item['name'])
            self.assertEqual('0.1.0', item['version'])
            self.assertEqual(['BSD-3-Clause'], item['licenses'])
            summary = json.loads((outdir / 'reconciliation.json').read_text())
            self.assertEqual(['ref-c'], summary['unassigned'])
            self.assertFalse(summary['coverage']['expansion_detected'])

    def test_cli_fails_on_coverage_expansion(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            self._write_inputs(tmp)
            (tmp / 'plan.json').write_text(json.dumps({'parts': {'party-a': ['ref-nope']}}))
            exit_code = sbom_handover.main([
                '--original', str(tmp / 'sbom.json'),
                '--plan', str(tmp / 'plan.json'),
                '--outdir', str(tmp / 'out'),
            ])
            self.assertEqual(2, exit_code)

    def test_cli_require_full_coverage(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            self._write_inputs(tmp)
            exit_code = sbom_handover.main([
                '--original', str(tmp / 'sbom.json'),
                '--plan', str(tmp / 'plan.json'),
                '--outdir', str(tmp / 'out'),
                '--require-full-coverage',
            ])
            self.assertEqual(2, exit_code)

    def test_load_plan_rejects_invalid_shape(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            bad = Path(tmpdir) / 'plan.json'
            bad.write_text(json.dumps({'parts': {'party-a': 'ref-a'}}))
            with self.assertRaises(ValueError):
                sbom_handover.load_plan(bad)
