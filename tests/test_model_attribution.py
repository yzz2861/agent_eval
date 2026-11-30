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

from unittest import TestCase

from packageurl import PackageURL

from cyclonedx.model import HashAlgorithm, HashType
from cyclonedx.model.attribution import (
    BomVersionAttribution,
    ContinuityDeclaration,
    ContinuityKind,
    EvidenceScope,
    VersionAttribution,
)
from cyclonedx.model.bom import Bom
from cyclonedx.model.component import Component
from cyclonedx.model.component_evidence import ComponentEvidence, Occurrence
from cyclonedx.model.vulnerability import BomTarget, Vulnerability, VulnerabilityAnalysis


class TestVersionAttribution(TestCase):

    def test_rename_with_unchanged_content_moves_issue_and_evidence(self) -> None:
        content_hash = HashType(alg=HashAlgorithm.SHA_256, content='a' * 64)
        purl = PackageURL(type='pypi', name='example', version='1.0.0')
        old = Component(name='legacy-name', version='1.0.0', purl=purl, hashes=[content_hash])
        renamed = Component(name='current-name', version='1.0.0', purl=purl, hashes=[content_hash])
        evidence = ComponentEvidence(occurrences=[Occurrence(location='/src/legacy.py', line=10)])
        issue = 'CVE-2026-0001'

        ledger = VersionAttribution(
            continuity=[ContinuityDeclaration(old, renamed, kind=ContinuityKind.RENAME)],
            issues={old: [issue]},
            evidence={old: [evidence]},
        )
        ledger.add_issue(old, issue, remediation_history=('replaced API',))

        self.assertSetEqual({renamed}, set(ledger.issue_owners(issue)))
        self.assertEqual((), ledger.issues_for(old))
        self.assertEqual((issue,), ledger.issues_for(renamed))
        self.assertEqual((), ledger.evidence_for(old))
        self.assertEqual(evidence, ledger.evidence_for(renamed)[0])
        self.assertListEqual(['replaced API'], list(ledger.remediation_history_for(renamed)))
        self.assertFalse(ledger.has_conflicts)

    def test_split_keeps_issue_owner_and_sends_evidence_to_both_sides(self) -> None:
        old = Component(name='module', version='1.0.0')
        left = Component(name='module-left', version='2.0.0')
        right = Component(name='module-right', version='2.0.0')
        issue = 'CVE-2026-0002'
        evidence = ComponentEvidence(occurrences=[Occurrence(location='/src/shared.py', line=42)])

        ledger = VersionAttribution([
            ContinuityDeclaration(
                old, [left, right], kind=ContinuityKind.SPLIT,
                issue_owner=left, evidence_scope=EvidenceScope.BOTH,
            ),
        ])
        ledger.add_issue(old, issue, remediation_history=('old remediation',))
        ledger.add_evidence(old, evidence)
        ledger.add_remediation(issue, left, 'left remediation')
        ledger.add_remediation(issue, right, 'right remediation')

        self.assertSetEqual({left}, set(ledger.issue_owners(issue)))
        self.assertEqual(evidence, ledger.evidence_for(left)[0])
        self.assertEqual(evidence, ledger.evidence_for(right)[0])
        self.assertListEqual(
            ['old remediation', 'left remediation'],
            list(ledger.remediation_history_for(left)),
        )
        self.assertListEqual(
            ['right remediation'],
            list(ledger.remediation_history_for(right)),
        )
        self.assertFalse(ledger.has_conflicts)

    def test_conflicting_owners_are_preserved_and_histories_are_not_overwritten(self) -> None:
        old = Component(name='module', version='1.0.0')
        left = Component(name='module-left', version='2.0.0')
        right = Component(name='module-right', version='2.0.0')
        issue = 'CVE-2026-0003'

        ledger = VersionAttribution([
            ContinuityDeclaration(old, [left, right], kind=ContinuityKind.SPLIT, issue_owner=left),
            ContinuityDeclaration(old, [left, right], kind=ContinuityKind.SPLIT, issue_owner=right),
        ])
        ledger.add_issue(old, issue, remediation_history=('old remediation',))
        ledger.add_remediation(issue, left, 'left remediation')
        ledger.add_remediation(issue, right, 'right remediation')

        self.assertSetEqual({left, right}, set(ledger.issue_owners(issue)))
        self.assertEqual(1, len(ledger.conflicts))
        self.assertSetEqual({left, right}, set(ledger.conflicts[0].owners))
        self.assertListEqual(
            ['old remediation', 'left remediation'],
            list(ledger.remediation_history_for(left)),
        )
        self.assertListEqual(
            ['old remediation', 'right remediation'],
            list(ledger.remediation_history_for(right)),
        )

    def test_lookalike_coordinates_do_not_invent_continuity(self) -> None:
        content_hash = HashType(alg=HashAlgorithm.SHA_256, content='c' * 64)
        purl = PackageURL(type='pypi', name='example', version='1.0.0')
        old = Component(name='example', version='1.0.0', purl=purl, hashes=[content_hash])
        left = Component(name='example', version='1.0.0', purl=purl, hashes=[content_hash])
        right = Component(name='example', version='1.0.0', purl=purl, hashes=[content_hash])

        ledger = VersionAttribution([
            ContinuityDeclaration(old, [left, right], kind=ContinuityKind.SPLIT, issue_owner=left),
        ])
        ledger.add_issue(left, 'CVE-2026-0005')

        self.assertSetEqual({left}, set(ledger.issue_owners('CVE-2026-0005')))
        self.assertFalse(ledger.has_conflicts)

    def test_three_boms_are_attributed_offline(self) -> None:
        content_hash = HashType(alg=HashAlgorithm.SHA_256, content='b' * 64)
        old = Component(name='module', version='1.0.0', hashes=[content_hash])
        left = Component(name='module-left', version='2.0.0', hashes=[content_hash])
        right = Component(name='module-right', version='2.0.0', hashes=[content_hash])
        old_evidence = ComponentEvidence(occurrences=[Occurrence(location='/src/module.py', line=7)])
        old.evidence = old_evidence

        old_bom = Bom(components=[old], vulnerabilities=[Vulnerability(
            id='CVE-2026-0004',
            affects=[BomTarget(ref=old.bom_ref.value)],
            analysis=VulnerabilityAnalysis(detail='old triage'),
        )])
        left_bom = Bom(components=[left])
        right_bom = Bom(components=[right])

        ledger = BomVersionAttribution.from_boms(
            [old_bom, left_bom, right_bom], [
                ContinuityDeclaration(
                    old, [left, right], kind=ContinuityKind.SPLIT,
                    issue_owner=left, evidence_scope=EvidenceScope.ALL,
                ),
            ],
        ).resolve()

        self.assertSetEqual({left}, set(ledger.issue_owners('CVE-2026-0004')))
        self.assertEqual(old_evidence, ledger.evidence_for(left)[0])
        self.assertEqual(old_evidence, ledger.evidence_for(right)[0])
        self.assertListEqual(['old triage'], [
            analysis.detail for analysis in ledger.remediation_history_for(left)
        ])
        self.assertEqual((), ledger.remediation_history_for(right))
        self.assertFalse(ledger.has_conflicts)

    def test_three_boms_keep_split_remediation_histories_separate(self) -> None:
        old = Component(name='module', version='1.0.0', bom_ref='module-1.0.0')
        left = Component(name='module-left', version='2.0.0', bom_ref='module-left-2.0.0')
        right = Component(name='module-right', version='2.0.0', bom_ref='module-right-2.0.0')
        issue = 'CVE-2026-0006'

        def bom_for(component: Component, detail: str) -> Bom:
            return Bom(components=[component], vulnerabilities=[Vulnerability(
                id=issue,
                affects=[BomTarget(ref=component.bom_ref.value)],
                analysis=VulnerabilityAnalysis(detail=detail),
            )])

        ledger = BomVersionAttribution.from_boms(
            [
                bom_for(old, 'old triage'),
                bom_for(left, 'left triage'),
                bom_for(right, 'right triage'),
            ], [
                ContinuityDeclaration(old, [left, right], kind=ContinuityKind.SPLIT, issue_owner=left),
            ],
        ).resolve()

        self.assertSetEqual({left, right}, set(ledger.issue_owners(issue)))
        self.assertEqual(1, len(ledger.conflicts))
        self.assertListEqual(['old triage', 'left triage'], [
            analysis.detail for analysis in ledger.remediation_history_for(left)
        ])
        self.assertListEqual(['right triage'], [
            analysis.detail for analysis in ledger.remediation_history_for(right)
        ])
