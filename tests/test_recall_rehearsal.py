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

from tools.recall_rehearsal.policy import Edge, EdgeKind, EdgePolicy, Variant
from tools.recall_rehearsal.rehearsal import RecallRehearsal, VariantDecision
from tools.recall_rehearsal.scenario import (
    AFFECTED_REF,
    CORE_REF,
    FIXED_REF,
    PLUGIN_REF,
    TOOLKIT_REF,
    VARIANT_A_FULL,
    VARIANT_A_LITE,
    VARIANT_B_EDGE,
    VARIANT_B_STANDARD,
    VARIANT_D_CANARY,
    build_scenario,
)


class TestRecallRehearsal(TestCase):

    def setUp(self) -> None:
        self.scenario = build_scenario()
        self.rehearsal = RecallRehearsal(self.scenario.bom, self.scenario.policy)
        self.result = self.rehearsal.run(
            self.scenario.variants, self.scenario.affected_refs,
        )

    def test_blocked_variants_carry_affected_component(self) -> None:
        blocked = {variant.bom_ref for variant in self.result.blocked_variants}
        self.assertEqual(blocked, {VARIANT_A_FULL, VARIANT_B_EDGE})
        for bom_ref in blocked:
            assessment = self.result.assessment_for(bom_ref)
            self.assertIsNotNone(assessment)
            self.assertEqual(assessment.decision, VariantDecision.BLOCKED)
            self.assertEqual(assessment.reached_affected_refs, frozenset({AFFECTED_REF}))
            self.assertTrue(assessment.blocking_paths)
            self.assertTrue(all(
                edge.kind is not EdgeKind.BUILD
                for path in assessment.blocking_paths for edge in path
            ))

    def test_unknown_edge_keeps_variant_undecided(self) -> None:
        undecided = {variant.bom_ref for variant in self.result.undecided_variants}
        self.assertEqual(undecided, {VARIANT_D_CANARY})
        assessment = self.result.assessment_for(VARIANT_D_CANARY)
        self.assertEqual(assessment.decision, VariantDecision.UNDECIDED)
        self.assertTrue(any(
            edge.kind is EdgeKind.UNKNOWN
            for path in assessment.undecided_paths for edge in path
        ))
        # 证据链必须一路延伸到受影响组件，便于复核。
        self.assertTrue(any(
            path[-1].target == AFFECTED_REF
            for path in assessment.undecided_paths
        ))

    def test_optional_and_build_edges_allow_release(self) -> None:
        releasable = {variant.bom_ref for variant in self.result.releasable_variants}
        self.assertEqual(releasable, {VARIANT_A_LITE, VARIANT_B_STANDARD})
        standard = self.result.assessment_for(VARIANT_B_STANDARD)
        cut_kinds = {(edge.source, edge.target): edge.kind for edge in standard.cut_edges}
        self.assertIn((VARIANT_B_STANDARD, CORE_REF), cut_kinds)
        self.assertEqual(cut_kinds[(VARIANT_B_STANDARD, CORE_REF)], EdgeKind.OPTIONAL)

    def test_minimal_recall_scope_excludes_shared_ancestor(self) -> None:
        # 共享祖先 core 与构建工具链不在最小撤回范围内，避免封掉整条产品线。
        scope = self.result.minimal_recall_scope
        self.assertIn(AFFECTED_REF, scope)
        self.assertIn(PLUGIN_REF, scope)
        self.assertNotIn(CORE_REF, scope)
        self.assertNotIn(TOOLKIT_REF, scope)
        self.assertNotIn(FIXED_REF, scope)

    def test_fixed_version_runtime_edge_is_auditable(self) -> None:
        edge = self.rehearsal.explain_edge(CORE_REF, FIXED_REF)
        self.assertIsNotNone(edge)
        self.assertEqual(edge.kind, EdgeKind.RUNTIME)

    def test_releasable_variants_have_no_path_to_affected_component(self) -> None:
        for variant in self.result.releasable_variants:
            self.assertEqual(
                self.rehearsal.runtime_paths_to(variant, AFFECTED_REF), (),
                f'{variant.bom_ref} must not reach the affected component',
            )

    def test_runtime_path_to_fixed_version_uses_runtime_edges_only(self) -> None:
        full = next(
            variant for variant in self.scenario.variants
            if variant.bom_ref == VARIANT_A_FULL
        )
        paths = self.rehearsal.runtime_paths_to(full, FIXED_REF)
        self.assertTrue(paths)
        self.assertTrue(all(
            edge.kind in (EdgeKind.RUNTIME, EdgeKind.OPTIONAL)
            for path in paths for edge in path
        ))
        self.assertEqual(paths[0][-1].target, FIXED_REF)

    def test_policy_covers_every_bom_edge(self) -> None:
        for source, targets in self.rehearsal.graph.items():
            for target in targets:
                self.assertIsNotNone(
                    self.scenario.policy.get(source, target),
                    f'missing policy for edge {source} -> {target}',
                )

    def test_optional_edge_requires_option_id(self) -> None:
        with self.assertRaises(ValueError):
            Edge(VARIANT_A_LITE, CORE_REF, EdgeKind.OPTIONAL)

    def test_duplicate_policy_edge_rejected(self) -> None:
        with self.assertRaises(ValueError):
            EdgePolicy(edges=(
                Edge('a', 'b', EdgeKind.RUNTIME),
                Edge('a', 'b', EdgeKind.BUILD),
            ))

    def test_unknown_ref_raises(self) -> None:
        with self.assertRaises(ValueError):
            self.rehearsal.run(self.scenario.variants, ('libcrypto-9.9.9',))

    def test_unknown_variant_raises(self) -> None:
        phantom = (Variant('ghost', 'product-ghost', 'ghost', frozenset()),)
        with self.assertRaises(ValueError):
            self.rehearsal.run(phantom, (AFFECTED_REF,))

    def test_rerun_is_deterministic(self) -> None:
        second = self.rehearsal.run(self.scenario.variants, self.scenario.affected_refs)
        self.assertEqual(
            sorted(v.bom_ref for v in second.blocked_variants),
            sorted(v.bom_ref for v in self.result.blocked_variants),
        )
        self.assertEqual(second.minimal_recall_scope, self.result.minimal_recall_scope)
