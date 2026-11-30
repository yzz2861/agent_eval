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

"""撤回预演主算法。"""

from dataclasses import dataclass, field
from enum import Enum
from typing import Optional, Sequence

from cyclonedx.model.bom import Bom

from .policy import Edge, EdgeKind, EdgePolicy, TracedEdge, Variant


class VariantDecision(str, Enum):
    """单个产品变体在撤回预演中的处置结论。"""

    BLOCKED = 'blocked'
    """确认经可分发边携带受影响组件，变体必须禁用。"""

    UNDECIDED = 'undecided'
    """到受影响组件的链路上存在未知边，证据不足，保持未决（暂缓发布）。"""

    RELEASABLE = 'releasable'
    """所有可达链路均被构建边/未启用选装项切断，变体可继续发布。"""


@dataclass(frozen=True)
class VariantAssessment:
    """单个变体的完整分析结论与可复核证据。"""

    variant: Variant
    decision: VariantDecision
    reached_affected_refs: frozenset[str]
    blocking_paths: tuple[tuple[TracedEdge, ...], ...]
    undecided_paths: tuple[tuple[TracedEdge, ...], ...]
    cut_edges: tuple[TracedEdge, ...]


@dataclass(frozen=True)
class RehearsalResult:
    """整轮撤回预演的汇总结果。"""

    affected_refs: frozenset[str]
    assessments: tuple[VariantAssessment, ...]

    @property
    def blocked_variants(self) -> tuple[Variant, ...]:
        return tuple(
            item.variant for item in self.assessments
            if item.decision is VariantDecision.BLOCKED
        )

    @property
    def undecided_variants(self) -> tuple[Variant, ...]:
        return tuple(
            item.variant for item in self.assessments
            if item.decision is VariantDecision.UNDECIDED
        )

    @property
    def releasable_variants(self) -> tuple[Variant, ...]:
        return tuple(
            item.variant for item in self.assessments
            if item.decision is VariantDecision.RELEASABLE
        )

    @property
    def minimal_recall_scope(self) -> frozenset[str]:
        """最小撤回范围：受影响组件 + 确认携带它的可分发上游组件。"""
        scope: set[str] = set(self.affected_refs)
        for assessment in self.assessments:
            if assessment.decision is not VariantDecision.BLOCKED:
                continue
            for path in assessment.blocking_paths:
                scope.update(edge.source for edge in path)
                scope.update(edge.target for edge in path)
        return frozenset(scope)

    def assessment_for(self, bom_ref: str) -> Optional[VariantAssessment]:
        return next(
            (item for item in self.assessments if item.variant.bom_ref == bom_ref),
            None,
        )


@dataclass
class _Search:
    """单变体的深度优先传播搜索，携带已走边以便输出完整证据链。"""

    graph: dict[str, frozenset[str]]
    policy: EdgePolicy
    enabled_options: frozenset[str]
    affected_refs: frozenset[str]
    blocking_paths: list[tuple[TracedEdge, ...]] = field(default_factory=list)
    undecided_paths: list[tuple[TracedEdge, ...]] = field(default_factory=list)
    cut_edges: list[TracedEdge] = field(default_factory=list)

    def run(self, root: str) -> None:
        self._visit(root, (), frozenset())

    def _visit(self, node: str, path: tuple[TracedEdge, ...], visited: frozenset[str]) -> None:
        if node in self.affected_refs and path:
            self._record_hit(path)
            return
        if node in visited:
            return
        next_visited = visited | {node}
        for target in sorted(self.graph.get(node, ())):
            edge = self.policy.get(node, target)
            outcome = self._classify_edge(edge, node, target)
            if outcome is None:
                continue
            traced, traversable, uncertain = outcome
            next_path = path + (traced,)
            if not traversable:
                self.cut_edges.append(traced)
                continue
            if uncertain:
                suffix = self._traversable_suffix(target, next_visited)
                if suffix is not None:
                    self.undecided_paths.append(next_path + suffix)
                continue
            self._visit(target, next_path, next_visited)

    def _record_hit(self, path: tuple[TracedEdge, ...]) -> None:
        if any(edge.kind is EdgeKind.UNKNOWN for edge in path):
            self.undecided_paths.append(path)
        else:
            self.blocking_paths.append(path)

    def _classify_edge(
        self, edge: Optional[Edge], source: str, target: str,
    ) -> Optional[tuple[TracedEdge, bool, bool]]:
        if edge is None:
            traced = TracedEdge(
                source=source, target=target, kind=EdgeKind.UNKNOWN,
                option=None, reason='edge missing from deployment policy',
            )
            return traced, True, True
        traced = TracedEdge.from_edge(edge)
        if edge.kind is EdgeKind.BUILD:
            return traced, False, False
        if edge.kind is EdgeKind.OPTIONAL:
            if edge.option not in self.enabled_options:
                return traced, False, False
            return traced, True, False
        if edge.kind is EdgeKind.UNKNOWN:
            return traced, True, True
        return traced, True, False

    def _traversable_suffix(
        self, node: str, visited: frozenset[str],
    ) -> Optional[tuple[TracedEdge, ...]]:
        """返回从 ``node`` 到受影响组件的一条可分发边后缀，不存在则返回 ``None``。"""
        if node in self.affected_refs:
            return ()
        if node in visited:
            return None
        next_visited = visited | {node}
        for target in sorted(self.graph.get(node, ())):
            edge = self.policy.get(node, target)
            if edge is not None and edge.kind is EdgeKind.BUILD:
                continue
            if edge is not None and edge.kind is EdgeKind.OPTIONAL \
                    and edge.option not in self.enabled_options:
                continue
            traced = TracedEdge(
                source=node, target=target,
                kind=edge.kind if edge is not None else EdgeKind.UNKNOWN,
                option=edge.option if edge is not None else None,
                reason=edge.reason if edge is not None else 'edge missing from deployment policy',
            )
            suffix = self._traversable_suffix(target, next_visited)
            if suffix is not None:
                return (traced,) + suffix
        return None


class RecallRehearsal:
    """基于 CycloneDX BOM 依赖图执行有限部署选项下的撤回预演。"""

    def __init__(self, bom: Bom, policy: EdgePolicy) -> None:
        self._graph = self._build_graph(bom)
        self._policy = policy

    @staticmethod
    def _build_graph(bom: Bom) -> dict[str, frozenset[str]]:
        graph: dict[str, set[str]] = {}
        for entry in bom.dependencies:
            source = str(entry.ref)
            graph.setdefault(source, set())
            for dependency in entry.dependencies:
                target = str(dependency.ref)
                graph.setdefault(target, set())
                graph[source].add(target)
        return {node: frozenset(targets) for node, targets in graph.items()}

    @property
    def graph(self) -> dict[str, frozenset[str]]:
        return dict(self._graph)

    def run(
        self,
        variants: Sequence[Variant],
        affected_refs: Sequence[str],
    ) -> RehearsalResult:
        affected = frozenset(affected_refs)
        unknown_nodes = affected.difference(self._graph.keys())
        if unknown_nodes:
            raise ValueError(f'affected refs absent from dependency graph: {sorted(unknown_nodes)}')
        unknown_variants = [
            variant.bom_ref for variant in variants
            if variant.bom_ref not in self._graph
        ]
        if unknown_variants:
            raise ValueError(f'variant refs absent from dependency graph: {sorted(unknown_variants)}')
        assessments = tuple(self._assess(variant, affected) for variant in sorted(variants, key=lambda v: v.bom_ref))
        return RehearsalResult(affected_refs=affected, assessments=assessments)

    def _assess(self, variant: Variant, affected_refs: frozenset[str]) -> VariantAssessment:
        search = _Search(
            graph=self._graph,
            policy=self._policy,
            enabled_options=variant.enabled_options,
            affected_refs=affected_refs,
        )
        search.run(variant.bom_ref)
        if search.blocking_paths:
            decision = VariantDecision.BLOCKED
        elif search.undecided_paths:
            decision = VariantDecision.UNDECIDED
        else:
            decision = VariantDecision.RELEASABLE
        return VariantAssessment(
            variant=variant,
            decision=decision,
            reached_affected_refs=self._collect_reached_affected(search),
            blocking_paths=tuple(search.blocking_paths),
            undecided_paths=tuple(search.undecided_paths),
            cut_edges=tuple(search.cut_edges),
        )

    @staticmethod
    def _collect_reached_affected(search: _Search) -> frozenset[str]:
        reached: set[str] = set()
        for path in search.blocking_paths:
            for edge in path:
                if edge.target in search.affected_refs:
                    reached.add(edge.target)
        return frozenset(reached)

    def explain_edge(self, source: str, target: str) -> Optional[Edge]:
        """复核单条边的部署语义，供发布团队判断某版本为何仍可发布。"""
        return self._policy.get(source, target)

    def runtime_paths_to(
        self, variant: Variant, target_ref: str,
    ) -> tuple[tuple[TracedEdge, ...], ...]:
        """枚举变体到指定组件的全部运行期（含已启用选装）路径，供发布复核。"""
        paths: list[tuple[TracedEdge, ...]] = []
        self._collect_runtime_paths(
            variant.bom_ref, target_ref, (), variant.enabled_options, frozenset(), paths,
        )
        return tuple(paths)

    def _collect_runtime_paths(
        self,
        node: str,
        target_ref: str,
        path: tuple[TracedEdge, ...],
        enabled_options: frozenset[str],
        visited: frozenset[str],
        sink: list[tuple[TracedEdge, ...]],
    ) -> None:
        if node == target_ref and path:
            sink.append(path)
            return
        if node in visited:
            return
        next_visited = visited | {node}
        for target in sorted(self._graph.get(node, ())):
            edge = self._policy.get(node, target)
            if edge is None or edge.kind is EdgeKind.BUILD or edge.kind is EdgeKind.UNKNOWN:
                continue
            if edge.kind is EdgeKind.OPTIONAL and edge.option not in enabled_options:
                continue
            self._collect_runtime_paths(
                target, target_ref, path + (TracedEdge.from_edge(edge),),
                enabled_options, next_visited, sink,
            )
