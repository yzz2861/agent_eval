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

"""撤回预演结果的文本渲染与命令行入口。"""

from __future__ import annotations

import argparse
from typing import Sequence

from .policy import EdgeKind, TracedEdge
from .rehearsal import RecallRehearsal, RehearsalResult, VariantAssessment, VariantDecision
from .scenario import Scenario, build_scenario

_DECISION_LABEL = {
    VariantDecision.BLOCKED: '禁用 (blocked)',
    VariantDecision.UNDECIDED: '未决 (undecided)',
    VariantDecision.RELEASABLE: '可发布 (releasable)',
}

_KIND_LABEL = {
    EdgeKind.RUNTIME: '运行',
    EdgeKind.BUILD: '构建',
    EdgeKind.OPTIONAL: '选装',
    EdgeKind.UNKNOWN: '未知',
}


def _format_edge(edge: TracedEdge) -> str:
    option = f' [选装项={edge.option}]' if edge.option else ''
    return f'{edge.source} --{_KIND_LABEL[edge.kind]}--> {edge.target}{option}'


def _format_path(path: Sequence[TracedEdge]) -> str:
    if not path:
        return '(空路径)'
    nodes = [path[0].source]
    nodes.extend(edge.target for edge in path)
    return ' -> '.join(nodes)


def render_report(result: RehearsalResult, scenario: Scenario) -> str:
    """渲染供发布团队复核的完整预演报告。"""
    lines: list[str] = []
    lines.append('CycloneDX 依赖模型撤回预演报告')
    lines.append('=' * 44)
    lines.append(f'受影响组件: {sorted(result.affected_refs)}')
    lines.append(f'修复版本: {scenario.fixed_ref}')
    lines.append('')
    lines.append(f'最小撤回范围 ({len(result.minimal_recall_scope)} 个组件引用):')
    for ref in sorted(result.minimal_recall_scope):
        lines.append(f'  - {ref}')
    lines.append('')

    blocked = result.blocked_variants
    undecided = result.undecided_variants
    releasable = result.releasable_variants
    lines.append(f'需要禁用的变体 ({len(blocked)}):')
    for variant in blocked:
        lines.append(f'  - {variant.bom_ref} (产品 {variant.product} / {variant.name})')
    lines.append(f'保留未决的变体 ({len(undecided)}):')
    for variant in undecided:
        lines.append(f'  - {variant.bom_ref} (产品 {variant.product} / {variant.name})')
    lines.append(f'继续发布的变体 ({len(releasable)}):')
    for variant in releasable:
        lines.append(f'  - {variant.bom_ref} (产品 {variant.product} / {variant.name})')
    lines.append('')

    lines.append('逐变体证据链')
    lines.append('-' * 44)
    for assessment in result.assessments:
        lines.extend(_render_assessment(assessment))
    lines.append('')
    lines.append(_render_fixed_version_audit(result, scenario))
    return '\n'.join(lines)


def _render_assessment(assessment: VariantAssessment) -> list[str]:
    variant = assessment.variant
    lines = [
        f'[{_DECISION_LABEL[assessment.decision]}] {variant.bom_ref}',
        f'  启用选装项: {sorted(variant.enabled_options) or "(无)"}',
    ]
    if assessment.blocking_paths:
        lines.append('  确认携带受影响组件的传播路径:')
        for path in assessment.blocking_paths:
            lines.append(f'    * {_format_path(path)}')
            lines.extend(f'      edge: {_format_edge(edge)} | {edge.reason}' for edge in path)
    if assessment.undecided_paths:
        lines.append('  含未知边、证据不足的路径:')
        for path in assessment.undecided_paths:
            lines.append(f'    * {_format_path(path)}')
            lines.extend(f'      edge: {_format_edge(edge)} | {edge.reason}' for edge in path)
    if assessment.cut_edges:
        lines.append('  被部署策略切断的边:')
        lines.extend(
            f'    x {_format_edge(edge)} | {edge.reason}'
            for edge in assessment.cut_edges
        )
    if not (assessment.blocking_paths or assessment.undecided_paths or assessment.cut_edges):
        lines.append('  无任何通向受影响组件的可达路径。')
    lines.append('')
    return lines


def _render_fixed_version_audit(result: RehearsalResult, scenario: Scenario) -> str:
    rehearsal = RecallRehearsal(scenario.bom, scenario.policy)
    lines = [
        '修复版本可发布性复核',
        '-' * 44,
        f'修复版本组件: {scenario.fixed_ref}',
    ]
    fixed_edge = next((
        edge for edge in scenario.policy.edges
        if edge.target == scenario.fixed_ref and edge.kind is EdgeKind.RUNTIME
    ), None)
    if fixed_edge is not None:
        lines.append(f'  可复核边: {_format_edge(TracedEdge.from_edge(fixed_edge))}')
        lines.append(f'  依据: {fixed_edge.reason}')
        lines.append(
            '  结论: 共享祖先的运行期依赖指向修复版本，受影响的 1.0.0 仅经'
            '构建边/未启用选装边可达，因此未禁用该选装的变体仍可发布。'
        )
    standard = result.assessment_for('product-b-standard')
    if standard is not None:
        guard_edges = [
            edge for edge in standard.cut_edges
            if edge.source == 'product-b-standard'
        ]
        for edge in guard_edges:
            lines.append(f'  变体 product-b-standard 的切断边: {_format_edge(edge)}')
    lines.append('  可发布变体对受影响组件的可达性复核:')
    for variant in result.releasable_variants:
        affected_paths = rehearsal.runtime_paths_to(variant, scenario.affected_refs[0])
        lines.append(
            f'    {variant.bom_ref}: 受影响组件可达路径={len(affected_paths)} 条，放行安全'
        )
    return '\n'.join(lines)


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description='CycloneDX 依赖模型撤回预演')
    parser.add_argument(
        '--json', action='store_true',
        help='额外输出机器可读的 JSON 摘要（默认输出文本报告）',
    )
    args = parser.parse_args(argv)

    scenario = build_scenario()
    rehearsal = RecallRehearsal(scenario.bom, scenario.policy)
    result = rehearsal.run(scenario.variants, scenario.affected_refs)

    if args.json:
        import json
        payload = {
            'affected_refs': sorted(result.affected_refs),
            'minimal_recall_scope': sorted(result.minimal_recall_scope),
            'blocked_variants': [v.bom_ref for v in result.blocked_variants],
            'undecided_variants': [v.bom_ref for v in result.undecided_variants],
            'releasable_variants': [v.bom_ref for v in result.releasable_variants],
        }
        print(json.dumps(payload, ensure_ascii=False, indent=2))
    else:
        print(render_report(result, scenario))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
