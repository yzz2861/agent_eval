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

"""撤回预演示例场景。

场景拓扑（箭头表示 CycloneDX ``dependsOn`` 方向：依赖方 -> 被依赖方）::

    product-a-full ----runtime----> core ----runtime----> libcrypto@1.0.0 (受影响)
    product-a-lite ---optional X--> core
    product-b-standard -optional Y-> core
    product-b-edge ---runtime----> core
    product-d-canary --unknown----> plugin-x ----runtime----> libcrypto@1.0.0
    core ----build----> build-toolkit ----build----> libcrypto@1.0.0
    core ----runtime----> libcrypto@2.0.0 (已修复版本)
    plugin-x ----runtime----> libcrypto@1.0.0
    product-a-full ----runtime----> plugin-x

两个产品 ``product-a`` 与 ``product-b`` 共享祖先 ``core``；预演目标是只撤回
真正把受影响 ``libcrypto@1.0.0`` 带进部署产物的变体，而不是封掉整条产品线。
"""

from dataclasses import dataclass

from cyclonedx.model import Property
from cyclonedx.model.bom import Bom
from cyclonedx.model.component import Component, ComponentScope, ComponentType

from .policy import Edge, EdgeKind, EdgePolicy, Variant

AFFECTED_REF = 'libcrypto-1.0.0'
FIXED_REF = 'libcrypto-2.0.0'
CORE_REF = 'core'
PLUGIN_REF = 'plugin-x'
TOOLKIT_REF = 'build-toolkit'

OPTION_PLUGIN_X = 'opt.plugin-x'
OPTION_CRYPTO_V1 = 'opt.crypto-v1'

VARIANT_A_FULL = 'product-a-full'
VARIANT_A_LITE = 'product-a-lite'
VARIANT_B_STANDARD = 'product-b-standard'
VARIANT_B_EDGE = 'product-b-edge'
VARIANT_D_CANARY = 'product-d-canary'


@dataclass(frozen=True)
class Scenario:
    """一次完整预演所需的 BOM、边策略、变体与受影响/修复版本引用。"""

    bom: Bom
    policy: EdgePolicy
    variants: tuple[Variant, ...]
    affected_refs: tuple[str, ...]
    fixed_ref: str


def _component(
    bom_ref: str, name: str, version: str,
    component_type: ComponentType = ComponentType.LIBRARY,
    scope: ComponentScope = ComponentScope.REQUIRED,
) -> Component:
    return Component(
        bom_ref=bom_ref,
        name=name,
        version=version,
        type=component_type,
        scope=scope,
        properties=[Property(name='recall-demo:ref', value=bom_ref)],
    )


def build_bom() -> Bom:
    """构造场景对应的 CycloneDX BOM（组件 + 依赖图）。"""
    libcrypto_v1 = _component(AFFECTED_REF, 'libcrypto', '1.0.0')
    libcrypto_v2 = _component(FIXED_REF, 'libcrypto', '2.0.0')
    build_toolkit = _component(TOOLKIT_REF, 'build-toolkit', '3.4.0', scope=ComponentScope.EXCLUDED)
    plugin_x = _component(PLUGIN_REF, 'plugin-x', '0.9.1', scope=ComponentScope.OPTIONAL)
    core = _component(CORE_REF, 'shared-core', '5.2.0')

    variants = (
        _component(VARIANT_A_FULL, 'product-a', '2026.12-full', ComponentType.APPLICATION),
        _component(VARIANT_A_LITE, 'product-a', '2026.12-lite', ComponentType.APPLICATION),
        _component(VARIANT_B_STANDARD, 'product-b', '2026.12-standard', ComponentType.APPLICATION),
        _component(VARIANT_B_EDGE, 'product-b', '2026.12-edge', ComponentType.APPLICATION),
        _component(VARIANT_D_CANARY, 'product-d', '2026.12-canary', ComponentType.APPLICATION),
    )

    bom = Bom(components=(
        libcrypto_v1, libcrypto_v2, build_toolkit, plugin_x, core, *variants,
    ))

    # 共享祖先 core：运行期默认链接修复版 libcrypto@2.0.0；受影响的 1.0.0
    # 仅经选装边进入，且构建工具链里也出现 1.0.0，但那是构建期关系。
    bom.register_dependency(core, (libcrypto_v2,))
    bom.register_dependency(build_toolkit, (libcrypto_v1,))
    bom.register_dependency(core, (build_toolkit,))
    bom.register_dependency(plugin_x, (libcrypto_v1,))

    # 产品变体到共享祖先/选装件的边。
    bom.register_dependency(variants[0], (core, plugin_x))  # product-a-full
    bom.register_dependency(variants[1], (core,))           # product-a-lite
    bom.register_dependency(variants[2], (core,))           # product-b-standard
    bom.register_dependency(variants[3], (core, plugin_x))  # product-b-edge
    bom.register_dependency(variants[4], (core, plugin_x))  # product-d-canary
    return bom


def build_policy() -> EdgePolicy:
    """为 BOM 中的每条依赖边补充运行/构建/选装/未知部署语义。"""
    return EdgePolicy(edges=(
        Edge(CORE_REF, FIXED_REF, EdgeKind.RUNTIME,
             reason='shared-core 默认运行期链接已修复的 libcrypto 2.0.0'),
        Edge(CORE_REF, TOOLKIT_REF, EdgeKind.BUILD,
             reason='构建工具链不进入部署产物'),
        Edge(TOOLKIT_REF, AFFECTED_REF, EdgeKind.BUILD,
             reason='构建期静态分析使用的受影响版本，不随产物分发'),
        Edge(PLUGIN_REF, AFFECTED_REF, EdgeKind.RUNTIME,
             reason='plugin-x 运行期加载受影响的 libcrypto 1.0.0'),
        Edge(VARIANT_A_FULL, CORE_REF, EdgeKind.RUNTIME,
             reason='完整版始终打包共享内核'),
        Edge(VARIANT_A_FULL, PLUGIN_REF, EdgeKind.OPTIONAL, option=OPTION_PLUGIN_X,
             reason='完整版启用 plugin-x 选装项'),
        Edge(VARIANT_A_LITE, CORE_REF, EdgeKind.OPTIONAL, option=OPTION_CRYPTO_V1,
             reason='精简版未启用加密选装，不接入共享内核的受影响链路'),
        Edge(VARIANT_B_STANDARD, CORE_REF, EdgeKind.OPTIONAL, option=OPTION_CRYPTO_V1,
             reason='标准版未启用加密选装，是其仍可发布的关键切断边'),
        Edge(VARIANT_B_EDGE, CORE_REF, EdgeKind.RUNTIME,
             reason='边缘版强制接入共享内核并启用受影响选装'),
        Edge(VARIANT_B_EDGE, PLUGIN_REF, EdgeKind.OPTIONAL, option=OPTION_PLUGIN_X,
             reason='边缘版捆绑 plugin-x'),
        Edge(VARIANT_D_CANARY, CORE_REF, EdgeKind.OPTIONAL, option=OPTION_CRYPTO_V1,
             reason='灰度产品的共享内核接入通过未启用的加密选装'),
        Edge(VARIANT_D_CANARY, PLUGIN_REF, EdgeKind.UNKNOWN,
             reason='灰度产品到 plugin-x 的接入关系尚未完成 SCA 确认'),
    ))


def build_variants() -> tuple[Variant, ...]:
    """声明每个变体启用的选装项（有限部署选项）。"""
    return (
        Variant(VARIANT_A_FULL, 'product-a', 'full', frozenset({OPTION_PLUGIN_X})),
        Variant(VARIANT_A_LITE, 'product-a', 'lite', frozenset()),
        Variant(VARIANT_B_STANDARD, 'product-b', 'standard', frozenset()),
        Variant(VARIANT_B_EDGE, 'product-b', 'edge', frozenset({OPTION_PLUGIN_X})),
        Variant(VARIANT_D_CANARY, 'product-d', 'canary', frozenset()),
    )


def build_scenario() -> Scenario:
    return Scenario(
        bom=build_bom(),
        policy=build_policy(),
        variants=build_variants(),
        affected_refs=(AFFECTED_REF,),
        fixed_ref=FIXED_REF,
    )
