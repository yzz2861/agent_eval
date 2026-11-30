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

"""部署边策略：把 CycloneDX 依赖边映射到运行/构建/选装/未知关系。

CycloneDX 的依赖图本身只描述“依赖于”的有向边，不携带部署语义。
发布团队通过 ``EdgePolicy`` 为每条边补充关系类型，撤回预演据此判断
该边是否会把受影响组件传播进某个变体的部署产物。
"""

from dataclasses import dataclass, field
from enum import Enum
from typing import Optional


class EdgeKind(str, Enum):
    """依赖边与部署产物之间的关系类型。"""

    RUNTIME = 'runtime'
    """运行期依赖：始终进入部署产物，影响沿边无条件传播。"""

    BUILD = 'build'
    """构建期依赖：只在构建时使用，不随产物分发，阻断撤回传播。"""

    OPTIONAL = 'optional'
    """选装依赖：仅当变体启用对应选装项时才进入产物并传播影响。"""

    UNKNOWN = 'unknown'
    """关系未知：无法确认是否分发，命中传播链时让产品保持未决。"""


@dataclass(frozen=True)
class Edge:
    """一条带部署语义的有向依赖边：``source -> target``。"""

    source: str
    target: str
    kind: EdgeKind
    option: Optional[str] = None
    reason: str = ''

    def __post_init__(self) -> None:
        if self.kind is EdgeKind.OPTIONAL and not self.option:
            raise ValueError(f'optional edge {self.source} -> {self.target} requires an option id')


@dataclass(frozen=True)
class Variant:
    """一个可独立发布/禁用的产品变体及其启用的选装项。"""

    bom_ref: str
    product: str
    name: str
    enabled_options: frozenset[str] = field(default_factory=frozenset)


@dataclass(frozen=True)
class EdgePolicy:
    """全部部署边的策略表，按 ``(source, target)`` 索引。"""

    edges: tuple[Edge, ...]
    _index: dict[tuple[str, str], Edge] = field(init=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        index: dict[tuple[str, str], Edge] = {}
        for edge in self.edges:
            key = (edge.source, edge.target)
            if key in index:
                raise ValueError(f'duplicate edge policy for {key}')
            index[key] = edge
        object.__setattr__(self, '_index', index)

    def get(self, source: str, target: str) -> Optional[Edge]:
        return self._index.get((source, target))

    def outgoing(self, source: str) -> tuple[Edge, ...]:
        return tuple(edge for edge in self.edges if edge.source == source)


@dataclass(frozen=True)
class TracedEdge:
    """传播链上被实际走过的一条边，用于结果复核。"""

    source: str
    target: str
    kind: EdgeKind
    option: Optional[str]
    reason: str

    @classmethod
    def from_edge(cls, edge: Edge) -> 'TracedEdge':
        return cls(
            source=edge.source,
            target=edge.target,
            kind=edge.kind,
            option=edge.option,
            reason=edge.reason,
        )
