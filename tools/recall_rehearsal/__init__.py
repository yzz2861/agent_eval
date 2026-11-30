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

"""有限部署选项下的组件撤回预演。

本包基于 CycloneDX 依赖图（``Bom.dependencies``）做撤回影响分析：

* 边按运行/构建/选装/未知关系分类，只有会进入部署产物的边才参与传播；
* 选装边仅在对应变体显式启用该选装项时才传播；
* 通向受影响组件的路径上一旦出现未知边，对应产品保留为“未决”而不是放行；
* 输出最小撤回范围、需要禁用的变体以及可逐条复核的传播边证据。
"""

from .policy import EdgeKind
from .rehearsal import RecallRehearsal, RehearsalResult, VariantDecision

__all__ = [
    'EdgeKind',
    'RecallRehearsal',
    'RehearsalResult',
    'VariantDecision',
]
