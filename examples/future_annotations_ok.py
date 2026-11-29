from __future__ import annotations

import typing


class TreeNode:
    value: int
    children: list[TreeNode]
    parent: TreeNode | None
    metadata: dict[str, int]


class ExternalRef:
    peer: "TreeNode"


def resolve_annotations(obj):
    # OK: deferred to the wrapper call sites
    return typing.get_type_hints(obj)


# OK: PEP 563 annotations on a local class, all within the safe subset
typing.get_type_hints(TreeNode)

# OK: wrapper resolving a local class whose string forward reference
# stays within the safe type-expression subset
resolve_annotations(ExternalRef)

