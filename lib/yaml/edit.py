"""Compatibility submodule for the optional node-level editing API.

The implementation lives in yaml.node_edit; this module re-exports the same
public surface so callers can use either yaml.node_edit or yaml.edit as an
entry point.
"""

import sys
import types

from .node_edit import (  # noqa: F401
    NodeEditError,
    NodeEditor,
    Attribution,
    EditReport,
    EditResult,
    SourceRef,
    parse_path,
    format_path,
    attribute_path,
    locate_override,
    edit_node,
    edit_yaml,
    node_edit,
    edit,
    apply_node_edits,
    patch_yaml,
    edit_nodes,
    YamlNodeEditor,
    YAMLEditor,
    NodeEdit,
    requests_from_edits,
)

__all__ = [
    'NodeEditError', 'NodeEditor', 'Attribution', 'EditReport', 'EditResult',
    'SourceRef', 'parse_path', 'format_path', 'attribute_path',
    'locate_override', 'edit_node', 'edit_yaml', 'node_edit', 'edit',
    'apply_node_edits', 'patch_yaml', 'edit_nodes', 'YamlNodeEditor',
    'YAMLEditor', 'NodeEdit', 'requests_from_edits',
]


class _CallableEditModule(types.ModuleType):
    """Allow yaml.edit(source, edits) while keeping module attributes."""

    def __call__(self, source, edits=None, value=None, **kwargs):
        from .node_edit import _UNSET, edit_node
        if value is None:
            return edit_node(source, edits, _UNSET, **kwargs)
        return edit_node(source, edits, value, **kwargs)


sys.modules[__name__].__class__ = _CallableEditModule
