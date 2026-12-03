"""Alias module for yaml.node_edit (node-level merge-aware editing)."""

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
)

__all__ = [
    'NodeEditError', 'NodeEditor', 'Attribution', 'EditReport', 'EditResult',
    'SourceRef', 'parse_path', 'format_path', 'attribute_path',
    'locate_override', 'edit_node', 'edit_yaml', 'node_edit', 'edit',
    'apply_node_edits', 'patch_yaml', 'edit_nodes', 'YamlNodeEditor',
    'YAMLEditor', 'NodeEdit',
]
