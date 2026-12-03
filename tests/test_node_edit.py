from __future__ import annotations

import json

import pytest

import yaml
from yaml import EditReport, EditResult, NodeEditor, edit_node
from yaml.node_edit import NodeEditor as NodeEditorFromModule
from yaml.node_edit import attribute_path, format_path, parse_path


WORKERS_MAPPING = """
# on-call worker configuration
defaults: &worker_defaults
  timeout: 30
  retries: 3

workers:
  worker1:
    <<: *worker_defaults
    name: api
  worker2:
    <<: *worker_defaults
    name: web
"""

WORKERS_SEQUENCE = """
defaults: &d
  timeout: 10
workers:
  - name: first
    <<: *d
  - name: second
    <<: *d
"""

UNKNOWN_TAG_SOURCE = """
base: &b
  timeout: 5
custom: !custom.widget
  payload:
    x: 1
workers:
  w1:
    <<: *b
  w2:
    <<: *b
"""

TYPE_MISMATCH_SOURCE = """
a: 5
workers:
  w1: {<<: &d {timeout: 1}}
"""

DUP_KEY_SOURCE = """
w:
  timeout: 1
  timeout: 2
"""

SIMPLE_W_SOURCE = """
w:
  a: 1
"""

SCALAR_A_SOURCE = """
a: 1
"""

ANCHOR_DIRECT_SOURCE = """
defaults: &d
  timeout: 30
w:
  <<: *d
"""

NESTED_MERGE_SOURCE = """
base: &base
  workers:
    worker1: {timeout: 30}
    worker2: {timeout: 30}
overrides:
  <<: *base
"""


def walk_nodes(node):
    yield node
    if isinstance(node, yaml.MappingNode):
        for key_node, value_node in node.value:
            yield from walk_nodes(key_node)
            yield from walk_nodes(value_node)
    elif isinstance(node, yaml.SequenceNode):
        for child in node.value:
            yield from walk_nodes(child)


def test_entry_points_and_callable_modules():
    assert NodeEditor is NodeEditorFromModule
    assert yaml.NodeEditor is NodeEditor
    # The yaml.node_edit / yaml.edit names are modules that also act as the
    # functional entry point.
    assert callable(yaml.node_edit)
    assert yaml.node_edit.NodeEditor is NodeEditor
    assert callable(yaml.edit)
    assert yaml.edit.NodeEditor is NodeEditor
    result = yaml.node_edit(WORKERS_MAPPING, "workers.worker2.timeout", 5)
    assert isinstance(result, EditResult)
    data = yaml.safe_load(result)
    assert data["workers"]["worker2"]["timeout"] == 5
    assert data["workers"]["worker1"]["timeout"] == 30
    assert isinstance(result.report, EditReport)


def test_parse_and_format_path():
    assert parse_path("a.b.c") == ("a", "b", "c")
    assert parse_path("workers[0].timeout") == ("workers", 0, "timeout")
    assert parse_path(["workers", "worker1", "timeout"]) == (
        "workers", "worker1", "timeout")
    assert format_path(("workers", 0, "timeout")) == "workers[0].timeout"
    assert format_path(("workers", "worker1", "timeout")) == (
        "workers.worker1.timeout")
    with pytest.raises(yaml.NodeEditError):
        parse_path("")


def test_attribute_locates_override_in_worker_mapping():
    editor = NodeEditor(WORKERS_MAPPING)
    attribution = editor.attribute("workers.worker1.timeout")
    assert attribution.status == "override"
    assert attribution.action == "insert-explicit"
    assert attribution.anchor == "worker_defaults"
    assert attribution.shared is False
    assert attribution.path_text == "workers.worker1.timeout"
    assert attribution.write_key.value == "timeout"
    assert any(ref.anchor == "worker_defaults"
               for ref in attribution.provenance)
    # Read-only attribution must not change the serialized tree.
    before = editor.to_yaml()
    editor.attribute("workers.worker1.timeout")
    assert editor.to_yaml() == before


def test_attribute_path_functional_entry():
    attribution = attribute_path(WORKERS_MAPPING, "workers.worker1.timeout")
    assert attribution.status == "override"
    assert attribution.anchor == "worker_defaults"
    assert attribution.write_key.value == "timeout"
    json.dumps(attribution.to_dict())


def test_edit_first_mapping_worker_keeps_shared_anchor_default():
    editor = NodeEditor(WORKERS_MAPPING)
    report = editor.edit({"workers.worker1.timeout": 60})
    assert report.unresolved == []
    assert report.ambiguous == []
    assert len(report.applied) == 1
    assert report.attributions[0].status == "override"
    text = editor.to_yaml()

    loaded = yaml.safe_load(text)
    assert loaded["workers"]["worker1"]["timeout"] == 60
    assert loaded["workers"]["worker1"]["retries"] == 3
    # The other inheriting worker reloads with the original shared value.
    assert loaded["workers"]["worker2"]["timeout"] == 30
    assert loaded["workers"]["worker2"]["retries"] == 3
    # The anchored default itself is unchanged.
    assert loaded["defaults"]["timeout"] == 30
    assert loaded["defaults"]["retries"] == 3
    assert "timeout: 30" in text


def test_functional_edit_node_positional_and_mapping_forms():
    result = edit_node(WORKERS_MAPPING, "workers.worker1.timeout", 45)
    assert isinstance(result, str)
    assert result.report.unresolved == []
    loaded = yaml.safe_load(result)
    assert loaded["workers"]["worker1"]["timeout"] == 45
    assert loaded["workers"]["worker2"]["timeout"] == 30
    assert loaded["defaults"]["timeout"] == 30

    result_batch = edit_node(WORKERS_MAPPING, {
        "workers.worker2.timeout": 9,
    })
    loaded_batch = yaml.safe_load(result_batch)
    assert loaded_batch["workers"]["worker2"]["timeout"] == 9
    assert loaded_batch["workers"]["worker1"]["timeout"] == 30


def test_edit_accepts_bytes_source():
    result = edit_node(WORKERS_MAPPING.encode("utf-8"),
                       {"workers.worker1.timeout": 3})
    assert yaml.safe_load(result)["workers"]["worker1"]["timeout"] == 3


def test_edit_first_sequence_worker_by_index():
    result = edit_node(WORKERS_SEQUENCE, "workers[0].timeout", 77)
    assert result.report.unresolved == []
    data = yaml.safe_load(result)
    assert data["workers"][0]["timeout"] == 77
    assert data["workers"][0]["name"] == "first"
    assert data["workers"][1]["timeout"] == 10
    assert data["workers"][1]["name"] == "second"
    assert data["defaults"]["timeout"] == 10


def test_unknown_tag_keeps_node_representation():
    editor = NodeEditor(UNKNOWN_TAG_SOURCE)
    custom_before = next(
        node for node in walk_nodes(editor.root)
        if isinstance(node, yaml.MappingNode) and node.tag == "!custom.widget")
    report = editor.edit({"workers.w1.timeout": 12})
    assert report.unresolved == []

    custom_after = next(
        node for node in walk_nodes(editor.root)
        if isinstance(node, yaml.MappingNode) and node.tag == "!custom.widget")
    # The unknown-tagged node is the same node object with its representation.
    assert custom_after is custom_before
    assert custom_after.value[0][0].value == "payload"
    tags = [node.tag for node in walk_nodes(editor.root)
            if isinstance(node, yaml.Node)]
    assert "!custom.widget" in tags

    text = editor.to_yaml()
    assert "!custom.widget" in text
    # Worker values remain attributable at node level after round-trip.
    assert NodeEditor(text).attribute(
        "workers.w1.timeout").current_node.value == "12"
    assert NodeEditor(text).attribute(
        "workers.w2.timeout").current_node.value == "5"

    class CustomTagLoader(yaml.SafeLoader):
        pass

    CustomTagLoader.add_constructor(
        "!custom.widget",
        lambda loader, node: loader.construct_mapping(node))
    data = yaml.load(text, Loader=CustomTagLoader)
    assert data["custom"]["payload"]["x"] == 1
    assert data["workers"]["w1"]["timeout"] == 12
    assert data["workers"]["w2"]["timeout"] == 5
    assert data["base"]["timeout"] == 5


def test_passing_node_value_preserves_its_tag():
    custom_value = yaml.ScalarNode("!weird.tag", "kept", style=None)
    result = edit_node(SIMPLE_W_SOURCE, {"w.a": custom_value})
    assert "!weird.tag" in str(result)
    reparsed = yaml.compose(str(result), Loader=yaml.SafeLoader)
    tagged = next(
        node for node in walk_nodes(reparsed)
        if isinstance(node, yaml.ScalarNode) and node.tag == "!weird.tag")
    assert tagged.value == "kept"
    assert result.root is not None
    replaced = result.report.get("w.a")
    assert replaced.applied is True
    assert replaced.value_node is custom_value
    assert isinstance(replaced.value_node, yaml.ScalarNode)
    assert replaced.value_node.tag == "!weird.tag"


def test_unattributable_type_mismatch_is_reported_and_skipped():
    result = edit_node(TYPE_MISMATCH_SOURCE, {"a.b.c": 1})
    assert result.report.unresolved == ["a.b.c"]
    assert result.report.invalid == ["a.b.c"]
    attribution = result.report.get("a.b.c")
    assert attribution.status == "invalid"
    assert attribution.applied is False
    # The untouched document still loads with the original scalar.
    assert yaml.safe_load(str(result))["a"] == 5


def test_duplicate_key_is_reported_ambiguous():
    result = edit_node(DUP_KEY_SOURCE, {"w.timeout": 9})
    assert result.report.ambiguous == ["w.timeout"]
    assert result.report.unresolved == ["w.timeout"]
    attribution = result.report.get("w.timeout")
    assert attribution.status == "ambiguous"
    assert attribution.applied is False
    # No override pair was inserted; reload keeps last-wins duplicate value.
    assert yaml.safe_load(str(result))["w"]["timeout"] == 2


def test_nested_merge_prefix_creates_shadow_chain():
    result = edit_node(NESTED_MERGE_SOURCE, {
        "overrides.workers.worker1.timeout": 60,
    })
    assert result.report.unresolved == []
    data = yaml.safe_load(str(result))
    assert data["overrides"]["workers"]["worker1"]["timeout"] == 60
    assert data["overrides"]["workers"]["worker2"]["timeout"] == 30
    assert data["base"]["workers"]["worker1"]["timeout"] == 30
    assert data["base"]["workers"]["worker2"]["timeout"] == 30


def test_batch_keeps_good_edit_and_reports_bad_path():
    editor = NodeEditor(WORKERS_MAPPING)
    report = editor.edit({
        "workers.worker1.timeout": 11,
        "workers.worker1.timeout.bad": 1,
    })
    assert len(report.applied) == 1
    assert report.unresolved == ["workers.worker1.timeout.bad"]
    data = yaml.safe_load(editor.to_yaml())
    assert data["workers"]["worker1"]["timeout"] == 11
    assert data["workers"]["worker2"]["timeout"] == 30


def test_strict_mode_raises_for_unresolved_path():
    editor = NodeEditor(SCALAR_A_SOURCE)
    with pytest.raises(yaml.NodeEditError):
        editor.edit({"a.b": 2}, strict=True)


def test_node_tree_in_place_mutation_and_serialize():
    root = yaml.compose(SIMPLE_W_SOURCE, Loader=yaml.SafeLoader)
    result = edit_node(root, "w.a", 42)
    assert result.root is root
    output = yaml.serialize(root)
    assert yaml.safe_load(output) == {"w": {"a": 42}}


def test_direct_anchor_edit_is_flagged_shared_but_applied():
    editor = NodeEditor(ANCHOR_DIRECT_SOURCE)
    attribution = editor.set("defaults.timeout", 7)
    assert attribution.applied is True
    assert attribution.shared is True
    assert attribution.anchor == "d"
    data = yaml.safe_load(editor.to_yaml())
    assert data["defaults"]["timeout"] == 7
    assert data["w"]["timeout"] == 7
    assert any("anchor-shared" in warning for warning in editor.report.warnings)


def test_save_to_file_roundtrip(tmp_path):
    editor = NodeEditor(WORKERS_MAPPING)
    editor.edit({"workers.worker1.timeout": 21})
    target = tmp_path / "workers.yaml"
    editor.save(str(target))
    data = yaml.safe_load(target.read_text(encoding="utf-8"))
    assert data["workers"]["worker1"]["timeout"] == 21
    assert data["workers"]["worker2"]["timeout"] == 30
