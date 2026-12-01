import io

import pytest

import yaml


class OneShotStream:
    def __init__(self, data):
        self.data = data

    def read(self, size=-1):
        if size is None or size < 0:
            chunk, self.data = self.data, ""
            return chunk
        chunk, self.data = self.data[:size], self.data[size:]
        return chunk


class CountingLoader(yaml.SafeLoader):
    def __init__(self, stream):
        super().__init__(stream)


def make_loader():
    class TestLoader(CountingLoader):
        yaml_constructors = CountingLoader.yaml_constructors.copy()

    TestLoader.constructed_device_count = 0

    def construct_device(loader, node):
        TestLoader.constructed_device_count += 1
        return loader.construct_scalar(node)

    TestLoader.add_constructor("!device", construct_device)
    return TestLoader


def test_selects_only_requested_top_level_values_and_shares_aliases():
    Loader = make_loader()
    source = """
shared: &shared {name: camera}
first: *shared
second: *shared
unused: !device ignored
"""

    keys = yaml.list_top_level_keys(source, Loader=Loader)
    assert [(key.name, key.document_index, key.entry_index, key.duplicate)
            for key in keys] == [
        ("shared", 0, 0, False),
        ("first", 0, 1, False),
        ("second", 0, 2, False),
        ("unused", 0, 3, False),
    ]
    assert keys[1].start_mark.line == keys[1].end_mark.line
    assert keys[1].end_mark.column < keys[1].value_start_mark.column

    result = yaml.safe_load_selected(source, [keys[1], keys[2]], Loader=Loader)

    assert result == {
        "first": {"name": "camera"},
        "second": {"name": "camera"},
    }
    assert result["first"] is result["second"]
    assert Loader.constructed_device_count == 0


def test_unseekable_input_uses_explicit_buffered_source():
    Loader = make_loader()
    source = """
shared: &shared [1]
first: *shared
second: *shared
unused: !device ignored
"""

    with yaml.BufferedYAMLSource(OneShotStream(source), max_buffer_size=4096) as buffered:
        keys = yaml.list_top_level_keys(buffered, Loader=Loader)
        result = yaml.safe_load_selected(buffered, [keys[1], keys[2]], Loader=Loader)

    assert result["first"] is result["second"] == [1]
    assert Loader.constructed_device_count == 0


def test_buffer_limit_has_clear_diagnostic():
    with pytest.raises(yaml.SelectiveLoaderError, match="max_buffer_size"):
        yaml.BufferedYAMLSource(OneShotStream("x: y\n"), max_buffer_size=2)


def test_buffer_limit_counts_initial_sample():
    source = OneShotStream("x: y\n")
    with yaml.BufferedYAMLSource(source, max_buffer_size=5) as buffered:
        assert yaml.safe_load_selected(buffered, []) == {}

    with pytest.raises(yaml.SelectiveLoaderError, match="max_buffer_size"):
        yaml.BufferedYAMLSource(OneShotStream("x: y\n"), max_buffer_size=4)


def test_default_buffer_limit_is_enforced_for_unseekable_input():
    with pytest.raises(yaml.SelectiveLoaderError, match="max_buffer_size"):
        yaml.BufferedYAMLSource(OneShotStream("x: " + "y" * (1024 * 1024)))


@pytest.mark.parametrize("empty_stream", [io.StringIO(), io.BytesIO()])
def test_empty_unseekable_source_is_reusable(empty_stream):
    with yaml.BufferedYAMLSource(empty_stream) as buffered:
        assert yaml.list_top_level_keys(buffered) == []
        assert yaml.safe_load_selected(buffered, []) == {}


def test_binary_unseekable_source_is_buffered_and_reusable():
    class OneShotBytes(OneShotStream):
        def __init__(self, data):
            super().__init__(data)
            self.data = data.encode("utf-8")

    with yaml.BufferedYAMLSource(OneShotBytes("selected: value\n")) as buffered:
        keys = yaml.list_top_level_keys(buffered)
        result = yaml.safe_load_selected(buffered, keys)

    assert result == {"selected": "value"}


def test_controlled_temp_directory_allows_input_larger_than_memory_limit(tmp_path):
    Loader = make_loader()
    source = "unused: !device %s\nselected: value\n" % ("x" * 64)

    with yaml.BufferedYAMLSource(
            OneShotStream(source), max_buffer_size=16, temp_dir=str(tmp_path)) as buffered:
        keys = yaml.list_top_level_keys(buffered, Loader=Loader)
        result = yaml.safe_load_selected(buffered, [keys[1]], Loader=Loader)

    assert result == {"selected": "value"}
    assert Loader.constructed_device_count == 0


def test_forward_alias_has_semantic_diagnostic():
    source = """
first: *shared
second: &shared value
"""

    with pytest.raises(yaml.ComposerError) as exc_info:
        yaml.list_top_level_keys(source)

    assert "undefined alias 'shared'" in str(exc_info.value)
    assert "alias must refer to an anchor that appears earlier" in exc_info.value.note


def test_forward_alias_diagnostic_is_also_raised_during_loading():
    source = """
first: *shared
second: &shared value
"""

    with pytest.raises(yaml.ComposerError, match="undefined alias 'shared'"):
        yaml.safe_load_selected(io.StringIO(source), [])


def test_duplicate_titles_are_marked_and_disambiguated_by_entry():
    Loader = make_loader()
    source = """
name: first
name: !device second
selected: kept
"""

    keys = yaml.list_top_level_keys(source, Loader=Loader)
    assert [key.duplicate for key in keys] == [True, True, False]

    first = yaml.safe_load_selected(source, [keys[0], keys[2]], Loader=Loader)
    assert first == {"name": "first", "selected": "kept"}
    assert Loader.constructed_device_count == 0

    second = yaml.safe_load_selected(source, [keys[1]], Loader=Loader)
    assert second == {"name": "second"}
    assert Loader.constructed_device_count == 1

    with pytest.raises(yaml.SelectiveLoaderError, match="duplicate top-level title"):
        yaml.safe_load_selected(source, [keys[0], keys[1]], Loader=Loader)

    with pytest.raises(yaml.SelectiveLoaderError, match="selected more than once"):
        yaml.safe_load_selected(source, [keys[2], keys[2]], Loader=Loader)


def test_merge_source_is_constructed_only_when_reached():
    Loader = make_loader()
    source = """
base: &base {name: !device camera}
unused: !device ignored
target:
  <<: *base
  enabled: true
other: {nested: !device ignored}
"""

    keys = yaml.list_top_level_keys(source, Loader=Loader)
    result = yaml.safe_load_selected(source, [keys[2]], Loader=Loader)

    assert result == {"target": {"name": "camera", "enabled": True}}
    assert Loader.constructed_device_count == 1


def test_all_documents_support_independent_selection():
    Loader = make_loader()
    source = """
first: &shared {name: camera}
selected: *shared
unused: !device ignored
---
first: {name: other}
selected: !device chosen
unused: !device ignored
"""

    with yaml.BufferedYAMLSource(io.StringIO(source)) as buffered:
        all_keys = yaml.list_all_top_level_keys(buffered, Loader=Loader)
        result = list(yaml.safe_load_all_selected(
                buffered, [[all_keys[0][1]], [all_keys[1][1]]], Loader=Loader))

    assert result == [
        {"selected": {"name": "camera"}},
        {"selected": "chosen"},
    ]
    assert Loader.constructed_device_count == 1


def test_libyaml_loader_is_rejected_with_diagnostic():
    if not hasattr(yaml, "CSafeLoader"):
        pytest.skip("LibYAML bindings are not installed")

    with pytest.raises(yaml.SelectiveLoaderError, match="pure-Python SafeLoader"):
        yaml.list_top_level_keys("x: y\n", Loader=yaml.CSafeLoader)


def test_non_safe_loader_is_rejected_before_reading():
    class UnreadStream:
        def read(self, size=-1):
            raise AssertionError("stream should not be read")

    with pytest.raises(yaml.SelectiveLoaderError, match="SafeLoader subclass"):
        yaml.list_top_level_keys(UnreadStream(), Loader=yaml.Loader)


def test_non_mapping_root_has_marked_diagnostic():
    with pytest.raises(yaml.SelectiveLoaderError, match="expected a mapping node"):
        yaml.list_top_level_keys("- one\n- two\n")
