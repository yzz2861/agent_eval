import yaml
from yaml.constructor import SafeConstructor


class Duration:
    def __init__(self, value):
        self.value = value


def construct_duration(loader, node):
    return Duration(loader.construct_scalar(node))


class BusinessLoader(yaml.SafeLoader):
    pass


BusinessLoader.add_constructor(None, SafeConstructor.construct_scalar)


def make_loader(stream, *rules):
    loader = BusinessLoader(stream)
    for path in rules:
        loader.add_path_constructor(path, construct_duration, tag="!Duration")
    return loader


def test_path_constructor_is_scoped_to_loader_instance():
    stream = """
allowed:
  timeout: !Duration 30s
standard:
  timeout: !Duration 15s
"""

    enabled = make_loader(stream, ("allowed", "timeout"))
    disabled = make_loader(stream)

    enabled_data = enabled.get_single_data()
    disabled_data = disabled.get_single_data()

    assert isinstance(enabled_data["allowed"]["timeout"], Duration)
    assert enabled_data["standard"]["timeout"] == "15s"
    assert disabled_data["allowed"]["timeout"] == "30s"
    assert disabled_data["standard"]["timeout"] == "15s"


def test_path_constructor_supports_sequence_and_wildcard_paths():
    stream = """
items:
  - !Duration 1s
  - !Duration 2s
named:
  first: !Duration 3s
  second: !Duration 4s
"""

    loader = make_loader(stream, ("items", 0), ("named", None))
    data = loader.get_single_data()

    assert isinstance(data["items"][0], Duration)
    assert data["items"][1] == "2s"
    assert isinstance(data["named"]["first"], Duration)
    assert isinstance(data["named"]["second"], Duration)


def test_path_constructor_aliases_share_results_for_matching_paths():
    stream = """
settings:
  timeout: &timeout !Duration 30s
other:
  timeout: *timeout
"""

    loader = make_loader(stream, (None, "timeout"))
    data = loader.get_single_data()

    assert data["settings"]["timeout"] is data["other"]["timeout"]
    assert isinstance(data["other"]["timeout"], Duration)


def test_standard_aliases_still_share_results_without_path_rules():
    stream = """
settings:
  values: &values
    timeout: 30s
  same_values: *values
"""

    loader = make_loader(stream)
    data = loader.get_single_data()

    assert data["settings"]["values"] is data["settings"]["same_values"]


def test_path_constructor_distinguishes_aliases_at_different_paths():
    stream = """
settings:
  timeout: &timeout !Duration 30s
standard:
  timeout: *timeout
"""

    loader = make_loader(stream, ("settings", "timeout"))
    data = loader.get_single_data()

    assert isinstance(data["settings"]["timeout"], Duration)
    assert data["standard"]["timeout"] == "30s"
    assert data["settings"]["timeout"] is not data["standard"]["timeout"]


def test_path_constructor_reuses_matching_result_when_alias_is_first():
    stream = """
source: &timeout !Duration 30s
standard:
  timeout: *timeout
settings:
  timeout: *timeout
"""

    loader = make_loader(stream, (None, "timeout"))
    data = loader.get_single_data()

    assert data["standard"]["timeout"] is data["settings"]["timeout"]
    assert isinstance(data["settings"]["timeout"], Duration)


def test_path_constructor_rules_apply_to_every_document_but_caches_reset():
    stream = """
allowed:
  timeout: !Duration 10s
---
allowed:
  timeout: !Duration 20s
"""

    loader = make_loader(stream, ("allowed", "timeout"))
    first = loader.get_data()
    second = loader.get_data()

    assert first["allowed"]["timeout"].value == "10s"
    assert second["allowed"]["timeout"].value == "20s"
    assert first["allowed"]["timeout"] is not second["allowed"]["timeout"]
