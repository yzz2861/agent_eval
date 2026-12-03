import io
import sys

import pytest

import yaml
from yaml import SafeLoader
from yaml.projection import (
    ALIAS_INLINE,
    DUPLICATE_ERROR,
    DUPLICATE_FIRST_WINS,
    DUPLICATE_LAST_WINS,
    IDENTITY_RELOADED,
    IDENTITY_SOURCE,
    PathResolutionError,
    ProjectionError,
    main,
    navigate_data,
    parse_business_path,
    project_file,
    project_yaml,
    resolve_path,
)


BUILD_YAML = """
version: 1
x-deploy-defaults: &deploy-defaults
  image: registry.example.com/app:latest
  replicas: 2
  resources:
    cpu: 500m
x-common-env: &common-env
  LOG_LEVEL: info
  REGION: cn-east
build:
  ci-image: builder-image
  steps: [compile, test]
jobs:
  build-image:
    image: builder
    script: make build
  deploy-prod:
    <<: *deploy-defaults
    environment: production
    env:
      <<: *common-env
      EXTRA: "yes"
  deploy-staging:
    <<: *deploy-defaults
    environment: staging
    replicas: 1
  lint:
    image: linter
"""

SHARED_ALIAS_YAML = """
shared: &shared
  retries: 3
  timeout: 10
jobs:
  a:
    cfg: *shared
    name: a
  b:
    cfg: *shared
    name: b
  c:
    name: c
"""

CYCLE_YAML = """
jobs:
  deploy: &deploy
    name: cyclic
    self: *deploy
  other:
    x: 1
"""

DUP_KEYS_YAML = """
jobs:
  d:
    name: first
    name: second
    keep: 1
  e:
    name: e
"""

DUP_LOOKUP_YAML = """
jobs:
  d:
    name: first
    name: second
"""

CLEAN_KEYS_YAML = """
jobs:
  d:
    a: 1
    b: 2
"""

UNICODE_YAML = """
jobs:
  deploy:
    label: 部署服务
"""


def load_with_original_safe_loader(text):
    # The result is independently read with the stock yaml.SafeLoader.
    return yaml.load(text, SafeLoader)


def test_parse_business_path_forms():
    assert parse_business_path("jobs.deploy-prod") == ("jobs", "deploy-prod")
    assert parse_business_path("jobs['deploy.prod']") == ("jobs", "deploy.prod")
    assert parse_business_path('jobs["deploy prod"]') == ("jobs", "deploy prod")
    assert parse_business_path("items[0]") == ("items", 0)
    assert parse_business_path("items[-1]") == ("items", -1)
    assert parse_business_path("$ .jobs".replace(" ", "")) == ("jobs",)
    assert parse_business_path(("jobs", "deploy")) == ("jobs", "deploy")
    assert parse_business_path(["jobs", 0]) == ("jobs", 0)
    with pytest.raises(PathResolutionError):
        parse_business_path("jobs[0")


def test_resolve_path_against_node_tree():
    loader = SafeLoader(BUILD_YAML)
    try:
        root = loader.get_single_node()
    finally:
        loader.dispose()
    jobs_node = resolve_path(root, ("jobs",))
    deploy_node = resolve_path(root, ("jobs", "deploy-prod"))
    key_index = [k.value for k, _ in jobs_node.value].index("deploy-prod")
    assert deploy_node is jobs_node.value[key_index][1]
    with pytest.raises(PathResolutionError):
        resolve_path(root, ("jobs", "missing"))
    with pytest.raises(PathResolutionError):
        resolve_path(root, ("version", "deep"))


def test_duplicate_key_path_lookup_uses_last_occurrence():
    loader = SafeLoader(DUP_LOOKUP_YAML)
    try:
        root = loader.get_single_node()
    finally:
        loader.dispose()
    target = resolve_path(root, ("jobs", "d"))
    name_values = [v.value for k, v in target.value if k.value == "name"]
    assert name_values == ["first", "second"]


def test_projection_trims_unrelated_jobs_and_sections():
    result = project_yaml(BUILD_YAML, ["jobs.deploy-prod", "jobs.deploy-staging"])

    assert result.paths == ("jobs.deploy-prod", "jobs.deploy-staging")
    assert "build-image" not in result.text
    assert "make build" not in result.text
    assert "linter" not in result.text
    assert "ci-image" not in result.text
    assert "x-deploy-defaults" not in result.text
    assert "x-common-env" not in result.text
    # The still-necessary anchor object is carried and the graph is wired.
    assert "&deploy-defaults" in result.text
    assert "*deploy-defaults" in result.text

    doc = load_with_original_safe_loader(result.text)
    assert list(doc.keys()) == ["jobs"]
    assert set(doc["jobs"].keys()) == {"deploy-prod", "deploy-staging"}

    prod = doc["jobs"]["deploy-prod"]
    staging = doc["jobs"]["deploy-staging"]
    assert prod["image"] == "registry.example.com/app:latest"
    assert prod["replicas"] == 2
    assert prod["resources"] == {"cpu": "500m"}
    assert prod["environment"] == "production"
    assert prod["env"] == {
        "LOG_LEVEL": "info",
        "REGION": "cn-east",
        "EXTRA": "yes",
    }
    assert staging["environment"] == "staging"
    assert staging["replicas"] == 1
    assert staging["image"] == prod["image"]


def test_single_selection_inlines_single_use_referenced_mapping():
    result = project_yaml(BUILD_YAML, ["jobs.deploy-prod"])
    doc = load_with_original_safe_loader(result.text)
    prod = doc["jobs"]["deploy-prod"]
    assert prod["image"] == "registry.example.com/app:latest"
    assert prod["env"]["LOG_LEVEL"] == "info"
    assert result.reloaded_target("jobs.deploy-prod") == prod


def test_alias_graph_sharing_preserved_across_jobs():
    result = project_yaml(SHARED_ALIAS_YAML, ["jobs.a", "jobs.b"])
    assert "&shared" in result.text
    assert "*shared" in result.text

    doc = load_with_original_safe_loader(result.text)
    first_cfg = doc["jobs"]["a"]["cfg"]
    second_cfg = doc["jobs"]["b"]["cfg"]
    assert first_cfg == {"retries": 3, "timeout": 10}
    assert first_cfg is second_cfg
    assert "c" not in doc["jobs"]


def test_alias_inline_expands_to_independent_copies():
    result = project_yaml(
        SHARED_ALIAS_YAML, ["jobs.a", "jobs.b"], aliases=ALIAS_INLINE
    )
    assert "&shared" not in result.text
    assert "*shared" not in result.text

    doc = load_with_original_safe_loader(result.text)
    first_cfg = doc["jobs"]["a"]["cfg"]
    second_cfg = doc["jobs"]["b"]["cfg"]
    assert first_cfg == second_cfg == {"retries": 3, "timeout": 10}
    assert first_cfg is not second_cfg


def test_cycle_is_preserved_and_reloads_to_cyclic_graph():
    result = project_yaml(CYCLE_YAML, ["jobs.deploy"])
    assert "&deploy" in result.text
    assert "*deploy" in result.text

    doc = load_with_original_safe_loader(result.text)
    target = doc["jobs"]["deploy"]
    assert target["name"] == "cyclic"
    assert target["self"] is target


def test_duplicate_keys_keep_default_matches_safe_loader_last_wins():
    result = project_yaml(DUP_KEYS_YAML, ["jobs.d"])
    assert result.duplicate_keys == "keep"
    assert result.text.count("name:") == 2

    doc = load_with_original_safe_loader(result.text)
    assert doc["jobs"]["d"]["name"] == "second"
    assert doc["jobs"]["d"]["keep"] == 1
    assert doc["jobs"]["d"] == yaml.safe_load(DUP_KEYS_YAML)["jobs"]["d"]


def test_duplicate_key_policies():
    last = project_yaml(
        DUP_KEYS_YAML, ["jobs.d"], duplicate_keys=DUPLICATE_LAST_WINS
    )
    assert last.text.count("name:") == 1
    assert load_with_original_safe_loader(last.text)["jobs"]["d"]["name"] == "second"

    first = project_yaml(
        DUP_KEYS_YAML, ["jobs.d"], duplicate_keys=DUPLICATE_FIRST_WINS
    )
    assert first.text.count("name:") == 1
    assert load_with_original_safe_loader(first.text)["jobs"]["d"]["name"] == "first"

    with pytest.raises(ProjectionError):
        project_yaml(DUP_KEYS_YAML, ["jobs.d"], duplicate_keys=DUPLICATE_ERROR)

    strict = project_yaml(CLEAN_KEYS_YAML, ["jobs.d"], duplicate_keys="strict")
    assert load_with_original_safe_loader(strict.text)["jobs"]["d"] == {
        "a": 1,
        "b": 2,
    }


def test_identity_source_preserves_object_identity():
    result = project_yaml(CYCLE_YAML, ["jobs.deploy"], identity=IDENTITY_SOURCE)
    assert result.identity == IDENTITY_SOURCE
    assert result.target() is result.source_document["jobs"]["deploy"]
    assert result.targets["jobs.deploy"] is result.source_targets["jobs.deploy"]
    assert result.target()["self"] is result.target()

    preserved = project_yaml(BUILD_YAML, ["jobs.deploy-prod"], identity="preserve")
    assert preserved.identity == IDENTITY_SOURCE
    assert preserved.target("jobs.deploy-prod") is (
        preserved.source_document["jobs"]["deploy-prod"]
    )


def test_identity_reloaded_uses_independent_result_read():
    result = project_yaml(BUILD_YAML, ["jobs.deploy-prod"])
    assert result.identity == IDENTITY_RELOADED
    assert result.target() is result.reloaded_document["jobs"]["deploy-prod"]
    assert result.targets["jobs.deploy-prod"] is (
        result.reloaded_targets["jobs.deploy-prod"]
    )

    source_target = result.source_target("jobs.deploy-prod")
    reloaded_target = result.reloaded_target("jobs.deploy-prod")
    assert reloaded_target == source_target
    assert reloaded_target is not source_target

    valued = project_yaml(BUILD_YAML, ["jobs.deploy-prod"], identity="value")
    assert valued.identity == IDENTITY_RELOADED
    assert valued.target() is valued.reloaded_document["jobs"]["deploy-prod"]


def test_target_lookup_errors():
    result = project_yaml(BUILD_YAML, ["jobs.deploy-prod", "jobs.deploy-staging"])
    with pytest.raises(ProjectionError):
        result.target()
    with pytest.raises(PathResolutionError):
        result.target("jobs.nope")
    assert result.target("jobs.deploy-staging") == result.reloaded_targets[
        "jobs.deploy-staging"
    ]


def test_missing_path_and_empty_selection_raise():
    with pytest.raises(PathResolutionError):
        project_yaml(BUILD_YAML, ["jobs.missing"])
    with pytest.raises(ProjectionError):
        project_yaml(BUILD_YAML, [])
    with pytest.raises(ProjectionError):
        project_yaml("", ["jobs"])


def test_project_file_writes_and_independent_safe_loader_read(tmp_path):
    source = tmp_path / "build.yaml"
    output = tmp_path / "deploy.yaml"
    source.write_text(BUILD_YAML, encoding="utf-8")

    result = project_file(str(source), ["jobs.deploy-prod"], output_path=str(output))

    assert output.exists()
    assert result.file_document is not None
    written = output.read_text(encoding="utf-8")
    assert "deploy-prod" in written

    # Independent read of the result file with the original SafeLoader.
    with output.open("r", encoding="utf-8") as handle:
        file_doc = SafeLoader(handle).get_single_data()
    assert file_doc["jobs"]["deploy-prod"]["environment"] == "production"
    assert file_doc["jobs"]["deploy-prod"]["image"].endswith("app:latest")
    assert "build-image" not in written


def test_cli_file_output(tmp_path, capsys):
    source = tmp_path / "build.yaml"
    output = tmp_path / "deploy.yaml"
    source.write_text(BUILD_YAML, encoding="utf-8")

    code = main(
        [str(source), "-o", str(output), "-s", "jobs.deploy-prod",
         "-s", "jobs.deploy-staging"]
    )
    assert code == 0
    captured = capsys.readouterr()
    assert "SafeLoader reload OK" in captured.err
    loader = SafeLoader(output.read_text(encoding="utf-8"))
    try:
        data = loader.get_single_data()
    finally:
        loader.dispose()
    assert set(data["jobs"]) == {"deploy-prod", "deploy-staging"}


def test_cli_stdout_and_stdin(monkeypatch, capsys):
    monkeypatch.setattr(sys, "stdin", io.StringIO(BUILD_YAML))
    code = main(["-s", "jobs.deploy-prod"])
    assert code == 0
    captured = capsys.readouterr()
    doc = yaml.safe_load(captured.out)
    assert doc["jobs"]["deploy-prod"]["environment"] == "production"


def test_cli_error_exit_code(tmp_path, capsys):
    source = tmp_path / "build.yaml"
    source.write_text(BUILD_YAML, encoding="utf-8")
    code = main([str(source), "-s", "jobs.missing"])
    assert code == 2
    assert "yaml-projection:" in capsys.readouterr().err

    with pytest.raises(SystemExit) as excinfo:
        main([str(source)])
    assert excinfo.value.code == 2


def test_input_forms_bytes_filelike_and_tuple_selector():
    from_bytes = project_yaml(BUILD_YAML.encode("utf-8"), ["jobs.deploy-prod"])
    assert load_with_original_safe_loader(from_bytes.text)["jobs"][
        "deploy-prod"
    ]["image"]

    from_filelike = project_yaml(io.StringIO(BUILD_YAML), ["jobs.deploy-prod"])
    assert load_with_original_safe_loader(from_filelike.text)["jobs"][
        "deploy-prod"
    ]["environment"] == "production"

    from_tuple = project_yaml(BUILD_YAML, [("jobs", "deploy-prod")])
    assert from_tuple.target()["environment"] == "production"


def test_ascii_escaping_option():
    result = project_yaml(UNICODE_YAML, ["jobs.deploy"], allow_unicode=False)
    assert "部署服务" not in result.text
    doc = load_with_original_safe_loader(result.text)
    assert doc["jobs"]["deploy"]["label"] == "部署服务"


@pytest.mark.parametrize(
    "kwargs",
    [
        {},
        {"duplicate_keys": DUPLICATE_LAST_WINS},
        {"duplicate_keys": DUPLICATE_FIRST_WINS},
        {"aliases": ALIAS_INLINE},
        {"identity": IDENTITY_SOURCE},
    ],
)
def test_all_policy_combinations_roundtrip_with_safe_loader(kwargs):
    combined = BUILD_YAML + chr(10) + CYCLE_YAML.replace("jobs:", "cycle-jobs:", 1)
    result = project_yaml(combined, ["jobs.deploy-prod", "cycle-jobs.deploy"], **kwargs)
    doc = load_with_original_safe_loader(result.text)
    assert doc["jobs"]["deploy-prod"]["environment"] == "production"
    assert doc["cycle-jobs"]["deploy"]["name"] == "cyclic"


def test_navigate_data_helper():
    assert navigate_data({"a": [{"b": 1}]}, ("a", 0, "b")) == 1
    with pytest.raises(PathResolutionError):
        navigate_data({"a": 1}, ("a", "x"))
