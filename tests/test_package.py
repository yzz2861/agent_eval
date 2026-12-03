import json
import zipfile

import pytest

from jinja2 import Environment
from jinja2 import PackageMismatchError
from jinja2 import TemplateError
from jinja2 import TemplateSyntaxError
from jinja2.loaders import DictLoader
from jinja2.loaders import ModuleLoader
from jinja2.package import build_package
from jinja2.package import check_package
from jinja2.package import load_package
from jinja2.package import MANIFEST_FILE
from jinja2.package import read_manifest

SOURCE = {
    "layout.txt": "== {% block body %}{% endblock %} ==",
    "mail.txt": (
        "{% extends 'layout.txt' %}\n"
        "{% block body %}\n"
        "  Hello {{ name }}!\n"
        "  {% if urgent %}\n"
        "    ACT NOW\n"
        "  {% endif %}\n"
        "{% endblock %}\n"
    ),
}

DO = "jinja2.ext.ExprStmtExtension"
LOOPCONTROLS = "jinja2.ext.LoopControlExtension"


def build_env(trim, extensions):
    return Environment(
        loader=DictLoader(SOURCE),
        trim_blocks=trim,
        lstrip_blocks=trim,
        extensions=extensions,
    )


@pytest.fixture()
def package_a(tmp_path):
    """Built with trim enabled and the do extension."""
    out = tmp_path / "mail-a.zip"
    build_package(build_env(True, [DO]), out)
    return out


@pytest.fixture()
def package_b(tmp_path):
    """Same source, built with trim disabled and another extension."""
    out = tmp_path / "mail-b.zip"
    build_package(build_env(False, [LOOPCONTROLS]), out)
    return out


def runtime_env():
    """The runtime machine mirrors build configuration A, without source."""
    return Environment(trim_blocks=True, lstrip_blocks=True, extensions=[DO])


def test_manifest_records_configuration_and_dependencies(package_a):
    manifest = read_manifest(package_a)

    assert manifest["format"] == 1
    assert manifest["environment"]["trim_blocks"] is True
    assert manifest["environment"]["lstrip_blocks"] is True
    assert manifest["extensions"] == [DO]
    assert manifest["undefined"] == "Undefined"

    mail = manifest["templates"]["mail.txt"]
    assert mail["dependencies"] == ["layout.txt"]
    assert mail["dynamic_dependencies"] is False
    assert len(mail["sha256"]) == 64
    assert manifest["templates"]["layout.txt"]["dependencies"] == []


def test_load_matching_package_and_render(package_a):
    env = runtime_env()
    loader = load_package(env, package_a)

    assert isinstance(loader, ModuleLoader)
    assert loader.has_source_access is False

    env.loader = loader
    rendered = env.get_template("mail.txt").render(name="Alice", urgent=True)

    reference = build_env(True, [DO]).get_template("mail.txt").render(
        name="Alice", urgent=True
    )
    untrimmed = build_env(False, [LOOPCONTROLS]).get_template("mail.txt").render(
        name="Alice", urgent=True
    )

    assert rendered == reference
    assert rendered != untrimmed


def test_reject_mismatched_package_with_details(package_b):
    env = runtime_env()

    with pytest.raises(PackageMismatchError) as exc_info:
        load_package(env, package_b)

    mismatches = exc_info.value.mismatches
    by_key = {}

    for mismatch in mismatches:
        by_key.setdefault(mismatch.key, []).append(mismatch)

    assert [m.package for m in by_key["trim_blocks"]] == [False]
    assert [m.environment for m in by_key["trim_blocks"]] == [True]
    assert [m.package for m in by_key["lstrip_blocks"]] == [False]

    # The package requires the loopcontrols extension the runtime does
    # not have, and the runtime's do extension is not in the package.
    missing = [m for m in by_key["extensions"] if m.environment is None]
    unexpected = [m for m in by_key["extensions"] if m.package is None]
    assert [m.package for m in missing] == [LOOPCONTROLS]
    assert [m.environment for m in unexpected] == [DO]

    message = str(exc_info.value)
    assert "trim_blocks" in message
    assert "lstrip_blocks" in message
    assert DO in message
    assert LOOPCONTROLS in message


def test_check_package_accepts_and_rejects(package_a, package_b):
    env = runtime_env()
    assert check_package(env, package_a) == []
    assert check_package(env, package_b) != []


def test_tampered_module_is_detected(package_a, tmp_path):
    tampered = tmp_path / "tampered.zip"
    manifest = read_manifest(package_a)
    module = manifest["templates"]["mail.txt"]["module"]

    with zipfile.ZipFile(package_a) as zin, zipfile.ZipFile(tampered, "w") as zout:
        for info in zin.infolist():
            data = zin.read(info.filename)

            if info.filename == module:
                data = data.replace(b"Hello", b"H4x0r3d")

            zout.writestr(info, data)

    env = runtime_env()

    with pytest.raises(PackageMismatchError) as exc_info:
        load_package(env, tampered)

    keys = [m.key for m in exc_info.value.mismatches]
    assert "templates.mail.txt.sha256" in keys


def test_missing_manifest_is_rejected(tmp_path):
    plain = tmp_path / "plain.zip"

    with zipfile.ZipFile(plain, "w") as archive:
        archive.writestr("readme.txt", "not a package")

    with pytest.raises(TemplateError, match="not a Jinja template package"):
        load_package(runtime_env(), plain)


def test_syntax_error_fails_the_build(tmp_path):
    env = Environment(loader=DictLoader({"bad.txt": "{% if %}"}))

    with pytest.raises(TemplateSyntaxError):
        build_package(env, tmp_path / "bad.zip")


def test_manifest_is_stored_in_the_archive(package_a):
    with zipfile.ZipFile(package_a) as archive:
        names = archive.namelist()
        manifest = json.loads(archive.read(MANIFEST_FILE))

    assert MANIFEST_FILE in names
    assert manifest["format"] == 1
