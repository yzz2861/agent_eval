"""Explicit packaging of precompiled templates.

A build machine that has access to the template source can use
:func:`build_package` to compile every template into a single zip
archive. Next to the compiled modules, the archive carries a manifest
that records the template dependencies, the custom extensions, and the
key environment options the templates were compiled with.

A runtime machine that only ships the precompiled package uses
:func:`load_package` to verify the manifest against its own environment
before loading. If anything does not line up, :exc:`PackageMismatchError`
describes exactly which parts of the configuration differ.
"""

from __future__ import annotations

import dataclasses
import hashlib
import json
import os
import typing as t
from zipfile import ZIP_DEFLATED
from zipfile import ZIP_STORED
from zipfile import ZipFile
from zipfile import ZipInfo

from .exceptions import TemplateError
from .loaders import ModuleLoader
from .meta import find_referenced_templates

if t.TYPE_CHECKING:
    from .environment import Environment

#: Name of the manifest file stored inside a template package.
MANIFEST_FILE = "jinja-manifest.json"

#: Version of the package format written and understood by this module.
PACKAGE_FORMAT = 1

#: Environment options that affect code generation and are recorded in
#: the manifest. Loading a package requires these to match exactly.
ENVIRONMENT_OPTIONS = (
    "block_start_string",
    "block_end_string",
    "variable_start_string",
    "variable_end_string",
    "comment_start_string",
    "comment_end_string",
    "line_statement_prefix",
    "line_comment_prefix",
    "trim_blocks",
    "lstrip_blocks",
    "newline_sequence",
    "keep_trailing_newline",
    "optimized",
    "autoescape",
    "is_async",
)


@dataclasses.dataclass(frozen=True)
class ManifestMismatch:
    """A single difference between a package manifest and the
    environment the package is being loaded into.
    """

    #: What is being compared, for example ``"trim_blocks"`` or
    #: ``"extensions"``.
    key: str
    #: The value recorded in the package, or ``None`` if the package
    #: does not expect this entry.
    package: t.Any
    #: The value provided by the environment, or ``None`` if the
    #: environment does not provide this entry.
    environment: t.Any

    def __str__(self) -> str:
        if self.environment is None:
            return (
                f"{self.key}: package requires {self.package!r},"
                " which the environment does not provide"
            )

        if self.package is None:
            return (
                f"{self.key}: environment provides {self.environment!r},"
                " which the package does not expect"
            )

        return (
            f"{self.key}: package has {self.package!r},"
            f" environment has {self.environment!r}"
        )


class PackageMismatchError(TemplateError):
    """Raised by :func:`load_package` when a template package does not
    match the environment it is being loaded into. The individual
    differences are available as :attr:`mismatches`.
    """

    def __init__(self, mismatches: t.Iterable[ManifestMismatch]) -> None:
        self.mismatches: list[ManifestMismatch] = list(mismatches)
        message = "Template package does not match the environment:\n" + "\n".join(
            f"  - {mismatch}" for mismatch in self.mismatches
        )
        super().__init__(message)


def _option_value(value: t.Any) -> t.Any:
    """Convert an environment option value into something that can be
    stored in the manifest and compared across processes.
    """
    if value is None or isinstance(value, (bool, int, str)):
        return value

    if callable(value):
        return f"{value.__module__}.{value.__qualname__}"

    return repr(value)


def _environment_options(environment: "Environment") -> dict[str, t.Any]:
    return {
        name: _option_value(getattr(environment, name)) for name in ENVIRONMENT_OPTIONS
    }


def build_package(
    environment: "Environment",
    target: t.Union[str, "os.PathLike[str]"],
    names: t.Iterable[str] | None = None,
    zip: str = "deflated",
) -> dict[str, t.Any]:
    """Compile the templates of `environment` into a zip archive at
    `target` and record a manifest inside it.

    The manifest stores, for each template, the static dependencies
    found with :func:`jinja2.meta.find_referenced_templates` and a
    digest of the compiled module, as well as the environment's
    :data:`ENVIRONMENT_OPTIONS`, undefined type, and extension
    identifiers. The returned dict is the manifest that was written.

    `names` limits which templates are compiled, by default every
    template the loader can list is used. `zip` selects the compression,
    ``"deflated"`` (default) or ``"stored"``.

    Unlike :meth:`Environment.compile_templates`, syntax errors are not
    ignored: a broken template fails the build loudly.

    .. versionadded:: 3.2
    """
    if environment.loader is None:
        raise TypeError("no loader configured on the environment")

    if names is None:
        names = environment.list_templates()

    manifest: dict[str, t.Any] = {
        "format": PACKAGE_FORMAT,
        "environment": _environment_options(environment),
        "undefined": environment.undefined.__name__,
        "extensions": sorted(environment.extensions),
        "templates": {},
    }
    compression = {"deflated": ZIP_DEFLATED, "stored": ZIP_STORED}[zip]

    with ZipFile(target, "w", compression) as archive:
        for name in names:
            source, filename, _ = environment.loader.get_source(environment, name)
            code = environment.compile(source, name, filename, raw=True, defer_init=True)
            module_name = ModuleLoader.get_module_filename(name)
            info = ZipInfo(module_name)
            info.external_attr = 0o755 << 16
            archive.writestr(info, code)

            dependencies: set[str] = set()
            dynamic_dependencies = False

            for ref in find_referenced_templates(environment.parse(source)):
                if ref is None:
                    dynamic_dependencies = True
                else:
                    dependencies.add(ref)

            manifest["templates"][name] = {
                "module": module_name,
                "sha256": hashlib.sha256(code.encode("utf-8")).hexdigest(),
                "dependencies": sorted(dependencies),
                "dynamic_dependencies": dynamic_dependencies,
            }

        archive.writestr(
            MANIFEST_FILE, json.dumps(manifest, indent=2, sort_keys=True)
        )

    return manifest


def read_manifest(source: t.Union[str, "os.PathLike[str]"]) -> dict[str, t.Any]:
    """Read and return the manifest stored in the template package at
    `source`. Raises :exc:`TemplateError` if the archive does not carry
    a manifest.

    .. versionadded:: 3.2
    """
    with ZipFile(source) as archive:
        try:
            data = archive.read(MANIFEST_FILE)
        except KeyError:
            raise TemplateError(
                f"{os.fspath(source)!r} is not a Jinja template package,"
                f" missing {MANIFEST_FILE!r}"
            ) from None

    return json.loads(data)


def check_manifest(
    environment: "Environment", manifest: dict[str, t.Any]
) -> list[ManifestMismatch]:
    """Compare a package `manifest` against `environment` and return a
    list of differences. An empty list means the package can be loaded
    into this environment.

    .. versionadded:: 3.2
    """
    mismatches: list[ManifestMismatch] = []

    if manifest.get("format") != PACKAGE_FORMAT:
        mismatches.append(
            ManifestMismatch("format", manifest.get("format"), PACKAGE_FORMAT)
        )

    recorded = manifest.get("environment", {})

    for name in ENVIRONMENT_OPTIONS:
        package_value = recorded.get(name)
        environment_value = _option_value(getattr(environment, name))

        if package_value != environment_value:
            mismatches.append(ManifestMismatch(name, package_value, environment_value))

    if manifest.get("undefined") != environment.undefined.__name__:
        mismatches.append(
            ManifestMismatch(
                "undefined", manifest.get("undefined"), environment.undefined.__name__
            )
        )

    package_extensions = set(manifest.get("extensions", ()))
    environment_extensions = set(environment.extensions)

    for identifier in sorted(package_extensions - environment_extensions):
        mismatches.append(ManifestMismatch("extensions", identifier, None))

    for identifier in sorted(environment_extensions - package_extensions):
        mismatches.append(ManifestMismatch("extensions", None, identifier))

    return mismatches


def _check_integrity(
    source: t.Union[str, "os.PathLike[str]"], manifest: dict[str, t.Any]
) -> list[ManifestMismatch]:
    """Verify that every compiled module in the package still matches
    the digest recorded in the manifest.
    """
    mismatches: list[ManifestMismatch] = []

    with ZipFile(source) as archive:
        for name, entry in manifest.get("templates", {}).items():
            try:
                code = archive.read(entry["module"])
            except KeyError:
                mismatches.append(
                    ManifestMismatch(
                        f"templates.{name}.module", entry["module"], None
                    )
                )
                continue

            digest = hashlib.sha256(code).hexdigest()

            if digest != entry["sha256"]:
                mismatches.append(
                    ManifestMismatch(f"templates.{name}.sha256", entry["sha256"], digest)
                )

    return mismatches


def check_package(
    environment: "Environment", source: t.Union[str, "os.PathLike[str]"]
) -> list[ManifestMismatch]:
    """Return every difference between the template package at `source`
    and `environment`, covering both the recorded configuration and the
    integrity of the compiled modules. An empty list means the package
    can be loaded.

    .. versionadded:: 3.2
    """
    manifest = read_manifest(source)
    mismatches = check_manifest(environment, manifest)
    mismatches.extend(_check_integrity(source, manifest))
    return mismatches


def load_package(
    environment: "Environment", source: t.Union[str, "os.PathLike[str]"]
) -> ModuleLoader:
    """Verify the template package at `source` against `environment`
    and return a :class:`~jinja2.loaders.ModuleLoader` for it.

    Raises :exc:`PackageMismatchError` if the recorded environment
    options, extensions, or undefined type differ from the given
    environment, or if a compiled module does not match the digest in
    the manifest. The exception message names each difference.

    .. versionadded:: 3.2
    """
    mismatches = check_package(environment, source)

    if mismatches:
        raise PackageMismatchError(mismatches)

    return ModuleLoader(source)
