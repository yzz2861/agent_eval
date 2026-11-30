#-------------------------------------------------------------------------------
# elftools: elf/interp.py
#
# Read-only inspection of the program interpreter and attribution of its path
# against a caller-supplied deployment inventory.
#
# This code is in the public domain.
#-------------------------------------------------------------------------------
"""Read-only program-interpreter inspection.

The helpers in this module only open ELF files with ``open(path, "rb")`` and
parse their bytes. They never execute, map, load, or write the inspected file.

``PT_INTERP`` is a declaration: it names a path, but says nothing about
whether that path exists in a deployment, whether it is trusted, or whether a
deployment has been approved. Attribution is therefore performed only against
an inventory supplied by the caller. The ``deployment_approved`` value in a
manifest is an explicit caller record and is never inferred from the ELF.
"""
from __future__ import annotations

import json
import os
import posixpath
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from enum import Enum
from typing import IO, Any, cast

from ..common.exceptions import ELFError
from .elffile import ELFFile


class InterpreterStatus(Enum):
    """Outcome of matching declared interpreters to deployment roots."""

    NO_INTERPRETER = 'no_interpreter'
    ATTRIBUTED = 'attributed'
    MULTIPLE_CANDIDATES = 'multiple_candidates'
    INSUFFICIENT_MATERIAL = 'insufficient_material'


@dataclass(frozen=True)
class DeploymentRoot:
    """One deployment root and, optionally, its caller-supplied file inventory.

    ``files`` is a tuple of paths as they appear inside that deployment root.
    A leading ``/`` is accepted but ignored for matching, so ``/lib64/ld.so``
    and ``lib64/ld.so`` denote the same file within a root. ``None`` means that
    the caller did not provide an inventory for this root; that is a material
    gap, not an empty inventory.
    """

    name: str
    files: tuple[str, ...] | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.name, str) or not self.name:
            raise ValueError('deployment root name must be a non-empty string')
        if self.files is not None:
            for path in self.files:
                if not isinstance(path, str):
                    raise ValueError(
                        f'deployment root {self.name!r} has a non-string file entry')


@dataclass(frozen=True)
class DeploymentManifest:
    """Caller-supplied deployment roots and an explicit approval record.

    ``deployment_approved`` is copied verbatim into assessments. It is never
    derived from the presence, absence, or contents of a ``PT_INTERP`` segment.
    """

    roots: tuple[DeploymentRoot, ...] = ()
    deployment_approved: bool | None = None

    def __post_init__(self) -> None:
        if (self.deployment_approved is not None
                and not isinstance(self.deployment_approved, bool)):
            raise ValueError('deployment_approved must be a boolean or None')
        names = [root.name for root in self.roots]
        if len(set(names)) != len(names):
            raise ValueError('deployment root names must be unique')

    @classmethod
    def from_mapping(cls, data: Mapping[str, Any]) -> DeploymentManifest:
        """Build a manifest from decoded JSON data.

        Expected shape::

            {
              "deployment_approved": true | false | null,
              "roots": [
                {"name": "blue", "files": ["bin/app", "lib64/ld.so"]},
                {"name": "green", "files": ["bin/app"]}
              ]
            }

        A root without ``files`` is retained with ``files=None`` so that the
        assessment can report insufficient material rather than treating the
        root as empty.
        """
        approved = data.get('deployment_approved')
        if approved is not None and not isinstance(approved, bool):
            raise ValueError('deployment_approved must be a boolean or null')

        raw_roots = data.get('roots', ())
        if not _is_sequence(raw_roots):
            raise ValueError('roots must be a list')

        roots: list[DeploymentRoot] = []
        for raw_root in cast(Sequence[Any], raw_roots):
            if not isinstance(raw_root, Mapping):
                raise ValueError('each deployment root must be an object')
            root_data = cast(Mapping[str, Any], raw_root)
            name = root_data.get('name')
            if not isinstance(name, str) or not name:
                raise ValueError('each deployment root needs a non-empty name')

            raw_files = root_data.get('files')
            files: tuple[str, ...] | None
            if raw_files is None:
                files = None
            elif _is_sequence(raw_files):
                entries = cast(Sequence[Any], raw_files)
                if not all(isinstance(entry, str) for entry in entries):
                    raise ValueError(
                        f'root {name!r} has a non-string file entry')
                files = tuple(cast(Sequence[str], entries))
            else:
                raise ValueError(f'root {name!r} files must be a list')

            roots.append(DeploymentRoot(name=name, files=files))

        return cls(tuple(roots), approved)


@dataclass(frozen=True)
class InterpreterAssessment:
    """The ELF declaration, the attribution result, and the approval record.

    ``loader_declaration_present`` and ``deployment_approved`` describe two
    independent facts. The former comes from the ELF; the latter is copied from
    the manifest and remains ``None`` when no approval record was supplied.
    """

    status: InterpreterStatus
    declared_interpreters: tuple[str, ...]
    attributed_root: str | None
    candidate_roots: tuple[str, ...]
    detail: str
    deployment_approved: bool | None

    @property
    def loader_declaration_present(self) -> bool:
        """Whether the ELF contains at least one ``PT_INTERP`` declaration."""
        return bool(self.declared_interpreters)


def load_manifest(path: str | os.PathLike[str]) -> DeploymentManifest:
    """Load a deployment manifest from a UTF-8 JSON file, read-only."""
    with open(path, 'r', encoding='utf-8') as stream:
        data = json.load(stream)
    if not isinstance(data, Mapping):
        raise ValueError('deployment manifest must be a JSON object')
    return DeploymentManifest.from_mapping(cast(Mapping[str, Any], data))


def read_program_interpreters(
    source: ELFFile | str | os.PathLike[str] | IO[bytes],
) -> tuple[str, ...]:
    """Return all program interpreter paths declared by ``PT_INTERP``.

    A path is decoded with :func:`os.fsdecode` and includes no terminating NUL.
    Malformed declarations (empty, unterminated, or out of bounds) raise
    :class:`ELFError`. The input file is only ever opened in binary read mode.
    """
    if isinstance(source, ELFFile):
        return _read_from_elffile(source)
    if isinstance(source, (str, os.PathLike)):
        with open(source, 'rb') as stream:
            return _read_from_elffile(ELFFile(stream))
    return _read_from_elffile(ELFFile(source))


def assess_deployment(
    source: ELFFile | str | os.PathLike[str] | IO[bytes],
    manifest: DeploymentManifest | Mapping[str, Any] | None,
) -> InterpreterAssessment:
    """Match the ELF's declared interpreter(s) to a caller-supplied inventory.

    The result distinguishes:

    * no interpreter: the ELF has no ``PT_INTERP`` segment;
    * multiple candidates: the ELF declares several interpreters, or more than
      one root's inventory contains the declared path;
    * insufficient material: the manifest is absent, a root has no inventory,
      or the declared path is absent from every complete inventory;
    * attributed: exactly one root's complete inventory contains the path.

    Attribution is textual and rooted at each deployment root. It does not
    consult the host filesystem, follow symlinks, or guess a root from an
    absolute path.
    """
    if manifest is not None and not isinstance(manifest, DeploymentManifest):
        manifest = DeploymentManifest.from_mapping(manifest)

    declared = read_program_interpreters(source)
    approved = manifest.deployment_approved if manifest is not None else None

    if not declared:
        return InterpreterAssessment(
            status=InterpreterStatus.NO_INTERPRETER,
            declared_interpreters=(),
            attributed_root=None,
            candidate_roots=(),
            detail='ELF has no PT_INTERP segment',
            deployment_approved=approved,
        )

    if len(declared) > 1:
        return InterpreterAssessment(
            status=InterpreterStatus.MULTIPLE_CANDIDATES,
            declared_interpreters=declared,
            attributed_root=None,
            candidate_roots=_roots_containing_any(manifest, declared),
            detail=f'ELF declares {len(declared)} PT_INTERP paths',
            deployment_approved=approved,
        )

    interpreter = declared[0]
    if manifest is None or not manifest.roots:
        return InterpreterAssessment(
            status=InterpreterStatus.INSUFFICIENT_MATERIAL,
            declared_interpreters=declared,
            attributed_root=None,
            candidate_roots=(),
            detail='no deployment roots or inventories were supplied',
            deployment_approved=approved,
        )

    missing = tuple(root.name for root in manifest.roots if root.files is None)
    if missing:
        return InterpreterAssessment(
            status=InterpreterStatus.INSUFFICIENT_MATERIAL,
            declared_interpreters=declared,
            attributed_root=None,
            candidate_roots=(),
            detail='no file inventory for deployment root(s): '
                   + ', '.join(missing),
            deployment_approved=approved,
        )

    candidates = tuple(
        root.name for root in manifest.roots if _root_contains(root, interpreter))
    if not candidates:
        return InterpreterAssessment(
            status=InterpreterStatus.INSUFFICIENT_MATERIAL,
            declared_interpreters=declared,
            attributed_root=None,
            candidate_roots=(),
            detail=f'{interpreter!r} is absent from every supplied inventory',
            deployment_approved=approved,
        )
    if len(candidates) > 1:
        return InterpreterAssessment(
            status=InterpreterStatus.MULTIPLE_CANDIDATES,
            declared_interpreters=declared,
            attributed_root=None,
            candidate_roots=candidates,
            detail=f'{interpreter!r} is present in {len(candidates)} inventories',
            deployment_approved=approved,
        )

    return InterpreterAssessment(
        status=InterpreterStatus.ATTRIBUTED,
        declared_interpreters=declared,
        attributed_root=candidates[0],
        candidate_roots=candidates,
        detail=f'{interpreter!r} is listed only in root {candidates[0]!r}',
        deployment_approved=approved,
    )


def _read_from_elffile(elf: ELFFile) -> tuple[str, ...]:
    interpreters: list[str] = []
    for segment in elf.iter_segments(type='PT_INTERP'):
        data = segment.data()
        if not data:
            raise ELFError('PT_INTERP segment is empty')
        nul = data.find(b'\x00')
        if nul < 0:
            raise ELFError('PT_INTERP path is not NUL-terminated within p_filesz')
        raw_path = data[:nul]
        if not raw_path:
            raise ELFError('PT_INTERP path is empty')
        interpreters.append(os.fsdecode(raw_path))
    return tuple(interpreters)


def _roots_containing_any(
    manifest: DeploymentManifest | None,
    interpreters: tuple[str, ...],
) -> tuple[str, ...]:
    if manifest is None:
        return ()
    matched: list[str] = []
    for root in manifest.roots:
        if any(_root_contains(root, interpreter) for interpreter in interpreters):
            matched.append(root.name)
    return tuple(matched)


def _root_contains(root: DeploymentRoot, interpreter: str) -> bool:
    if root.files is None:
        return False
    try:
        key = _inventory_key(interpreter)
    except ValueError:
        return False
    return any(_inventory_key(entry) == key for entry in root.files)


def _inventory_key(path: str) -> str:
    """Canonical root-relative path used for exact inventory matching."""
    if not isinstance(path, str) or not path:
        raise ValueError('inventory paths must be non-empty strings')
    if '\x00' in path:
        raise ValueError('inventory paths must not contain NUL')
    normalized = posixpath.normpath(path)
    if normalized == '.':
        raise ValueError(f'inventory path {path!r} does not name a file')
    normalized = normalized.lstrip('/')
    if not normalized:
        raise ValueError(f'inventory path {path!r} does not name a file')
    return normalized


def _is_sequence(value: object) -> bool:
    return isinstance(value, Sequence) and not isinstance(value, (str, bytes))
