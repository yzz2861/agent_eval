#!/usr/bin/env python
"""
macro_permissions.py

Build an explicit macro-permission statement from two independent inputs:

1. the VBA projects that oletools finds statically in an Office document, and
2. signature-verification conclusions supplied by the caller.

The important property of this module is that approval is never granted to a
document as a whole.  Every VBA project found in the file must be matched to an
explicit approval for that project.  One approved project therefore does not
implicitly approve any other project in the same document.

The resulting statement distinguishes three kinds of negative evidence:

``known_unauthorized``
    The caller explicitly rejected the project (invalid, untrusted, revoked,
    unsigned, etc.).

``coverage_incomplete``
    A project exists in the document, but the caller did not provide a usable
    verification result for it.  This is deliberately different from a known
    rejection: absence of evidence is not evidence of trust.

``project_missing``
    The caller supplied a conclusion for a project that static identification
    could not find in the document.  Such stale or misdirected evidence must
    not be used to authorize the projects that are actually present.

The public API is intentionally small::

    projects = identify_vba_projects("sample.docm")
    statement = evaluate_macro_permissions("sample.docm", {
        "word/vbaProject.bin::PROJECT": "approved",
        "word/vbaProject2.bin::PROJECT": {
            "status": "untrusted",
            "reason": "signer is not in the approved publisher list",
        },
    })
    print(statement.explain())

Project identifiers use the form ``<part>::<project stream>``.  For a
top-level OLE file there is no part, so the identifier is just the project
stream path (for example ``PROJECT``).  Callers may also address a project by
its name, but a name is only usable when it identifies exactly one project in
the document.  Ambiguous names never approve all matching projects.

The module performs static parsing only.  It never executes macros.
"""

from __future__ import print_function

import argparse
import io
import json
import logging
import re
import sys
import zipfile

try:
    from collections.abc import Mapping
except ImportError:  # Python 2
    from collections import Mapping

try:
    text_type = unicode  # Python 2
except NameError:
    text_type = str

from oletools.olevba import VBA_Parser, VBA_Project


log = logging.getLogger(__name__)


__all__ = [
    "MacroProjectInfo",
    "PermissionStatement",
    "PermissionStatus",
    "ProjectDecision",
    "SignatureVerification",
    "build_permission_statement",
    "evaluate_macro_permissions",
    "identify_vba_projects",
    "normalize_verification_status",
]


class PermissionStatus(object):
    """String constants used by decisions and statements."""

    # Statement-level statuses
    ALLOWED = "allowed"
    NO_PROJECTS = "no_projects"
    COVERAGE_INCOMPLETE = "coverage_incomplete"
    PROJECT_MISSING = "project_missing"

    # An explicit rejection is the statement-level form of a known
    # unauthorized project.  DENIED is kept as a readable alias.
    KNOWN_UNAUTHORIZED = "known_unauthorized"
    DENIED = KNOWN_UNAUTHORIZED

    # Per-project statuses (APPROVED and KNOWN_UNAUTHORIZED above)
    APPROVED = "approved"

    # Spelling-friendly aliases for callers that use the terminology from a
    # policy document rather than this module's primary names.
    MISSING_PROJECT = PROJECT_MISSING
    INCOMPLETE = COVERAGE_INCOMPLETE
    UNAUTHORIZED = KNOWN_UNAUTHORIZED


_APPROVED_STATUSES = frozenset([
    "approved",
    "allow",
    "allowed",
    "authorised",
    "authorized",
    "good",
    "ok",
    "pass",
    "passed",
    "trusted",
    "trusted_publisher",
    "valid",
    "valid_signature",
    "verified",
])

_UNAUTHORIZED_STATUSES = frozenset([
    "bad",
    "blocked",
    "denied",
    "deny",
    "expired",
    "fail",
    "failed",
    "forged",
    "invalid",
    "invalid_signature",
    "not_approved",
    "not_signed",
    "rejected",
    "revoked",
    "unauthorised",
    "unauthorized",
    "unsigned",
    "untrusted",
    "untrusted_publisher",
])

_MISSING_STATUSES = frozenset([
    "absent",
    "missing",
    "no_such_project",
    "not_found",
])

_UNKNOWN_STATUSES = frozenset([
    "error",
    "inconclusive",
    "indeterminate",
    "not_checked",
    "pending",
    "signed",
    "skipped",
    "unavailable",
    "unknown",
    "unverified",
])


def _as_text(value):
    """Return *value* as text without assuming a particular Python version."""
    if isinstance(value, bytes):
        try:
            return value.decode("utf-8")
        except UnicodeDecodeError:
            return value.decode("latin-1", "replace")
    if isinstance(value, text_type):
        return value
    return str(value)


def _normalized_key(value):
    """Case-insensitive comparison key used for paths, names and selectors."""
    return _as_text(value).strip().lower()


def normalize_verification_status(status):
    """Map a caller-provided status to ``approved``, ``unauthorized``,
    ``missing``, or ``unknown``.

    A caller may pass a boolean instead of a status string: ``True`` is an
    approval, ``False`` is an explicit rejection.  ``None`` is unknown.
    """
    if status is True:
        return "approved"
    if status is False:
        return "unauthorized"
    if status is None:
        return "unknown"

    text = _normalized_key(status)
    text = re.sub(r"[\s\-]+", "_", text)
    if text in _APPROVED_STATUSES:
        return "approved"
    if text in _UNAUTHORIZED_STATUSES:
        return "unauthorized"
    if text in _MISSING_STATUSES:
        return "missing"
    if text in _UNKNOWN_STATUSES:
        return "unknown"
    log.warning("Unrecognised signature verification status: %r", status)
    return "unknown"


class MacroProjectInfo(object):
    """A VBA project located statically by oletools.

    :ivar project_id: stable locator in the form ``part::stream_path`` (or just
        ``stream_path`` for a top-level OLE file)
    :ivar name: project name read from the PROJECT stream, when available
    :ivar part: OpenXML part containing the OLE project, or ``None``
    :ivar stream_path: path of the PROJECT stream inside its OLE container
    :ivar dir_path: path of the VBA/dir stream inside its OLE container
    :ivar guid: project ID from the PROJECT stream, when available
    :ivar modules: module names declared in the PROJECT stream
    """

    def __init__(self, project_id, part=None, name=None, stream_path=None,
                 dir_path=None, guid=None, modules=None):
        self.project_id = project_id
        self.part = part
        self.name = name
        self.stream_path = stream_path
        self.dir_path = dir_path
        self.guid = guid
        self.modules = list(modules or [])

    @property
    def display_name(self):
        return self.name or self.project_id

    def as_dict(self):
        return {
            "project_id": self.project_id,
            "name": self.name,
            "part": self.part,
            "stream_path": self.stream_path,
            "dir_path": self.dir_path,
            "guid": self.guid,
            "modules": list(self.modules),
        }

    def to_dict(self):
        return self.as_dict()

    def __repr__(self):
        return "MacroProjectInfo(project_id=%r, name=%r)" % (
            self.project_id, self.name)


class SignatureVerification(object):
    """One caller-provided verification conclusion for one project.

    At least one selector is required.  Specific selectors (``project_id``,
    ``part`` plus ``path``/``name``) are safer than a bare project name,
    because project names are not guaranteed to be unique within a document.

    :param project: generic selector: project ID, stream path, project name or
        part name
    :param project_id: stable project locator, ``part::stream_path``
    :param part: OpenXML part containing the OLE project
    :param path: PROJECT stream path (alias: ``stream_path``)
    :param stream_path: PROJECT stream path
    :param name: VBA project name
    :param status: verification status.  Positive statuses such as
        ``approved``/``trusted``/``valid`` grant approval.  Negative statuses
        such as ``untrusted``/``invalid``/``unsigned`` are explicit rejection.
    """

    _SELECTOR_FIELDS = (
        "project", "project_id", "id", "part", "path", "stream_path",
        "name",
    )

    def __init__(self, project=None, status=None, reason=None, signer=None,
                 project_id=None, part=None, name=None, path=None,
                 stream_path=None, details=None):
        self.project = project
        self.project_id = project_id
        self.part = part
        self.name = name
        self.path = path
        self.stream_path = stream_path
        self.raw_status = status
        self.status = normalize_verification_status(status)
        self.reason = reason
        self.signer = signer
        self.details = details

        if not self.has_selector:
            raise ValueError("SignatureVerification requires a project selector")

    @property
    def has_selector(self):
        return any(value is not None and value != "" for value in (
            self.project, self.project_id, self.part, self.name, self.path,
            self.stream_path,
        ))

    @property
    def selector_text(self):
        if self.project_id:
            return _as_text(self.project_id)
        if self.path:
            return _as_text(self.path)
        if self.stream_path:
            return _as_text(self.stream_path)
        if self.part and self.name:
            return "%s::%s" % (_as_text(self.part), _as_text(self.name))
        if self.part:
            return _as_text(self.part)
        if self.name:
            return _as_text(self.name)
        return _as_text(self.project)

    @property
    def reason_text(self):
        if self.reason:
            return _as_text(self.reason)
        return "signature verification status: %s" % _as_text(self.raw_status)

    @classmethod
    def from_any(cls, value, default_selector=None):
        """Coerce a bool, string/dict, or SignatureVerification to an object."""
        if isinstance(value, cls):
            if default_selector is not None and not value.has_selector:
                value.project = default_selector
            return value

        if isinstance(value, Mapping):
            item = dict(value)
            if default_selector is not None:
                if not any(item.get(field) not in (None, "")
                           for field in cls._SELECTOR_FIELDS):
                    item["project"] = default_selector
            status = item.get("status")
            if status is None:
                status = item.get("verdict")
            if status is None:
                status = item.get("result")
            if status is None:
                status = item.get("signature_status")
            if status is None:
                status = item.get("decision")
            if status is None:
                status = item.get("signature_verdict")
            if status is None:
                status = item.get("verification")
            if status is None:
                status = _status_from_booleans(item)
            reason = item.get("reason") or item.get("message")
            if reason is None:
                reason = item.get("detail") or item.get("comment")
            details = item.get("details")
            return cls(
                project=(item.get("project") or item.get("selector") or
                         item.get("vba_project")),
                status=status,
                reason=reason,
                signer=(item.get("signer") or item.get("subject") or
                        item.get("publisher") or item.get("signer_name") or
                        item.get("publisher_name")),
                project_id=(item.get("project_id") or item.get("id") or
                            item.get("locator")),
                part=(item.get("part") or item.get("partname") or
                      item.get("subfile")),
                name=(item.get("name") or item.get("project_name")),
                path=(item.get("path") or item.get("project_path")),
                stream_path=(item.get("stream_path") or
                             item.get("project_stream")),
                details=details,
            )

        if isinstance(value, (tuple, list)) and len(value) == 2:
            selector, status = value
            if isinstance(status, Mapping):
                item = dict(status)
                item.setdefault("project", selector)
                return cls.from_any(item)
            return cls(project=selector, status=status)

        # A bool or status string is only meaningful together with a selector.
        if default_selector is not None:
            return cls(project=default_selector, status=value)
        raise TypeError("Cannot coerce %r to SignatureVerification" % (value,))


def _status_from_booleans(item):
    """Derive a status from common boolean fields in a verification dict."""
    for key in ("approved", "authorized", "authorised"):
        if key in item and item[key] is not None:
            return "approved" if item[key] else "denied"
    if item.get("valid") is False or item.get("trusted") is False:
        return "denied"
    if item.get("signed") is False:
        return "unsigned"
    if item.get("valid") is True or item.get("trusted") is True:
        return "approved"
    if item.get("signed") is True:
        # A signature exists, but the caller did not say it is approved.
        return "signed"
    return "unknown"


class ProjectDecision(object):
    """The decision for one statically identified VBA project."""

    def __init__(self, project, status, reasons=None, signer=None):
        self.project = project
        self.status = status
        self.reasons = list(reasons or [])
        self.signer = signer

    @property
    def approved(self):
        return self.status == PermissionStatus.APPROVED

    @property
    def project_id(self):
        return self.project.project_id

    @property
    def name(self):
        return self.project.name

    @property
    def part(self):
        return self.project.part

    @property
    def stream_path(self):
        return self.project.stream_path

    @property
    def reason(self):
        return "; ".join(self.reasons)

    @property
    def unauthorized(self):
        return self.status == PermissionStatus.KNOWN_UNAUTHORIZED

    @property
    def uncovered(self):
        return self.status == PermissionStatus.COVERAGE_INCOMPLETE

    def as_dict(self):
        return {
            "project_id": self.project.project_id,
            "name": self.project.name,
            "part": self.project.part,
            "stream_path": self.project.stream_path,
            "status": self.status,
            "approved": self.approved,
            "signer": self.signer,
            "reasons": list(self.reasons),
        }

    def to_dict(self):
        return self.as_dict()

    def __repr__(self):
        return "ProjectDecision(project_id=%r, status=%r)" % (
            self.project.project_id, self.status)


class PermissionStatement(object):
    """A document-level macro permission statement.

    ``allowed`` is true only when every statically identified project has an
    explicit approval and no negative or unmatched evidence remains.  The
    statement also records ``missing_verifications`` (caller evidence for a
    project that is not in the document) separately from uncovered projects.
    """

    def __init__(self, status, projects=None, missing_verifications=None,
                 reasons=None, has_xlm_macros=False,
                 has_unattributed_vba=False):
        self.status = status
        self.projects = list(projects or [])
        self.missing_verifications = list(missing_verifications or [])
        self.reasons = list(reasons or [])
        self.has_xlm_macros = bool(has_xlm_macros)
        self.has_unattributed_vba = bool(has_unattributed_vba)

    @property
    def allowed(self):
        return self.status in (PermissionStatus.ALLOWED,
                               PermissionStatus.NO_PROJECTS)

    @property
    def denied(self):
        return not self.allowed

    @property
    def macro_allowed(self):
        return self.allowed

    @property
    def approved_projects(self):
        return [decision for decision in self.projects if decision.approved]

    @property
    def unauthorized_projects(self):
        return [decision for decision in self.projects
                if decision.unauthorized]

    @property
    def uncovered_projects(self):
        return [decision for decision in self.projects if decision.uncovered]

    @property
    def missing_projects(self):
        """Selectors named by verification results but absent from the file."""
        return [verification.selector_text
                for verification in self.missing_verifications]

    @property
    def summary(self):
        total = len(self.projects)
        if self.status == PermissionStatus.NO_PROJECTS:
            return "Allowed: no VBA projects or XLM macros were found."
        if self.status == PermissionStatus.ALLOWED:
            return "Allowed: all %d VBA project(s) have approved signatures." % total
        if self.status == PermissionStatus.DENIED:
            count = len(self.unauthorized_projects)
            return "Denied: %d of %d VBA project(s) are known unauthorized." % (
                count, total)
        if self.status == PermissionStatus.PROJECT_MISSING:
            return ("Denied: signature verification names %d project(s) that are "
                    "not present in the document." %
                    len(self.missing_verifications))
        if self.has_xlm_macros:
            return ("Denied: XLM/Excel 4 macro content is present and cannot be "
                    "covered by VBA project signatures.")
        if self.has_unattributed_vba:
            return ("Denied: VBA macro content is present, but no identifiable "
                    "VBA project could be approved.")
        count = len(self.uncovered_projects)
        return ("Denied: %d of %d VBA project(s) have no usable signature "
                "verification result." % (count, total))

    def as_dict(self):
        return {
            "allowed": self.allowed,
            "status": self.status,
            "summary": self.summary,
            "reasons": list(self.reasons),
            "has_xlm_macros": self.has_xlm_macros,
            "has_unattributed_vba": self.has_unattributed_vba,
            "approved_projects": [decision.project.project_id
                                  for decision in self.approved_projects],
            "unauthorized_projects": [decision.project.project_id
                                      for decision in self.unauthorized_projects],
            "uncovered_projects": [decision.project.project_id
                                   for decision in self.uncovered_projects],
            "missing_projects": list(self.missing_projects),
            "projects": [decision.as_dict() for decision in self.projects],
            "missing_verifications": [
                {
                    "selector": verification.selector_text,
                    "status": verification.status,
                    "reason": verification.reason,
                }
                for verification in self.missing_verifications
            ],
        }

    def to_dict(self):
        return self.as_dict()

    def explain(self):
        """Return a deterministic, human-readable permission explanation."""
        lines = [
            "Macro permission: %s (%s)" % (
                self.status, "allowed" if self.allowed else "not allowed"),
            "Reason: %s" % self.summary,
        ]
        if not self.allowed and self.reasons:
            lines.append("Details:")
            for reason in self.reasons:
                lines.append("  - %s" % reason)
        if self.projects:
            lines.append("Projects:")
            for decision in self.projects:
                detail = "; ".join(decision.reasons) if decision.reasons else ""
                line = "  - %s [%s]: %s" % (
                    decision.project.display_name,
                    decision.project.project_id,
                    decision.status,
                )
                if detail:
                    line += " - " + detail
                lines.append(line)
        if self.missing_verifications:
            lines.append("Verification evidence for absent projects:")
            for verification in self.missing_verifications:
                lines.append("  - %s: %s" % (
                    verification.selector_text, verification.status))
        return "\n".join(lines)

    def __repr__(self):
        return "PermissionStatement(status=%r, projects=%d)" % (
            self.status, len(self.projects))


def _decode_project_stream(raw):
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return raw.decode("latin-1", "replace")


def _parse_project_stream(raw):
    """Extract name, GUID and declared module names from a PROJECT stream."""
    result = {"name": None, "guid": None, "modules": []}
    modules = []
    for line in _decode_project_stream(raw).splitlines():
        line = line.strip()
        if not line or line.startswith("[") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip().lower()
        value = value.strip()
        if key == "name":
            if len(value) >= 2 and value[0] == '"' and value[-1] == '"':
                value = value[1:-1]
            result["name"] = value
        elif key == "id":
            result["guid"] = value.strip('"')
        elif key in ("module", "document", "class", "baseclass"):
            module = value.split("/", 1)[0].strip()
            if module and module not in modules:
                modules.append(module)
    result["modules"] = modules
    return result


def _read_project_info(ole, vba_root, project_path, dir_path):
    stream_path = vba_root + project_path
    info = {"name": None, "guid": None, "modules": []}
    try:
        raw = ole.openstream(stream_path).read()
        info = _parse_project_stream(raw)
    except Exception as exc:  # malformed project stream
        log.info("Unable to read PROJECT stream %r: %s", stream_path, exc)
        log.debug("Trace:", exc_info=True)

    # The name normally comes from the human-readable PROJECT stream.  Fall
    # back to oletools' structured parser if that stream is damaged.
    if not info.get("name"):
        try:
            project = VBA_Project(ole, vba_root, project_path, dir_path)
            project.parse_project_stream()
            info["name"] = project.projectname
        except Exception as exc:
            log.info("Unable to parse VBA project dir stream %r: %s",
                     vba_root + dir_path, exc)
            log.debug("Trace:", exc_info=True)
    return stream_path, info


def _has_openxml_xlm_macros(filename=None, data=None):
    """Detect XLM macro sheets in OOXML containers.

    ``VBA_Parser.detect_xlm_macros`` currently returns False for OpenXML
    because its BIFF fallback only handles OLE files.  A project signature can
    never cover an XLM macro sheet, so missing this would be fail-open.
    """
    try:
        if data is not None:
            archive = zipfile.ZipFile(io.BytesIO(data))
        else:
            archive = zipfile.ZipFile(filename)
        try:
            for name in archive.namelist():
                lowered = name.lower()
                if lowered.startswith("xl/macrosheets/") and \
                        not lowered.endswith("/"):
                    return True
        finally:
            archive.close()
    except Exception as exc:
        log.debug("Unable to inspect OOXML parts for XLM macros: %s", exc)
    return False


def _project_label(part, stream_path, index):
    if part:
        return "%s::%s" % (part, stream_path)
    return stream_path or "<project-%d>" % index


def _inspect_macros(filename=None, data=None):
    """Return (projects, has_vba, has_xlm) and close the parser."""
    if filename is None and data is None:
        raise ValueError("filename or data is required")

    parser = VBA_Parser(filename, data=data)
    projects = []
    has_vba = False
    has_xlm = False
    try:
        try:
            has_vba = bool(parser.detect_vba_macros())
        except Exception as exc:
            log.warning("VBA detection failed: %s", exc)
            log.debug("Trace:", exc_info=True)
            raise

        try:
            has_xlm = bool(parser.detect_xlm_macros())
        except Exception as exc:
            log.warning("XLM detection failed: %s", exc)
            log.debug("Trace:", exc_info=True)
        if not has_xlm:
            has_xlm = _has_openxml_xlm_macros(filename=filename, data=data)

        if parser.ole_file is not None:
            targets = [(parser, None)]
        else:
            targets = []
            for index, subfile in enumerate(parser.ole_subfiles, 1):
                part = subfile.filename or "<ole-subfile-%d>" % index
                targets.append((subfile, part))

        project_index = 0
        for target, part in targets:
            try:
                vba_projects = target.find_vba_projects() or []
            except Exception as exc:
                log.warning("VBA project discovery failed for %r: %s", part, exc)
                log.debug("Trace:", exc_info=True)
                continue
            for vba_root, project_path, dir_path in vba_projects:
                project_index += 1
                stream_path, info = _read_project_info(
                    target.ole_file, vba_root, project_path, dir_path)
                projects.append(MacroProjectInfo(
                    project_id=_project_label(part, stream_path, project_index),
                    part=part,
                    name=info.get("name"),
                    stream_path=stream_path,
                    dir_path=vba_root + dir_path,
                    guid=info.get("guid"),
                    modules=info.get("modules"),
                ))
    finally:
        parser.close()
    return projects, has_vba, has_xlm


def identify_vba_projects(filename=None, data=None):
    """Statically identify every VBA project in an Office document.

    :param filename: path to an OLE or OpenXML document
    :param data: raw file bytes (alternative to *filename*)
    :return: list of :class:`MacroProjectInfo`, one per project.  Projects in
        embedded OLE objects and in additional OOXML parts are included.
    """
    projects, _has_vba, _has_xlm = _inspect_macros(filename=filename, data=data)
    return projects


def _coerce_project(project):
    if isinstance(project, MacroProjectInfo):
        return project
    if isinstance(project, Mapping):
        part = project.get("part")
        stream_path = project.get("stream_path") or project.get("path")
        name = project.get("name")
        project_id = project.get("project_id")
        if not project_id:
            if part and stream_path:
                project_id = "%s::%s" % (part, stream_path)
            else:
                project_id = stream_path or name
        return MacroProjectInfo(
            project_id=project_id,
            part=part,
            name=name,
            stream_path=stream_path,
            dir_path=project.get("dir_path"),
            guid=project.get("guid"),
            modules=project.get("modules"),
        )
    raise TypeError("Cannot coerce %r to MacroProjectInfo" % (project,))


def _coerce_verifications(verifications):
    if verifications is None:
        return []
    if isinstance(verifications, SignatureVerification):
        return [verifications]
    if isinstance(verifications, Mapping):
        for wrapper_key in ("verifications", "results", "signatures",
                            "projects"):
            wrapped = verifications.get(wrapper_key)
            if len(verifications) == 1 and isinstance(
                    wrapped, (list, tuple, Mapping)):
                return _coerce_verifications(wrapped)
        results = []
        for selector, value in verifications.items():
            results.append(SignatureVerification.from_any(
                value, default_selector=selector))
        return results
    if isinstance(verifications, (str, bytes)):
        raise TypeError("verifications must be a mapping or iterable, not a string")
    results = []
    for value in verifications:
        results.append(SignatureVerification.from_any(value))
    return results


def _matches_text(left, right):
    return left is not None and right is not None and \
        _normalized_key(left) == _normalized_key(right)


def _matches_project_id(project, value):
    return (_matches_text(project.project_id, value) or
            _matches_text(project.guid, value))


def _composite_selector(verification):
    """Return (part, path, name) for a composite selector, if present."""
    path = verification.path or verification.stream_path
    if verification.part and (path or verification.name):
        return verification.part, path, verification.name
    return None


def _resolve_verification(verification, projects):
    """Return (candidates, match_kind) for a verification object.

    Resolution is deliberately strict: the first selector category that
    matches wins, and two or more matches in that category are ambiguous.  It
    never falls through from an ambiguous name to a different project.
    """
    # 1. Explicit stable project ID.
    if verification.project_id:
        return ([project for project in projects
                 if _matches_project_id(project,
                                        verification.project_id)], "project_id")

    # 2. Part plus stream path or project name.
    composite = _composite_selector(verification)
    if composite:
        part, path, name = composite
        candidates = []
        for project in projects:
            if not _matches_text(project.part, part):
                continue
            if path and not _matches_text(project.stream_path, path):
                continue
            if name and not _matches_text(project.name, name):
                continue
            candidates.append(project)
        return candidates, "part+path/name"

    # 3. Explicit stream path.
    path = verification.path or verification.stream_path
    if path:
        candidates = [project for project in projects
                      if _matches_text(project.stream_path, path)]
        if not candidates:
            candidates = [project for project in projects
                          if _matches_text(project.project_id, path)]
        return candidates, "stream_path"

    # 4. Part alone.  If a part contains several projects this is ambiguous.
    if verification.part:
        return ([project for project in projects
                 if _matches_text(project.part, verification.part)], "part")

    # 5. Project name alone.
    if verification.name:
        return ([project for project in projects
                 if _matches_text(project.name, verification.name)], "name")

    # 6. Generic selector: try ID, then part+stream, then part, then name, then
    # stream path.  The same first-match-wins rule applies.  Name is checked
    # before the bare stream path because most projects call their PROJECT
    # stream "PROJECT"; treating that generic word as a path would make every
    # name-only selector ambiguous.  Callers that really mean the stream path
    # can use the explicit ``path``/``stream_path`` parameters.
    selector = verification.project
    if selector is None:
        return [], "none"

    candidates = [project for project in projects
                  if _matches_project_id(project, selector)]
    if candidates:
        return candidates, "project_id"

    if "::" in _as_text(selector):
        part, path = _as_text(selector).split("::", 1)
        candidates = [project for project in projects
                      if _matches_text(project.part, part) and
                      (_matches_text(project.stream_path, path) or
                       _matches_text(project.name, path))]
        if candidates:
            return candidates, "part+path/name"

    candidates = [project for project in projects
                  if _matches_text(project.part, selector)]
    if candidates:
        return candidates, "part"

    candidates = [project for project in projects
                  if _matches_text(project.name, selector)]
    if candidates:
        return candidates, "name"

    candidates = [project for project in projects
                  if _matches_text(project.stream_path, selector)]
    return candidates, "stream_path"


def _decide_project(project, verifications):
    if not verifications:
        return ProjectDecision(
            project,
            PermissionStatus.COVERAGE_INCOMPLETE,
            ["no signature verification result for this project"],
        )

    statuses = [verification.status for verification in verifications]
    if "unauthorized" in statuses:
        reasons = [verification.reason_text for verification in verifications
                   if verification.status == "unauthorized"]
        signer = next((verification.signer for verification in verifications
                       if verification.status == "unauthorized" and
                       verification.signer), None)
        return ProjectDecision(
            project, PermissionStatus.KNOWN_UNAUTHORIZED, reasons, signer)

    if "missing" in statuses:
        # Static identification found the project, but the signature verifier
        # says it is absent.  The two views disagree, so fail closed.
        return ProjectDecision(
            project,
            PermissionStatus.KNOWN_UNAUTHORIZED,
            ["signature verifier reports the project as missing, but static "
             "identification found it in the document"],
        )

    if "approved" in statuses:
        signer = next((verification.signer for verification in verifications
                       if verification.status == "approved" and
                       verification.signer), None)
        return ProjectDecision(
            project, PermissionStatus.APPROVED, [], signer)

    reasons = [verification.reason_text for verification in verifications]
    return ProjectDecision(
        project, PermissionStatus.COVERAGE_INCOMPLETE, reasons)


def build_permission_statement(projects, verifications=None,
                               has_xlm_macros=False,
                               has_unattributed_vba=False):
    """Combine static project discovery with caller verification results.

    This is the pure part of the API: it performs no file I/O.  Use
    :func:`evaluate_macro_permissions` to parse a file first.

    :param projects: iterable of :class:`MacroProjectInfo` (or compatible dicts)
    :param verifications: mapping or iterable of :class:`SignatureVerification`,
        booleans/status strings in a mapping, or verification dicts
    :param has_xlm_macros: true when XLM/Excel 4 macro content is present
    :param has_unattributed_vba: true when VBA content exists but no VBA
        project could be identified
    :return: :class:`PermissionStatement`
    """
    projects = [_coerce_project(project) for project in (projects or [])]
    verifications = _coerce_verifications(verifications)

    by_project = {}
    missing = []
    ambiguous = []

    for verification in verifications:
        candidates, _kind = _resolve_verification(verification, projects)
        if not candidates:
            missing.append(verification)
            continue
        if len(candidates) > 1:
            ambiguous.append((verification, candidates))
            # An ambiguous rejection is still a rejection: fail closed for all
            # candidates.  An ambiguous approval grants nothing, because it
            # cannot be attributed to a single project.
            if verification.status == "unauthorized":
                for project in candidates:
                    by_project.setdefault(id(project), []).append(verification)
            continue
        by_project.setdefault(id(candidates[0]), []).append(verification)

    decisions = []
    for project in projects:
        decisions.append(_decide_project(
            project, by_project.get(id(project), [])))

    unauthorized = [decision for decision in decisions
                    if decision.status == PermissionStatus.KNOWN_UNAUTHORIZED]
    uncovered = [decision for decision in decisions
                 if decision.status == PermissionStatus.COVERAGE_INCOMPLETE]

    reasons = []
    for decision in unauthorized:
        reasons.append("project %r is known unauthorized: %s" % (
            decision.project.display_name,
            "; ".join(decision.reasons) or "rejected by the caller"))
    for decision in uncovered:
        reasons.append("project %r has incomplete signature coverage: %s" % (
            decision.project.display_name,
            "; ".join(decision.reasons) or "no verification result"))
    if has_xlm_macros:
        reasons.append("XLM/Excel 4 macro content is present and cannot be "
                       "covered by VBA project signatures")
    if has_unattributed_vba:
        reasons.append("VBA macro content is present, but no identifiable VBA "
                       "project could be approved")
    for verification in missing:
        reasons.append(
            "signature verification refers to project %r, which is not "
            "present in the document" % verification.selector_text)
    for verification, candidates in ambiguous:
        names = ", ".join(project.display_name for project in candidates)
        reasons.append(
            "signature verification selector %r is ambiguous in this "
            "document (matches: %s)" % (verification.selector_text, names))

    if unauthorized:
        status = PermissionStatus.DENIED
    elif has_xlm_macros or has_unattributed_vba or uncovered:
        status = PermissionStatus.COVERAGE_INCOMPLETE
    elif missing:
        status = PermissionStatus.PROJECT_MISSING
    elif projects:
        status = PermissionStatus.ALLOWED
    else:
        status = PermissionStatus.NO_PROJECTS

    if status == PermissionStatus.ALLOWED:
        reasons = ["all %d VBA project(s) have approved signatures" %
                   len(projects)]
    elif status == PermissionStatus.NO_PROJECTS:
        reasons = ["no VBA projects or XLM macros were found"]

    return PermissionStatement(
        status=status,
        projects=decisions,
        missing_verifications=missing,
        reasons=reasons,
        has_xlm_macros=has_xlm_macros,
        has_unattributed_vba=has_unattributed_vba,
    )


def evaluate_macro_permissions(filename=None, verifications=None, data=None):
    """Identify macro projects in a document and evaluate their permissions.

    :param filename: path to an OLE or OpenXML document
    :param verifications: caller-provided signature verification conclusions
    :param data: raw document bytes (alternative to *filename*)
    :return: :class:`PermissionStatement`
    """
    projects, has_vba, has_xlm = _inspect_macros(filename=filename, data=data)
    return build_permission_statement(
        projects,
        verifications=verifications,
        has_xlm_macros=has_xlm,
        has_unattributed_vba=bool(has_vba and not projects),
    )


def _load_verifications(path):
    with open(path, "r") as handle:
        return json.load(handle)


def main(argv=None):
    """Command line entry point for ``olemacroperm``."""
    parser = argparse.ArgumentParser(
        description="Report whether each VBA project in an Office document has "
                    "an explicit approved signature verification result.")
    parser.add_argument("document", help="OLE or OpenXML document to inspect")
    parser.add_argument(
        "-s", "--signatures", metavar="JSON",
        help="JSON file containing a mapping or list of verification results")
    parser.add_argument(
        "--json", action="store_true",
        help="write the permission statement as JSON")
    args = parser.parse_args(argv)

    verifications = None
    if args.signatures:
        verifications = _load_verifications(args.signatures)

    try:
        statement = evaluate_macro_permissions(args.document, verifications)
    except Exception as exc:
        print("ERROR: %s" % exc, file=sys.stderr)
        return 2

    if args.json:
        print(json.dumps(statement.as_dict(), indent=2, sort_keys=True))
    else:
        print(statement.explain())
    return 0 if statement.allowed else 1


if __name__ == "__main__":
    sys.exit(main())
