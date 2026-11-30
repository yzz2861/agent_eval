"""Tests for static VBA project identification and macro permission statements."""

import json
import os
import shutil
import tempfile
import unittest
import zipfile

from olefile import OleFileIO

from oletools.macro_permissions import (
    PermissionStatus,
    build_permission_statement,
    evaluate_macro_permissions,
    identify_vba_projects,
)
from tests.test_utils import DATA_BASE_DIR


DONOR_DOCM = os.path.join(DATA_BASE_DIR, "oleform", "oleform-PR314.docm")
CLEAN_DOCX = os.path.join(DATA_BASE_DIR, "msodde", "harmless-clean.docx")
XLM_XLS = os.path.join(DATA_BASE_DIR, "excel4-macros", "excel4_sample_macro.xls")


def _rename_project_in_ole(ole_bytes, old_name, new_name, work_dir):
    """Return a copy of an OLE VBA container with the project renamed.

    The donor project stores its name as a plain literal in both the PROJECT
    stream and the compressed VBA/dir stream.  Replacing an equal-length name
    keeps every stream size unchanged, so olefile can rewrite the streams in
    place.  This is used only to manufacture harmless, distinct test projects.
    """
    old_bytes = old_name.encode("ascii")
    new_bytes = new_name.encode("ascii")
    if len(old_bytes) != len(new_bytes):
        raise ValueError("test project names must have equal length")

    path = os.path.join(work_dir, "rename-project.bin")
    with open(path, "wb") as handle:
        handle.write(ole_bytes)

    ole = OleFileIO(path, write_mode=True)
    try:
        project_stream = ole.openstream("PROJECT").read()
        dir_stream = ole.openstream("VBA/dir").read()

        project_marker = b'Name="' + old_bytes + b'"'
        if project_stream.count(project_marker) != 1:
            raise AssertionError("unexpected donor PROJECT stream layout")
        if dir_stream.count(old_bytes) != 1:
            raise AssertionError("unexpected donor dir stream layout")

        new_project_stream = project_stream.replace(
            project_marker, b'Name="' + new_bytes + b'"')
        new_dir_stream = dir_stream.replace(old_bytes, new_bytes)
        if len(new_project_stream) != len(project_stream):
            raise AssertionError("PROJECT stream size changed")
        if len(new_dir_stream) != len(dir_stream):
            raise AssertionError("dir stream size changed")

        ole.write_stream("PROJECT", new_project_stream)
        ole.write_stream("VBA/dir", new_dir_stream)
    finally:
        ole.close()

    with open(path, "rb") as handle:
        return handle.read()


def _build_two_project_document(work_dir, distinct_names, label):
    """Create an OpenXML container with two independent VBA projects."""
    with zipfile.ZipFile(DONOR_DOCM) as donor:
        entries = [(info.filename, donor.read(info.filename))
                   for info in donor.infolist()]

    donor_project = dict(entries)["word/vbaProject.bin"]
    if distinct_names:
        second_project = _rename_project_in_ole(
            donor_project, "Project", "Unsafe1", work_dir)
    else:
        second_project = donor_project

    path = os.path.join(work_dir, "two-projects-%s.docm" % label)
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as output:
        for name, data in entries:
            output.writestr(name, data)
        output.writestr("word/vbaProject2.bin", second_project)
    return path


class TestMacroPermissions(unittest.TestCase):
    """End-to-end tests using two harmless VBA projects in one document."""

    @classmethod
    def setUpClass(cls):
        cls.work_dir = tempfile.mkdtemp(prefix="oletools-macro-permissions-")
        cls.distinct_document = _build_two_project_document(
            cls.work_dir, distinct_names=True, label="distinct")
        cls.same_name_document = _build_two_project_document(
            cls.work_dir, distinct_names=False, label="same-name")

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.work_dir, ignore_errors=True)

    def _projects_by_name(self, document):
        return {project.name: project
                for project in identify_vba_projects(document)}

    def test_static_identification_finds_both_projects(self):
        projects = identify_vba_projects(self.distinct_document)
        self.assertEqual(len(projects), 2)
        self.assertEqual({project.name for project in projects},
                         {"Project", "Unsafe1"})
        self.assertEqual({project.part for project in projects},
                         {"word/vbaProject.bin", "word/vbaProject2.bin"})
        self.assertEqual({project.stream_path for project in projects},
                         {"PROJECT"})
        for project in projects:
            self.assertTrue(project.project_id.endswith("::PROJECT"))
            self.assertIn("NewMacros", project.modules)

    def test_two_projects_receive_different_decisions(self):
        projects = self._projects_by_name(self.distinct_document)
        statement = evaluate_macro_permissions(
            self.distinct_document,
            [
                {
                    "project_id": projects["Project"].project_id,
                    "status": "approved",
                    "signer": "CN=Approved Publisher",
                },
                {
                    "project_id": projects["Unsafe1"].project_id,
                    "status": "untrusted",
                    "reason": "publisher is not in the allowlist",
                },
            ],
        )

        self.assertFalse(statement.allowed)
        self.assertEqual(statement.status, PermissionStatus.DENIED)
        self.assertEqual(statement.status, "known_unauthorized")
        decisions = {decision.project.name: decision
                     for decision in statement.projects}
        self.assertEqual(decisions["Project"].status,
                         PermissionStatus.APPROVED)
        self.assertEqual(decisions["Unsafe1"].status,
                         PermissionStatus.KNOWN_UNAUTHORIZED)
        self.assertEqual([decision.project.name
                          for decision in statement.unauthorized_projects],
                         ["Unsafe1"])
        self.assertIn("publisher is not in the allowlist",
                      statement.explain())

    def test_one_approval_does_not_cover_the_other_project(self):
        projects = self._projects_by_name(self.distinct_document)
        statement = evaluate_macro_permissions(
            self.distinct_document,
            {projects["Project"].project_id: "approved"},
        )

        self.assertFalse(statement.allowed)
        self.assertEqual(statement.status,
                         PermissionStatus.COVERAGE_INCOMPLETE)
        self.assertEqual(statement.status, "coverage_incomplete")
        decisions = {decision.project.name: decision
                     for decision in statement.projects}
        self.assertEqual(decisions["Project"].status,
                         PermissionStatus.APPROVED)
        self.assertEqual(decisions["Unsafe1"].status,
                         PermissionStatus.COVERAGE_INCOMPLETE)
        self.assertEqual([decision.project.name
                          for decision in statement.uncovered_projects],
                         ["Unsafe1"])

    def test_unknown_status_is_coverage_incomplete_not_unauthorized(self):
        projects = self._projects_by_name(self.distinct_document)
        statement = evaluate_macro_permissions(
            self.distinct_document,
            {
                projects["Project"].project_id: "approved",
                projects["Unsafe1"].project_id: {
                    "status": "error",
                    "reason": "signature checker crashed",
                },
            },
        )

        self.assertEqual(statement.status,
                         PermissionStatus.COVERAGE_INCOMPLETE)
        decisions = {decision.project.name: decision
                     for decision in statement.projects}
        self.assertEqual(decisions["Unsafe1"].status,
                         PermissionStatus.COVERAGE_INCOMPLETE)
        self.assertFalse(statement.unauthorized_projects)

    def test_all_projects_approved_is_allowed(self):
        projects = self._projects_by_name(self.distinct_document)
        statement = evaluate_macro_permissions(
            self.distinct_document,
            {project.project_id: "approved" for project in projects.values()},
        )

        self.assertTrue(statement.allowed)
        self.assertEqual(statement.status, PermissionStatus.ALLOWED)
        self.assertEqual(len(statement.approved_projects), 2)

    def test_stale_verification_is_reported_as_project_missing(self):
        projects = self._projects_by_name(self.distinct_document)
        verifications = {
            project.project_id: "approved" for project in projects.values()
        }
        verifications["word/ghostProject.bin::PROJECT"] = "approved"

        statement = evaluate_macro_permissions(
            self.distinct_document, verifications)

        self.assertFalse(statement.allowed)
        self.assertEqual(statement.status, PermissionStatus.PROJECT_MISSING)
        self.assertEqual(statement.status, "project_missing")
        self.assertEqual(statement.missing_projects,
                         ["word/ghostProject.bin::PROJECT"])
        self.assertEqual(len(statement.approved_projects), 2)

    def test_ambiguous_name_never_approves_all_matching_projects(self):
        projects = identify_vba_projects(self.same_name_document)
        self.assertEqual(len(projects), 2)
        self.assertEqual({project.name for project in projects}, {"Project"})

        statement = evaluate_macro_permissions(
            self.same_name_document, {"Project": "approved"})

        self.assertFalse(statement.allowed)
        self.assertEqual(statement.status,
                         PermissionStatus.COVERAGE_INCOMPLETE)
        self.assertEqual(len(statement.uncovered_projects), 2)
        self.assertIn("ambiguous", statement.explain())

    def test_unique_project_names_can_be_used_as_selectors(self):
        statement = evaluate_macro_permissions(
            self.distinct_document,
            {"Project": "approved", "Unsafe1": "approved"},
        )
        self.assertTrue(statement.allowed)

    def test_unsigned_project_is_known_unauthorized(self):
        projects = self._projects_by_name(self.distinct_document)
        statement = evaluate_macro_permissions(
            self.distinct_document,
            {
                projects["Project"].project_id: "approved",
                projects["Unsafe1"].project_id: "unsigned",
            },
        )
        self.assertEqual(statement.status, PermissionStatus.DENIED)
        self.assertEqual([decision.project.name
                          for decision in statement.unauthorized_projects],
                         ["Unsafe1"])

    def test_verifier_missing_disagreement_fails_closed(self):
        projects = self._projects_by_name(self.distinct_document)
        statement = evaluate_macro_permissions(
            self.distinct_document,
            {
                projects["Project"].project_id: "approved",
                projects["Unsafe1"].project_id: "not_found",
            },
        )
        self.assertEqual(statement.status, PermissionStatus.DENIED)
        decisions = {decision.project.name: decision
                     for decision in statement.projects}
        self.assertEqual(decisions["Unsafe1"].status,
                         PermissionStatus.KNOWN_UNAUTHORIZED)
        self.assertIn("static identification found it",
                      decisions["Unsafe1"].reasons[0])

    def test_document_without_macro_projects_is_allowed(self):
        statement = evaluate_macro_permissions(CLEAN_DOCX, {})
        self.assertTrue(statement.allowed)
        self.assertEqual(statement.status, PermissionStatus.NO_PROJECTS)

    def test_xlm_macros_are_not_covered_by_project_approval(self):
        statement = evaluate_macro_permissions(XLM_XLS, {})
        self.assertFalse(statement.allowed)
        self.assertEqual(statement.status,
                         PermissionStatus.COVERAGE_INCOMPLETE)
        self.assertTrue(statement.has_xlm_macros)

    def test_openxml_xlm_macrosheet_is_not_ignored(self):
        path = os.path.join(self.work_dir, "xlm-only.xlsx")
        with zipfile.ZipFile(path, "w") as archive:
            archive.writestr(
                "[Content_Types].xml",
                "<Types xmlns=\"http://schemas.openxmlformats.org/"
                "package/2006/content-types\"/>")
            archive.writestr(
                "xl/macrosheets/sheet1.xml",
                "<xm:macrosheet xmlns:xm=\"http://schemas.microsoft.com/"
                "office/excel/2006/main\"/>")

        statement = evaluate_macro_permissions(path, {})
        self.assertFalse(statement.allowed)
        self.assertEqual(statement.status,
                         PermissionStatus.COVERAGE_INCOMPLETE)
        self.assertTrue(statement.has_xlm_macros)

    def test_statement_is_json_serializable(self):
        projects = self._projects_by_name(self.distinct_document)
        statement = evaluate_macro_permissions(
            self.distinct_document,
            {project.project_id: "approved" for project in projects.values()},
        )
        encoded = json.dumps(statement.as_dict(), sort_keys=True)
        decoded = json.loads(encoded)
        self.assertTrue(decoded["allowed"])
        self.assertEqual(len(decoded["projects"]), 2)

    def test_pure_builder_accepts_plain_project_dicts(self):
        statement = build_permission_statement(
            [
                {"project_id": "one::PROJECT", "name": "One"},
                {"project_id": "two::PROJECT", "name": "Two"},
            ],
            {"One": "approved", "Two": "untrusted"},
        )
        self.assertFalse(statement.allowed)
        self.assertEqual(statement.status, PermissionStatus.DENIED)
        decisions = {decision.project.name: decision
                     for decision in statement.projects}
        self.assertEqual(decisions["One"].status, PermissionStatus.APPROVED)
        self.assertEqual(decisions["Two"].status,
                         PermissionStatus.KNOWN_UNAUTHORIZED)


if __name__ == "__main__":
    unittest.main()
