import ast
import contextlib
import io
import json
import os
import sys
import tempfile
import unittest

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, REPO_ROOT)

from pycparser import interface_review
from pycparser.interface_review import ReviewError, review_sources


class InterfaceReviewTest(unittest.TestCase):
    def review(self, interface, definitions=(), **kwargs):
        return review_sources(interface, list(definitions), **kwargs)

    def test_identical_signature_passes(self):
        text = "typedef unsigned long size_t;\nint f(const char *in, size_t n);\n"
        report = self.review(text, [("defs.h", text)])
        self.assertEqual(report.verdict, "pass")
        self.assertEqual(report.functions[0].status, "match")
        self.assertEqual(report.error_count, 0)

    def test_typedef_chain_and_macro_alias(self):
        interface = (
            "#define API_ENC encrypt\n"
            "typedef unsigned long size_t;\n"
            "typedef size_t length_t;\n"
            "int API_ENC(const char buf[16], length_t n);\n"
        )
        definition = (
            "typedef unsigned long size_t;\n"
            "int encrypt(const char *buf, size_t n);\n"
        )
        report = self.review(interface, [("defs.h", definition)])
        func = report.functions[0]
        self.assertEqual(report.verdict, "pass")
        self.assertEqual(func.status, "match")
        self.assertEqual(func.match_kind, "alias")
        self.assertEqual(func.alias_path, ["API_ENC", "encrypt"])

    def test_parameter_reordering_is_an_error_with_evidence(self):
        interface = "int seal(int count, int flags);\n"
        definition = "int seal(int flags, int count);\n"
        report = self.review(interface, [("defs.h", definition)])
        func = report.functions[0]
        self.assertEqual(func.status, "mismatch")
        codes = {finding.code for finding in func.findings}
        self.assertIn("parameter_reordered", codes)
        reorder = next(f for f in func.findings if f.code == "parameter_reordered")
        self.assertEqual(reorder.severity, "error")
        roles = [evidence.role for evidence in reorder.evidence]
        self.assertIn("interface", roles)
        self.assertIn("definition", roles)
        self.assertTrue(all(evidence.site.line > 0 for evidence in reorder.evidence))

    def test_signature_type_mismatch(self):
        interface = "typedef unsigned long size_t;\nint write(void *buf, size_t n);\n"
        definition = (
            "typedef unsigned long size_t;\n"
            "int write(void *buf, unsigned int n);\n"
        )
        report = self.review(interface, [("defs.h", definition)])
        func = report.functions[0]
        self.assertEqual(func.status, "mismatch")
        finding = next(f for f in func.findings if f.code == "signature_mismatch")
        self.assertEqual(finding.details["kind"], "base_type")
        self.assertEqual(finding.details["position"], 1)
        self.assertEqual(len(finding.evidence), 2)
        self.assertIn("size_t n", finding.evidence[0].site.excerpt)
        self.assertIn("unsigned int n", finding.evidence[1].site.excerpt)

    def test_const_only_difference_is_a_warning(self):
        report = self.review(
            "int f(char *buf, unsigned long n);\n",
            [("defs.h", "int f(const char *buf, unsigned long n);\n")],
        )
        func = report.functions[0]
        self.assertEqual(func.status, "match")
        finding = next(f for f in func.findings if f.code == "qualifier_mismatch")
        self.assertEqual(finding.severity, "warning")
        self.assertEqual(report.verdict, "pass")

    def test_missing_definition_stays_unresolved(self):
        report = self.review(
            "int only_here(void);\n",
            [("defs.h", "int something_else(void);\n")],
        )
        self.assertEqual(report.verdict, "incomplete")
        func = report.functions[0]
        self.assertEqual(func.status, "unresolved")
        self.assertEqual(func.findings[0].code, "missing_definition")
        self.assertIsNone(func.definition)
        self.assertEqual(report.unresolved_count, 1)

    def test_empty_interface_is_incomplete_not_pass(self):
        report = self.review("", [("defs.h", "int f(int n);\n")])
        self.assertEqual(report.functions, [])
        self.assertEqual(report.verdict, "incomplete")

    def test_benign_length_unit_difference_has_locatable_evidence(self):
        interface = (
            "typedef unsigned long size_t;\n"
            "int read(const unsigned char *in, size_t in_bytes,\n"
            "         unsigned char *out, size_t out_count);\n"
        )
        definition = (
            "typedef unsigned long size_t;\n"
            "int read(const unsigned char *in, size_t in_count,\n"
            "         unsigned char *out, size_t out_count);\n"
        )
        report = self.review(interface, [("defs.h", definition)])
        func = report.functions[0]
        # Types agree, so the release is benign, but the unit change must be
        # surfaced with evidence rather than silently dropped.
        self.assertEqual(func.status, "match")
        self.assertEqual(report.verdict, "pass")
        finding = next(f for f in func.findings if f.code == "length_unit_mismatch")
        self.assertEqual(finding.severity, "warning")
        self.assertEqual(finding.details["interface_unit"], "bytes")
        self.assertEqual(finding.details["definition_unit"], "elements")
        by_role = {evidence.role: evidence for evidence in finding.evidence}
        self.assertIn("interface", by_role)
        self.assertIn("definition", by_role)
        iface_ev = by_role["interface"]
        def_ev = by_role["definition"]
        self.assertEqual(iface_ev.site.file, "interface.h")
        self.assertEqual(iface_ev.site.line, 2)
        self.assertGreater(iface_ev.site.column, 1)
        self.assertIn("in_bytes", iface_ev.site.excerpt)
        self.assertEqual(def_ev.site.file, "defs.h")
        self.assertEqual(def_ev.site.line, 2)
        self.assertGreater(def_ev.site.column, 1)
        self.assertIn("in_count", def_ev.site.excerpt)

    def test_shipped_benign_example_reports_unit_evidence(self):
        example = os.path.join(REPO_ROOT, "examples", "interface_review")
        report = interface_review.review_files(
            os.path.join(example, "generated.h"),
            [os.path.join(example, "reference.h")],
        )
        self.assertEqual(report.verdict, "pass")
        self.assertEqual(report.functions[0].match_kind, "alias")
        finding = next(
            f for f in report.functions[0].findings if f.code == "length_unit_mismatch"
        )
        sites = {evidence.role: evidence.site for evidence in finding.evidence}
        self.assertTrue(sites["interface"].excerpt.strip())
        self.assertTrue(sites["definition"].excerpt.strip())
        self.assertGreater(sites["interface"].line, 0)
        self.assertGreater(sites["definition"].line, 0)

    def test_unit_annotation_overrides_ambiguous_name(self):
        interface = (
            "typedef unsigned long size_t;\n"
            "int f(const char *in, size_t in_len /* @unit bytes */);\n"
        )
        definition = (
            "typedef unsigned long size_t;\n"
            "int f(const char *in, size_t in_len /* @unit elements */);\n"
        )
        report = self.review(interface, [("defs.h", definition)])
        finding = next(
            f for f in report.functions[0].findings if f.code == "length_unit_mismatch"
        )
        self.assertEqual(finding.details["interface_unit"], "bytes")
        self.assertEqual(finding.details["definition_unit"], "elements")
        self.assertEqual(finding.details["interface_unit_source"], "annotation")

    def test_unit_annotation_is_scoped_to_its_parameter(self):
        interface = (
            "typedef unsigned long size_t;\n"
            "int f(size_t len /* @unit bytes */,\n"
            "      size_t m_count /* @unit elements */);\n"
        )
        report = self.review(interface, [("defs.h", interface)])
        params = report.functions[0].interface.params
        self.assertEqual(params[0].name, "len")
        self.assertEqual(params[0].unit, "bytes")
        self.assertEqual(params[1].name, "m_count")
        self.assertEqual(params[1].unit, "elements")
        self.assertFalse(
            any(f.code == "length_unit_mismatch" for f in report.functions[0].findings)
        )

    def test_specific_unit_word_beats_generic_count_token(self):
        report = self.review(
            "typedef unsigned long size_t;\nint f(const char *p, size_t n_bytes);\n",
            [("defs.h", "typedef unsigned long size_t;\nint f(const char *p, size_t n_chars);\n")],
        )
        finding = next(
            f for f in report.functions[0].findings if f.code == "length_unit_mismatch"
        )
        self.assertEqual(finding.details["interface_unit"], "bytes")
        self.assertEqual(finding.details["definition_unit"], "chars")

    def test_json_model_provides_authoritative_units(self):
        interface = (
            "typedef unsigned long size_t;\n"
            "int put(void *buf, size_t n_count);\n"
        )
        model = """{
  "functions": {
    "put": {
      "return": "int",
      "params": [
        {"name": "buf", "type": "void *"},
        {"name": "n_count", "type": "size_t", "length": true, "unit": "bytes"}
      ]
    }
  }
}
"""
        report = self.review(interface, model_text=model, model_name="model.json")
        func = report.functions[0]
        self.assertEqual(func.status, "match")
        finding = next(f for f in func.findings if f.code == "length_unit_mismatch")
        def_ev = next(e for e in finding.evidence if e.role == "definition")
        self.assertEqual(def_ev.site.file, "model.json")
        self.assertEqual(def_ev.site.line, 7)
        self.assertIn("n_count", def_ev.site.excerpt)

    def test_include_is_recorded_not_followed(self):
        interface = (
            "#include <stdint.h>\n"
            "int f(uint32_t *buf, uint32_t n);\n"
        )
        report = self.review(interface, [("defs.h", "int f(uint32_t *buf, uint32_t n);\n")])
        self.assertEqual(report.verdict, "pass")
        diagnostics = [d["code"] for d in report.diagnostics]
        self.assertIn("include_not_followed", diagnostics)
        self.assertEqual(report.inputs["includes_recorded"][0]["file"], "stdint.h")

    def test_prelude_supplies_caller_typedefs(self):
        prelude = "typedef unsigned long mylen_t;\n"
        with self.assertRaises(ReviewError):
            self.review(
                "int f(const char *p, mylen_t n);\n",
                [("defs.h", "int f(const char *p, unsigned long n);\n")],
            )
        report = self.review(
            "int f(const char *p, mylen_t n);\n",
            [("defs.h", "int f(const char *p, unsigned long n);\n")],
            prelude=prelude,
        )
        self.assertEqual(report.verdict, "pass")
        self.assertEqual(report.functions[0].status, "match")

    def test_compiler_extensions_and_extern_c_are_ignored_with_diagnostics(self):
        interface = (
            "#ifdef __cplusplus\n"
            'extern "C" {\n'
            "#endif\n"
            "typedef unsigned long size_t;\n"
            'int __attribute__((visibility("default"))) '
            "f(const char *in, size_t n) __attribute__((nonnull(1)));\n"
            "int __declspec(dllexport) g(int * __restrict p, size_t n);\n"
            "int __stdcall h(int n);\n"
            "#ifdef __cplusplus\n"
            "}\n"
            "#endif\n"
        )
        definition = (
            "typedef unsigned long size_t;\n"
            "int f(const char *in, size_t n);\n"
            "int g(int *p, size_t n);\n"
            "int h(int n);\n"
        )
        report = self.review(interface, [("defs.h", definition)])
        self.assertEqual(report.verdict, "pass")
        self.assertEqual([func.status for func in report.functions], ["match"] * 3)
        codes = {diag["code"] for diag in report.diagnostics}
        self.assertIn("extern_c_removed", codes)
        self.assertIn("compiler_extension_ignored", codes)
        self.assertIn("calling_convention_ignored", codes)
        self.assertIn("assumed_undefined", codes)

    def test_unguarded_extern_c_block_is_transparent(self):
        interface = (
            'extern "C" {\n'
            "typedef unsigned long size_t;\n"
            "int f(const char *in, size_t n);\n"
            "}\n"
        )
        report = self.review(interface, [("defs.h", interface)])
        self.assertEqual(report.verdict, "pass")
        self.assertEqual(report.functions[0].status, "match")

    def test_parse_error_maps_back_to_original_line(self):
        with self.assertRaises(ReviewError) as caught:
            self.review("typedef unsigned long size_t;\nint f(;\n", [("defs.h", "int g(void);")])
        error = caught.exception
        self.assertEqual(error.filename, "interface.h")
        self.assertEqual(error.line, 2)
        self.assertIn("int f(;", error.excerpt)

    def test_conflicting_definitions_are_unresolved(self):
        report = self.review(
            "int f(int n);\n",
            [("a.h", "int f(int n);\n"), ("b.h", "int f(unsigned int n);\n")],
        )
        func = report.functions[0]
        self.assertEqual(func.status, "unresolved")
        self.assertEqual(func.findings[0].code, "conflicting_declarations")

    def test_conflicting_interface_declarations_produce_one_report(self):
        report = self.review(
            "int f(int n);\nint f(unsigned int n);\n",
            [("defs.h", "int f(int n);\n")],
        )
        self.assertEqual(len(report.functions), 1)
        func = report.functions[0]
        self.assertEqual(func.status, "unresolved")
        self.assertEqual(func.findings[0].code, "conflicting_declarations")

    def test_array_parameter_decays_to_pointer(self):
        report = self.review(
            "typedef unsigned long size_t;\nint f(const char buf[16], size_t n);\n",
            [("defs.h", "typedef unsigned long size_t;\nint f(const char *buf, size_t n);\n")],
        )
        self.assertEqual(report.functions[0].status, "match")
        self.assertEqual(report.functions[0].findings, [])

    def test_arity_mismatch_marks_length_unmatched(self):
        report = self.review("int f(int n);\n", [("defs.h", "int f(void);\n")])
        func = report.functions[0]
        self.assertEqual(func.status, "mismatch")
        codes = {finding.code for finding in func.findings}
        self.assertIn("arity_mismatch", codes)
        self.assertIn("length_parameter_unmatched", codes)

    def test_report_is_json_serializable(self):
        interface = "int f(int n);\n"
        report = self.review(interface, [("defs.h", "int f(int m);\n")])
        payload = json.dumps(report.to_dict())
        decoded = json.loads(payload)
        self.assertEqual(decoded["summary"]["verdict"], "pass")
        self.assertEqual(decoded["functions"][0]["status"], "match")

    def test_module_never_compiles_or_executes_input(self):
        with open(interface_review.__file__, "r", encoding="utf-8") as handle:
            source = handle.read()
        tree = ast.parse(source)

        forbidden_imports = {"subprocess", "ctypes", "cffi", "distutils", "setuptools"}
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    self.assertNotIn(alias.name.split(".")[0], forbidden_imports)
            if isinstance(node, ast.ImportFrom) and node.module:
                self.assertNotIn(node.module.split(".")[0], forbidden_imports)
            if isinstance(node, ast.Call):
                func = node.func
                if isinstance(func, ast.Name):
                    self.assertNotIn(func.id, {"eval", "exec", "compile", "__import__"})
                if isinstance(func, ast.Attribute):
                    self.assertNotEqual(func.attr, "system")
                    self.assertNotEqual(func.attr, "popen")
        self.assertNotIn("use_cpp=True", source)
        self.assertNotIn("os.system", source)

    def test_cli_json_and_exit_codes(self):
        with tempfile.TemporaryDirectory() as directory:
            interface = os.path.join(directory, "generated.h")
            definition = os.path.join(directory, "defs.h")
            with open(interface, "w", encoding="utf-8") as handle:
                handle.write("int f(int n);\n")
            with open(definition, "w", encoding="utf-8") as handle:
                handle.write("int f(int n);\n")

            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                code = interface_review.main(
                    [
                        "--interface",
                        interface,
                        "--definitions",
                        definition,
                        "--format",
                        "json",
                    ]
                )
            self.assertEqual(code, 0)
            self.assertEqual(json.loads(out.getvalue())["summary"]["verdict"], "pass")

            with open(interface, "w", encoding="utf-8") as handle:
                handle.write("int missing(void);\n")
            with open(definition, "w", encoding="utf-8") as handle:
                handle.write("int f(int n);\n")
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                code = interface_review.main(
                    [
                        "--interface",
                        interface,
                        "--definitions",
                        definition,
                        "--format",
                        "json",
                    ]
                )
            self.assertEqual(code, 2)
            self.assertEqual(json.loads(out.getvalue())["summary"]["verdict"], "incomplete")


if __name__ == "__main__":
    unittest.main()
