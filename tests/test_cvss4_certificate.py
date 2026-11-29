import ast
import copy
import json
import math
import re
import sys
import unittest
from os import path

sys.path.insert(0, path.dirname(path.dirname(path.abspath(__file__))))

from cvss import CVSS4, validate_certificate
from cvss.certificate4 import (
    CERTIFICATE_ALGORITHM,
    CERTIFICATE_SCHEMA,
    CERTIFICATE_VERSION,
    CVSS4_VERSION,
    verify_certificate,
)
from cvss.constants4 import CVSS_LOOKUP_GLOBAL
from cvss.exceptions import CVSS4CertificateInvalid

WD = path.dirname(path.abspath(sys.argv[0]))

# This vector reaches macro-vector 210200.  It therefore exercises absent
# next-lower lookup rows (EQ1/EQ2/EQ4/EQ5), the two-branch EQ3/EQ6 lookup and
# several non-zero distances at once.
FULL_CERTIFICATE_VECTOR = (
    "CVSS:4.0/AV:A/AC:L/AT:P/PR:L/UI:P/VC:H/VI:H/VA:H/SC:L/SI:L/SA:L"
)

ZERO_IMPACT_VECTOR = (
    "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N/SC:N/SI:N/SA:N"
)


def _vector_for_macro(macro):
    eq1, eq2, eq3, eq4, eq5, eq6 = [int(value) for value in macro]
    metrics = {}

    if eq1 == 0:
        metrics.update(AV="N", PR="N", UI="N")
    elif eq1 == 1:
        metrics.update(AV="N", PR="L", UI="N")
    else:
        metrics.update(AV="P", PR="N", UI="N")

    if eq2 == 0:
        metrics.update(AC="L", AT="N")
    else:
        metrics.update(AC="H", AT="N")

    if eq3 == 0:
        metrics.update(VC="H", VI="H", VA="H")
    elif eq3 == 1:
        metrics.update(VC="H", VI="L", VA="H")
    else:
        metrics.update(VC="L", VI="L", VA="L")

    if eq4 == 0:
        metrics.update(SC="L", SI="L", SA="L", MSI="S")
    elif eq4 == 1:
        metrics.update(SC="H", SI="L", SA="L")
    else:
        metrics.update(SC="L", SI="L", SA="L")

    metrics["E"] = {0: "A", 1: "P", 2: "U"}[eq5]
    if eq6 == 0:
        metrics.update(CR="H", IR="L", AR="L")
    else:
        metrics.update(CR="L", IR="L", AR="L")

    order = [
        "AV",
        "AC",
        "AT",
        "PR",
        "UI",
        "VC",
        "VI",
        "VA",
        "SC",
        "SI",
        "SA",
        "E",
        "CR",
        "IR",
        "AR",
        "MSI",
    ]
    return "CVSS:4.0/" + "/".join(
        "{0}:{1}".format(metric, metrics[metric]) for metric in order if metric in metrics
    )


def _iter_leaf_paths(value, prefix=""):
    if isinstance(value, dict):
        for key in value:
            child = "{0}.{1}".format(prefix, key) if prefix else key
            for item in _iter_leaf_paths(value[key], child):
                yield item
    elif isinstance(value, list):
        for index, item in enumerate(value):
            child = "{0}[{1}]".format(prefix, index)
            for leaf in _iter_leaf_paths(item, child):
                yield leaf
    else:
        yield prefix


def _path_parts(path):
    parts = []
    for name, index in re.findall(r"\.?([^\.\[]+)|\[(\d+)\]", path):
        parts.append(name if name else int(index))
    return parts


def _get_path(value, parts):
    for part in parts:
        value = value[part]
    return value


def _set_path(value, parts, replacement):
    for part in parts[:-1]:
        value = value[part]
    value[parts[-1]] = replacement


def _alternative(value):
    if isinstance(value, bool):
        return not value
    if isinstance(value, (int, float)):
        return value + 1.5
    if isinstance(value, str):
        return value + "-tampered"
    if value is None:
        return 0
    raise TypeError("unsupported certificate leaf: {0!r}".format(value))


def _load_official_vectors(filename):
    rows = []
    with open(path.join(WD, filename)) as handle:
        for line in handle:
            line = line.strip()
            if not line:
                continue
            vector, expected = line.split(" - ", 1)
            expected = expected.strip()
            try:
                score = float(expected.replace("(", "").replace(")", ""))
            except ValueError:
                score = float(ast.literal_eval(expected)[0])
            rows.append((vector, score))
    return rows


class TestCVSS4Certificate(unittest.TestCase):
    def assert_certificate_valid(self, vector, expected_score=None):
        cvss = CVSS4(vector)
        if expected_score is not None:
            self.assertEqual(expected_score, cvss.base_score, vector)
        certificate = cvss.certificate()
        report = validate_certificate(certificate, vector)
        self.assertTrue(report["valid"], (vector, report["errors"][:3]))
        self.assertEqual(cvss.base_score, certificate["base_score"], vector)
        self.assertEqual(cvss.base_score, certificate["rounding"]["rounded_score"], vector)
        self.assertEqual(vector, certificate["vector"], vector)
        return certificate

    def test_official_vectors_have_valid_certificates(self):
        # Small official files are checked in full.
        for filename in [
            "vectors_simple4",
            "vectors_supplemental4",
            "vectors_security4",
            "vectors_threat4",
        ]:
            for vector, expected in _load_official_vectors(filename):
                self.assert_certificate_valid(vector, expected)

        # All mandatory-field combinations are checked in full; the larger
        # modified/random files are sampled across the whole file.
        for filename, stride in [
            ("vectors_base4", 1),
            ("vectors_modified4", 499),
            ("vectors_random4", 997),
        ]:
            rows = _load_official_vectors(filename)
            for vector, expected in rows[::stride]:
                self.assert_certificate_valid(vector, expected)

    def test_every_lookup_row_and_macro_boundary(self):
        self.assertEqual(270, len(CVSS_LOOKUP_GLOBAL))
        for macro in CVSS_LOOKUP_GLOBAL:
            vector = _vector_for_macro(macro)
            cvss = CVSS4(vector)
            self.assertEqual(macro, cvss.macroVector(), vector)
            certificate = self.assert_certificate_valid(vector, cvss.base_score)
            self.assertEqual(macro, certificate["macro_vector"]["value"], vector)
            self.assertEqual(macro, certificate["lookup_table"]["current"]["key"], vector)
            self.assertEqual(
                CVSS_LOOKUP_GLOBAL[macro],
                certificate["lookup_table"]["current"]["value"],
                vector,
            )

    def test_rounding_boundaries(self):
        # 8.75 is a half-way value at one decimal place.  The kernel must use
        # ROUND_HALF_UP rather than banker's rounding, so it becomes 8.8.
        vectors = [
            "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:L/VA:N/SC:L/SI:L/SA:L",
            "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:L/VA:N/SC:L/SI:L/SA:N",
            "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:L/VA:N/SC:L/SI:N/SA:L",
        ]
        for vector in vectors:
            certificate = self.assert_certificate_valid(vector, 8.8)
            self.assertEqual(8.75, certificate["rounding"]["value_before_clamp"])
            self.assertEqual(8.75, certificate["rounding"]["value_after_clamp"])
            self.assertEqual(8.8, certificate["rounding"]["rounded_score"])

        # Lower and upper clamp boundaries.
        zero = self.assert_certificate_valid(ZERO_IMPACT_VECTOR, 0.0)
        self.assertTrue(zero["zero_impact"])
        self.assertEqual("early_exit", zero["rounding"]["method"])

        top = (
            "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H"
        )
        certificate = self.assert_certificate_valid(top, 10.0)
        self.assertEqual(10.0, certificate["rounding"]["value_after_clamp"])
        self.assertEqual(10.0, certificate["rounding"]["rounded_score"])

    def test_each_field_tamper_is_located(self):
        certificate = self.assert_certificate_valid(FULL_CERTIFICATE_VECTOR)
        checked = 0
        for leaf_path in _iter_leaf_paths(certificate):
            parts = _path_parts(leaf_path)
            original = _get_path(certificate, parts)
            tampered = copy.deepcopy(certificate)
            _set_path(tampered, parts, _alternative(original))

            report = validate_certificate(tampered, FULL_CERTIFICATE_VECTOR)
            checked += 1
            self.assertFalse(report["valid"], leaf_path)
            self.assertTrue(
                any(error["path"] == leaf_path for error in report["errors"]),
                (leaf_path, [error["path"] for error in report["errors"][:5]]),
            )
            error = [error for error in report["errors"] if error["path"] == leaf_path][0]
            self.assertIn("mismatch", error["message"].lower())
        self.assertGreater(checked, 150)

    def test_missing_fields_are_located(self):
        certificate = self.assert_certificate_valid(FULL_CERTIFICATE_VECTOR)
        paths = [
            "schema",
            "version",
            "cvss_version",
            "algorithm",
            "vector",
            "effective_metrics",
            "zero_impact",
            "early_exit",
            "macro_vector",
            "macro_vector.eq3",
            "lookup_table",
            "lookup_table.next_lower.eq3eq6",
            "lookup_table.next_lower.eq3eq6.branches",
            "distance",
            "distance.evaluations",
            "distance.selected.distances.AV",
            "interpolation",
            "interpolation.percent_to_next.eq3eq6",
            "rounding",
            "rounding.value_before_clamp",
            "base_score",
            "severity",
        ]
        for leaf_path in paths:
            parts = _path_parts(leaf_path)
            tampered = copy.deepcopy(certificate)
            parent = _get_path(tampered, parts[:-1])
            del parent[parts[-1]]

            report = validate_certificate(tampered, FULL_CERTIFICATE_VECTOR)
            self.assertFalse(report["valid"], leaf_path)
            self.assertTrue(
                any(error["path"] == leaf_path for error in report["errors"]),
                (leaf_path, [error["path"] for error in report["errors"][:5]]),
            )
            self.assertIn("missing", report["errors"][0]["message"].lower())

    def test_version_identity_is_checked(self):
        certificate = self.assert_certificate_valid(FULL_CERTIFICATE_VECTOR)
        for field, replacement in [
            ("schema", "unknown-schema"),
            ("version", "2.0"),
            ("cvss_version", "3.1"),
            ("algorithm", "unknown-algorithm"),
        ]:
            tampered = copy.deepcopy(certificate)
            tampered[field] = replacement
            report = validate_certificate(tampered, FULL_CERTIFICATE_VECTOR)
            self.assertFalse(report["valid"], field)
            self.assertTrue(any(error["path"] == field for error in report["errors"]), field)

        self.assertEqual(CERTIFICATE_SCHEMA, certificate["schema"])
        self.assertEqual(CERTIFICATE_VERSION, certificate["version"])
        self.assertEqual(CVSS4_VERSION, certificate["cvss_version"])
        self.assertEqual(CERTIFICATE_ALGORITHM, certificate["algorithm"])

    def test_validator_does_not_call_scoring_kernel(self):
        certificate = self.assert_certificate_valid(FULL_CERTIFICATE_VECTOR)
        original_compute = CVSS4.compute_base_score
        original_macro = CVSS4.macroVector

        def fail(*args, **kwargs):
            raise AssertionError("validator called the scoring kernel")

        CVSS4.compute_base_score = fail
        CVSS4.macroVector = fail
        try:
            report = validate_certificate(certificate, FULL_CERTIFICATE_VECTOR)
            alias_report = verify_certificate(certificate, FULL_CERTIFICATE_VECTOR)
        finally:
            CVSS4.compute_base_score = original_compute
            CVSS4.macroVector = original_macro

        self.assertTrue(report["valid"])
        self.assertTrue(alias_report["valid"])

    def test_raise_on_error_exposes_report(self):
        certificate = self.assert_certificate_valid(FULL_CERTIFICATE_VECTOR)
        certificate["macro_vector"]["eq1"] = "9"
        with self.assertRaises(CVSS4CertificateInvalid) as raised:
            validate_certificate(certificate, FULL_CERTIFICATE_VECTOR, raise_on_error=True)
        self.assertFalse(raised.exception.report["valid"])
        self.assertEqual("macro_vector.eq1", raised.exception.report["errors"][0]["path"])

    def test_certificate_is_json_serializable(self):
        for vector in [FULL_CERTIFICATE_VECTOR, ZERO_IMPACT_VECTOR]:
            certificate = CVSS4(vector).certificate()
            encoded = json.dumps(certificate)
            self.assertNotIn("NaN", encoded)
            self.assertNotIn("Infinity", encoded)
            decoded = json.loads(encoded)
            self.assertTrue(validate_certificate(decoded, vector)["valid"])

    def test_original_score_api_is_compatible(self):
        vector = FULL_CERTIFICATE_VECTOR
        plain = CVSS4(vector)
        certified = CVSS4(vector, certificate=True)
        self.assertEqual(plain.scores(), certified.scores())
        self.assertEqual(plain.severities(), certified.severities())
        self.assertEqual(plain.as_json(), certified.as_json())
        self.assertEqual(plain.rh_vector(), certified.rh_vector())
        self.assertEqual((5.4,), plain.scores())
        self.assertTrue(validate_certificate(certified.certificate(), vector)["valid"])

        rh = CVSS4.from_rh_vector(plain.rh_vector())
        self.assertEqual(plain.scores(), rh.scores())

    def test_effective_metric_resolution_is_recorded(self):
        vector = (
            "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H/"
            "MAV:L/MVC:N/E:P/CR:M/IR:L/AR:H"
        )
        certificate = self.assert_certificate_valid(vector)
        metrics = certificate["effective_metrics"]
        self.assertEqual("L", metrics["AV"])
        self.assertEqual("N", metrics["VC"])
        self.assertEqual("P", metrics["E"])
        self.assertEqual("M", metrics["CR"])
        self.assertEqual("H", metrics["AR"])


if __name__ == "__main__":
    unittest.main()
