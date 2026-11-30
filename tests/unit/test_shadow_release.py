import os

import testtools

from shadow_release import compare, scan

DEMO = os.path.join(
    os.path.dirname(__file__), "..", "..", "shadow_release", "demo"
)


def _finding(**kwargs):
    base = {
        "test_id": "B102",
        "test_name": "exec_used",
        "severity": "MEDIUM",
        "confidence": "HIGH",
        "cwe": 78,
        "file": "app.py",
        "line": 10,
        "col": 4,
        "code": "exec(x)",
        "fingerprint": scan.fingerprint("B102", "exec(x)"),
    }
    base.update(kwargs)
    return base


class FingerprintTests(testtools.TestCase):
    def test_normalize_code_strips_whitespace_and_blank_lines(self):
        self.assertEqual(
            "exec(x)\ny = 1",
            scan.normalize_code("  exec(x)\n\n\ty = 1  "),
        )

    def test_fingerprint_stable_for_same_code(self):
        self.assertEqual(
            scan.fingerprint("B102", "exec(x)"),
            scan.fingerprint("B102", "exec(x)"),
        )

    def test_fingerprint_changes_with_code(self):
        self.assertNotEqual(
            scan.fingerprint("B102", "exec(x)"),
            scan.fingerprint("B102", "exec(y)"),
        )


class CompareTests(testtools.TestCase):
    def test_carried_with_location_drift(self):
        ledger = [_finding(line=10, verdict="false_positive")]
        shadow = [_finding(line=42)]
        decisions, resolved = compare.compare(ledger, shadow)
        self.assertEqual([], resolved)
        self.assertEqual("carried", decisions[0]["status"])
        self.assertEqual(["location"], decisions[0]["drift"])
        self.assertEqual("false_positive", decisions[0]["applied_verdict"])

    def test_severity_drift_forces_reconfirm(self):
        ledger = [_finding(verdict="true_positive")]
        shadow = [_finding(severity="HIGH")]
        decisions, _ = compare.compare(ledger, shadow)
        self.assertEqual("reconfirm", decisions[0]["status"])
        self.assertIn("severity", decisions[0]["drift"])
        self.assertIsNone(decisions[0]["applied_verdict"])

    def test_evidence_changed_near_same_spot(self):
        ledger = [_finding(line=10, verdict="false_positive")]
        changed = _finding(
            line=12, code="exec(y)",
            fingerprint=scan.fingerprint("B102", "exec(y)"),
        )
        decisions, _ = compare.compare(ledger, [changed])
        self.assertEqual("evidence_changed", decisions[0]["status"])
        self.assertIsNone(decisions[0]["applied_verdict"])

    def test_new_finding_and_resolved_ledger_entry(self):
        ledger = [
            _finding(
                test_id="B301",
                fingerprint=scan.fingerprint("B301", "pickle.loads(x)"),
            )
        ]
        shadow = [
            _finding(
                test_id="B602",
                fingerprint=scan.fingerprint("B602", "subprocess.call(1)"),
            )
        ]
        decisions, resolved = compare.compare(ledger, shadow)
        self.assertEqual("new", decisions[0]["status"])
        self.assertEqual(1, len(resolved))


class DiffRunsTests(testtools.TestCase):
    def test_introduced_dropped_and_severity_changed(self):
        old = _finding(test_id="B301", severity="MEDIUM")
        new_same = _finding(test_id="B301", severity="HIGH")
        added = _finding(
            test_id="B602",
            fingerprint=scan.fingerprint("B602", "subprocess.call(1)"),
        )
        diff = compare.diff_runs([old], [new_same, added])
        self.assertEqual([added], diff["introduced"])
        self.assertEqual([], diff["dropped"])
        self.assertEqual(1, len(diff["severity_changed"]))
        self.assertEqual("MEDIUM", diff["severity_changed"][0]["old_severity"])
        self.assertEqual("HIGH", diff["severity_changed"][0]["new_severity"])


class DemoScanTests(testtools.TestCase):
    def test_shadow_profile_widens_scope_and_raises_severity(self):
        baseline_profile = scan.load_profile(
            os.path.join(DEMO, "baseline_profile.json")
        )
        shadow_profile = scan.load_profile(
            os.path.join(DEMO, "shadow_profile.json")
        )
        target = os.path.join(DEMO, "src")
        baseline = scan.scan(target, baseline_profile)
        shadow = scan.scan(target, shadow_profile)

        base_ids = {f["test_id"] for f in baseline}
        shadow_ids = {f["test_id"] for f in shadow}
        self.assertEqual({"B102", "B301"}, base_ids)
        self.assertEqual({"B102", "B301", "B602"}, shadow_ids)

        b301 = next(f for f in shadow if f["test_id"] == "B301")
        self.assertEqual("HIGH", b301["severity"])

        # B102 moved between src_old and src but keeps its fingerprint.
        old = scan.scan(os.path.join(DEMO, "src_old"), baseline_profile)
        old_b102 = next(f for f in old if f["test_id"] == "B102")
        new_b102 = next(f for f in shadow if f["test_id"] == "B102")
        self.assertNotEqual(old_b102["line"], new_b102["line"])
        self.assertEqual(old_b102["fingerprint"], new_b102["fingerprint"])
