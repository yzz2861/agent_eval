"""Self-contained demo of the shadow-release comparison.

Scenario: the security team widens the rule scope (B602 subprocess
shell=True is now in scope) and raises B301 pickle severity from MEDIUM
to HIGH.  The demo shows:

1. a NEW true alert (B602) that needs triage;
2. an old alert (B102 exec) whose line moved but whose evidence is
   equivalent, so the historical "false_positive" verdict is carried;
3. an old alert (B301 pickle) whose severity drifted under the new
   profile, so its verdict is NOT auto-applied and needs reconfirming.

Run from the repository root:

    python -m shadow_release.demo.run_demo
"""

import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", ".."))

from shadow_release import compare, report, scan

HERE = os.path.dirname(os.path.abspath(__file__))


def _load(name):
    with open(os.path.join(HERE, name)) as fp:
        return json.load(fp)


def build_ledger():
    """Replay the historical review: scan the old source revision with
    the baseline profile and attach the recorded human verdicts."""
    baseline_profile = _load("baseline_profile.json")
    verdicts = _load("verdicts.json")
    old_findings = scan.scan(
        os.path.join(HERE, "src_old"), baseline_profile
    )
    ledger = []
    for finding in old_findings:
        entry = dict(finding)
        verdict = verdicts.get(finding["test_id"], {})
        entry.update(
            {
                "verdict": verdict.get("verdict", "unreviewed"),
                "reviewer": verdict.get("reviewer"),
                "note": verdict.get("note"),
            }
        )
        ledger.append(entry)
    return ledger


def main():
    baseline_profile = _load("baseline_profile.json")
    shadow_profile = _load("shadow_profile.json")
    target = os.path.join(HERE, "src")

    ledger = build_ledger()
    baseline = scan.scan(target, baseline_profile)
    shadow = scan.scan(target, shadow_profile)

    decisions, resolved = compare.compare(ledger, shadow)
    run_diff = compare.diff_runs(baseline, shadow)
    print(report.render_text(decisions, resolved, run_diff))

    by_test = {}
    for decision in decisions:
        by_test.setdefault(decision["finding"]["test_id"], []).append(decision)

    checks = [
        (
            "one NEW true alert (B602)",
            len(by_test.get("B602", [])) == 1
            and by_test["B602"][0]["status"] == "new",
        ),
        (
            "B102 carried with location drift, verdict reused",
            len(by_test.get("B102", [])) == 1
            and by_test["B102"][0]["status"] == "carried"
            and by_test["B102"][0]["drift"] == ["location"]
            and by_test["B102"][0]["applied_verdict"] == "false_positive",
        ),
        (
            "B301 severity drift forces reconfirm, verdict NOT copied",
            len(by_test.get("B301", [])) == 1
            and by_test["B301"][0]["status"] == "reconfirm"
            and "severity" in by_test["B301"][0]["drift"]
            and by_test["B301"][0]["applied_verdict"] is None,
        ),
    ]
    ok = True
    for label, passed in checks:
        print("%s %s" % ("PASS" if passed else "FAIL", label))
        ok = ok and passed
    print("DEMO OK" if ok else "DEMO FAILED")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())

