"""Match shadow findings against the human review ledger.

A historical verdict is only carried over when the evidence is
equivalent: same fingerprint (test ID + normalized code) and unchanged
severity/confidence.  Location drift alone does not invalidate a
verdict; severity or confidence drift does.
"""

# Max line distance for two entries of the same file+test to be
# considered "the same spot" when their evidence no longer matches.
DRIFT_WINDOW = 5


def _pick_fingerprint_match(candidates, finding):
    """Among ledger entries sharing a fingerprint, prefer same file."""
    same_file = [c for c in candidates if c[1]["file"] == finding["file"]]
    pool = same_file or candidates
    return min(pool, key=lambda c: abs(c[1]["line"] - finding["line"]))


def _nearest_same_spot(ledger, finding, used):
    best = None
    for idx, entry in enumerate(ledger):
        if idx in used:
            continue
        if entry["file"] != finding["file"]:
            continue
        if entry["test_id"] != finding["test_id"]:
            continue
        distance = abs(entry["line"] - finding["line"])
        if distance <= DRIFT_WINDOW and (
            best is None or distance < best[0]
        ):
            best = (distance, idx, entry)
    return (best[1], best[2]) if best else (None, None)


def compare(ledger, shadow_findings):
    """Classify each shadow finding against historical review verdicts.

    Returns ``(decisions, resolved)`` where *decisions* is one dict per
    shadow finding and *resolved* lists ledger entries that no longer
    reproduce under the shadow profile.
    """
    by_fp = {}
    for idx, entry in enumerate(ledger):
        by_fp.setdefault(entry["fingerprint"], []).append((idx, entry))

    used = set()
    decisions = []
    for finding in shadow_findings:
        decision = {
            "finding": finding,
            "status": None,
            "applied_verdict": None,
            "ledger_entry": None,
            "drift": [],
        }
        candidates = [
            (i, e) for i, e in by_fp.get(finding["fingerprint"], [])
            if i not in used
        ]
        if candidates:
            idx, entry = _pick_fingerprint_match(candidates, finding)
            used.add(idx)
            drift = []
            if (
                entry["file"] != finding["file"]
                or entry["line"] != finding["line"]
            ):
                drift.append("location")
            if entry["severity"] != finding["severity"]:
                drift.append("severity")
            if entry["confidence"] != finding["confidence"]:
                drift.append("confidence")
            decision["drift"] = drift
            decision["ledger_entry"] = entry
            if any(d != "location" for d in drift):
                # Evidence is equivalent but the rule metadata moved;
                # the old verdict must be re-confirmed, not copied.
                decision["status"] = "reconfirm"
            else:
                decision["status"] = "carried"
                decision["applied_verdict"] = entry.get("verdict")
        else:
            idx, entry = _nearest_same_spot(ledger, finding, used)
            if entry is not None:
                used.add(idx)
                decision["status"] = "evidence_changed"
                decision["ledger_entry"] = entry
            else:
                decision["status"] = "new"
        decisions.append(decision)

    resolved = [e for i, e in enumerate(ledger) if i not in used]
    return decisions, resolved


def diff_runs(baseline, shadow):
    """Attribute differences between two runs to the profile change."""
    base_by_fp = {f["fingerprint"]: f for f in baseline}
    shad_by_fp = {f["fingerprint"]: f for f in shadow}
    introduced = [
        f for fp, f in shad_by_fp.items() if fp not in base_by_fp
    ]
    dropped = [f for fp, f in base_by_fp.items() if fp not in shad_by_fp]
    severity_changed = []
    for fp in base_by_fp.keys() & shad_by_fp.keys():
        old, new = base_by_fp[fp], shad_by_fp[fp]
        if old["severity"] != new["severity"]:
            severity_changed.append(
                {
                    "test_id": new["test_id"],
                    "file": new["file"],
                    "line": new["line"],
                    "old_severity": old["severity"],
                    "new_severity": new["severity"],
                }
            )
    return {
        "introduced": sorted(
            introduced, key=lambda f: (f["file"], f["line"])
        ),
        "dropped": sorted(dropped, key=lambda f: (f["file"], f["line"])),
        "severity_changed": severity_changed,
    }

