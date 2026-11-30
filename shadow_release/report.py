"""Render shadow-release comparison results as text."""

_STATUS_LABELS = {
    "carried": "CARRIED (verdict reused)",
    "reconfirm": "RECONFIRM (verdict NOT auto-applied)",
    "evidence_changed": "EVIDENCE CHANGED (verdict NOT auto-applied)",
    "new": "NEW (needs triage)",
}


def _fmt_finding(finding):
    return "%s:%s %s %s [%s/%s]" % (
        finding["file"],
        finding["line"],
        finding["test_id"],
        finding["test_name"],
        finding["severity"],
        finding["confidence"],
    )


def render_text(decisions, resolved, run_diff):
    lines = ["== Shadow release comparison ==", ""]
    for decision in decisions:
        finding = decision["finding"]
        lines.append(
            "%s  %s"
            % (_STATUS_LABELS[decision["status"]], _fmt_finding(finding))
        )
        if decision["drift"]:
            lines.append("    drift: %s" % ", ".join(decision["drift"]))
        entry = decision["ledger_entry"]
        if entry is not None:
            lines.append(
                "    ledger: %s:%s verdict=%s"
                % (entry["file"], entry["line"], entry.get("verdict"))
            )
            if entry.get("note"):
                lines.append("    ledger note: %s" % entry["note"])
        if decision["applied_verdict"]:
            lines.append(
                "    applied verdict: %s" % decision["applied_verdict"]
            )
        lines.append("    evidence: %s" % finding["code"].splitlines()[0])
        lines.append("")

    if run_diff["introduced"]:
        lines.append("Introduced by profile change:")
        for finding in run_diff["introduced"]:
            lines.append("  + %s" % _fmt_finding(finding))
    if run_diff["dropped"]:
        lines.append("Dropped by profile change:")
        for finding in run_diff["dropped"]:
            lines.append("  - %s" % _fmt_finding(finding))
    if run_diff["severity_changed"]:
        lines.append("Severity changed by profile:")
        for change in run_diff["severity_changed"]:
            lines.append(
                "  ~ %s:%s %s %s -> %s"
                % (
                    change["file"],
                    change["line"],
                    change["test_id"],
                    change["old_severity"],
                    change["new_severity"],
                )
            )
    if resolved:
        lines.append("Ledger entries no longer reproducing:")
        for entry in resolved:
            lines.append(
                "  x %s:%s %s verdict=%s"
                % (
                    entry["file"],
                    entry["line"],
                    entry["test_id"],
                    entry.get("verdict"),
                )
            )
    return "\n".join(lines)

