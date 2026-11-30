"""Run Bandit under a named profile and normalize the findings.

A *profile* is a JSON dict with the following keys:

- ``include`` / ``exclude``: lists of Bandit test IDs (e.g. ``B102``)
  or plugin names, passed straight to the Bandit test set.
- ``severity_overrides``: mapping of test ID to severity (``LOW``,
  ``MEDIUM``, ``HIGH``) applied after the scan.  This simulates the
  security team's planned rule tuning without forking Bandit.
"""

import hashlib
import json
import os

from bandit.core import config as b_config
from bandit.core import manager as b_manager

SEVERITIES = ("LOW", "MEDIUM", "HIGH")


def load_profile(path):
    with open(path) as fp:
        return json.load(fp)


def normalize_code(raw):
    """Normalize a code snippet so fingerprints survive line shifts."""
    lines = []
    for line in raw.splitlines():
        stripped = line.strip()
        if stripped:
            lines.append(stripped)
    return "\n".join(lines)


def fingerprint(test_id, normalized_code):
    digest = hashlib.sha1(
        (test_id + "\n" + normalized_code).encode("utf-8")
    ).hexdigest()
    return "sha1:" + digest


def _issue_code(issue):
    """Read the exact lines an issue spans, without line numbers."""
    try:
        with open(issue.fname, encoding="utf-8") as fp:
            source = fp.read().splitlines()
    except OSError:
        return ""
    start = max(issue.lineno - 1, 0)
    stop = start + max(len(issue.linerange), 1)
    return normalize_code("\n".join(source[start:stop]))


def scan(target, profile, config_file=None):
    """Scan *target* with *profile* and return normalized finding dicts."""
    for test_id, severity in profile.get("severity_overrides", {}).items():
        if severity not in SEVERITIES:
            raise ValueError(
                "severity override for %s must be one of %s, got %r"
                % (test_id, SEVERITIES, severity)
            )

    conf = b_config.BanditConfig(config_file)
    bandit_profile = {
        "include": list(profile.get("include", [])),
        "exclude": list(profile.get("exclude", [])),
    }
    is_dir = os.path.isdir(target)
    mgr = b_manager.BanditManager(
        conf, "aggregate" if is_dir else "file", profile=bandit_profile
    )
    mgr.discover_files([target], recursive=is_dir)
    mgr.run_tests()

    overrides = profile.get("severity_overrides", {})
    findings = []
    for issue in mgr.results:
        code = _issue_code(issue)
        if is_dir:
            fname = os.path.relpath(
                os.path.abspath(issue.fname), os.path.abspath(target)
            )
        else:
            fname = os.path.basename(issue.fname)
        findings.append(
            {
                "test_id": issue.test_id,
                "test_name": issue.test,
                "severity": overrides.get(issue.test_id, issue.severity),
                "confidence": issue.confidence,
                "cwe": issue.cwe.id,
                "file": fname,
                "line": issue.lineno,
                "col": issue.col_offset,
                "code": code,
                "fingerprint": fingerprint(issue.test_id, code),
            }
        )
    findings.sort(key=lambda f: (f["file"], f["line"], f["test_id"]))
    return findings

