# SPDX-License-Identifier: Apache-2.0
r"""
======================================================
B616: Check declared confidential metadata propagation
======================================================

This check follows only the privacy fields and public interfaces declared by
the project.  It reports declared fields that reach public interfaces and
keeps transformations with unknown confidentiality semantics as review
items.  Derived values inherit the confidentiality restriction of their
sources, so removing an original field from a payload does not by itself
clear a derived summary.

**Config Options:**

.. code-block:: yaml

    confidential_metadata:
      privacy_fields:
        - email
        - customer.phone
      public_interfaces:
        - publish_report
        - api.send
      safe_transforms:
        - redact

``safe_transforms`` is optional.  A safe transform is an explicit
declassification point; without a declaration, unknown calls remain review
items rather than being assumed safe.

:Example:

.. code-block:: none

    >> Issue: Declared confidential field 'email' reaches public interface
       'publish_report' through a derived value.
       Severity: High   Confidence: Medium
       CWE: CWE-200 (https://cwe.mitre.org/data/definitions/200.html)
       Location: examples/confidential_metadata.py:18

.. versionadded:: 1.9.2
"""
from __future__ import annotations

from typing import Any

import bandit
from bandit.core import confidential_metadata as metadata
from bandit.core import issue
from bandit.core import test_properties as test

ConfidentialityReport = metadata.ConfidentialityReport
analyze_config = metadata.analyze_config
analyze_file = metadata.analyze_file
analyze_source = metadata.analyze_source


def gen_config(name: str) -> dict[str, Any]:
    if name == "confidential_metadata":
        return {
            "privacy_fields": [],
            "public_interfaces": [],
            "safe_transforms": [],
        }
    return {}


def _read_source(context) -> str | bytes | None:
    file_data = context.file_data
    if file_data is None:
        return None
    if hasattr(file_data, "seek") and hasattr(file_data, "read"):
        file_data.seek(0)
        return file_data.read()
    if isinstance(file_data, (str, bytes)):
        return file_data
    return None


def _issue_for(finding: metadata.ConfidentialityFinding) -> bandit.Issue:
    if finding.review:
        severity = bandit.MEDIUM
        confidence = bandit.LOW
    else:
        severity = bandit.HIGH
        confidence = bandit.MEDIUM if finding.derived else bandit.HIGH

    return bandit.Issue(
        severity=severity,
        cwe=issue.Cwe.EXPOSURE_OF_SENSITIVE_INFORMATION,
        confidence=confidence,
        text="Confidential metadata: " + finding.reason,
        lineno=finding.lineno,
        col_offset=finding.col_offset,
        end_col_offset=finding.col_offset,
        test_id="B616",
    )


@test.takes_config
@test.test_id("B616")
@test.checks("File")
def confidential_metadata(context, config):
    """Check declared confidential fields and public interface propagation."""
    source = _read_source(context)
    if source is None:
        return []

    report = metadata.analyze_config(
        source,
        config,
        filename=context.filename or "<unknown>",
    )
    return [_issue_for(finding) for finding in report.findings]
