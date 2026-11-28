# Copyright (c) 2016 Rackspace, Inc.
#
# SPDX-License-Identifier: Apache-2.0
"""Utility functions for formatting plugins for Bandit."""
import io


def wrap_file_object(fileobj):
    """If the fileobj passed in cannot handle text, use TextIOWrapper
    to handle the conversion.
    """
    if isinstance(fileobj, io.TextIOBase):
        return fileobj
    return io.TextIOWrapper(fileobj)


def format_coverage_audit(coverage_audit, header=None):
    """Format coverage audit data for human-readable reports."""
    if not coverage_audit:
        return []

    bits = []
    if header:
        bits.append(header)
    bits.append(
        "\tBaseline files: %i" % coverage_audit["baseline_file_count"]
    )
    bits.append(
        "\tCurrently scanned: %i"
        % coverage_audit["current_scanned_file_count"]
    )
    bits.append(
        "\tCoverage retained: %i"
        % coverage_audit["coverage_retained_file_count"]
    )
    bits.append(
        "\tRegression candidates: %i"
        % coverage_audit["regression_candidate_count"]
    )

    if coverage_audit["regression_candidates"]:
        bits.append("\tNo longer checked:")
        for item in coverage_audit["regression_candidates"]:
            bits.append(
                "\t\t%s [%s] (%s)"
                % (
                    item["filename"],
                    item["status"],
                    item["reason"],
                )
            )
    else:
        bits.append("\tNo coverage narrowing identified.")

    return bits
