"""Local shadow-release comparison for Bandit rule changes.

When the security team tunes Bandit rules (severity or matching scope),
historical human review verdicts must not be copied blindly.  This
package runs a *shadow* scan next to the baseline scan, records the old
and new evidence for the same source location, and decides whether the
original human verdict still applies.
"""
