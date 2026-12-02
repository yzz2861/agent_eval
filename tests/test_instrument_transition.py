# Repo test-runner entry point for the instrument transition suite.
#
# The implementation and tests live in the self-contained
# instrument_transition package; this shim makes the suite discoverable by
# runtests.py / unittest / pytest collection.

from instrument_transition.tests import *  # noqa: F401,F403


if __name__ == "__main__":  # pragma: no cover
    import unittest

    unittest.main(verbosity=2)
