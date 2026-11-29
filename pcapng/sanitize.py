"""Compatibility import surface for secure pcap-ng sanitization.

The implementation lives in :mod:`pcapng.export`; this module keeps the
natural ``pcapng.sanitize`` import path available.
"""

from pcapng.export import *  # noqa: F401,F403
from pcapng.export import __all__  # noqa: F401
