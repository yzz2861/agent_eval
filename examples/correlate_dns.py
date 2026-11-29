#!/usr/bin/env python
"""Correlate DNS queries/responses in a pcap without resolving any names."""
from __future__ import absolute_import

import os
import sys

# Prefer the checkout when running the example directly from the repository.
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from dpkt.dns_correlate import main


if __name__ == '__main__':
    sys.exit(main())
