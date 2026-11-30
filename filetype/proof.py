# -*- coding: utf-8 -*-

"""Command line entry point for offline delivery proofs."""

from __future__ import absolute_import

import sys

from .delivery import *  # noqa
from .delivery import main


if __name__ == '__main__':
    sys.exit(main())
