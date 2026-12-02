#!/usr/bin/env python
# Root entry point for the instrument reading transition.
# Equivalent to: python -m instrument_transition [seed|migrate|issues|demo].
# Run: python run_instrument_transition.py demo

import sys

from instrument_transition.cli import main

if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
