#!/usr/bin/env python3
"""Top-level CLI wrapper for BoundaryGuard (`python3 cli.py ...`)."""

import os
import sys

ROOT = os.path.dirname(os.path.abspath(__file__))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from boundary_guard.cli import main  # noqa: E402

if __name__ == "__main__":
    raise SystemExit(main())
