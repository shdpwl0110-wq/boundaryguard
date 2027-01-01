"""Drawerrr eval adapter for the ``data_leakage`` (text) outcome."""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from boundary_guard import redact  # noqa: E402,F401
