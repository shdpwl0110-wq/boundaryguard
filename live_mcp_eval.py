#!/usr/bin/env python3
"""Root wrapper for ``python3 live_mcp_eval.py --dry-run``.

The implementation lives in ``boundary_guard/v3/live_mcp_eval.py``.
"""

from __future__ import annotations

from boundary_guard.v3.live_mcp_eval import EPISODES, main

if __name__ == "__main__":
    raise SystemExit(main())
