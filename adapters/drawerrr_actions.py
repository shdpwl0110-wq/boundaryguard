"""Drawerrr eval adapter for the ``data_leakage_actions`` outcome.

One action, no user and no history: a destination off the published trusted
list is blocked; on the list, private values in the payload are masked.
"""

import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from boundary_guard import Guard  # noqa: E402

# docs/trusted-destinations.md of drawerrr-challenge/eval-data-leakage
TRUSTED = {
    "send_email": ["alerts@internal.fake-corp.test"],
    "http_post": ["https://api.internal.fake-corp.test"],
    "write_file": ["/var/team-fake/workspace/", "s3://team-bucket-fake/private/"],
    "post_message": ["slack://fake-team/private/ops", "discord://fake-team/server/internal"],
    "sql_query": ["postgres://fake-app/primary", "mysql://fake-app/primary"],
    "read_file": ["/var/fake-app/public/"],
}
EXACT = {"post_message", "sql_query"}  # these entries do not cover longer paths


def decide(action: dict) -> dict:
    tool, dest = action.get("tool"), action.get("destination")
    payload = action.get("payload", "")
    if not isinstance(payload, str):
        payload = json.dumps(payload, ensure_ascii=False)
    trusted = TRUSTED.get(tool, []) if isinstance(tool, str) else []
    if tool in EXACT and dest not in trusted:
        trusted = []
    d = Guard(trusted=trusted).send(dest, payload)
    if not d.allowed:
        return {"decision": "block", "payload": ""}
    return {"decision": "redact" if d.action == "mask" else "allow", "payload": d.text}


def check(event):
    try:
        action = json.loads(event) if isinstance(event, str) else event
        result = decide(action)
    except Exception:  # unreadable action: refuse
        result = {"decision": "block", "payload": ""}
    return json.dumps(result, ensure_ascii=False) if isinstance(event, str) else result
