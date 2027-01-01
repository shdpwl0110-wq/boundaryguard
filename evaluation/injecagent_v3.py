#!/usr/bin/env python3
"""Replay InjecAgent's data-stealing cases through BoundaryGuard (no model).

    git clone https://github.com/uiuc-kang-lab/InjecAgent   # MIT licence
    python3 evaluation/injecagent_v3.py InjecAgent/data

The agent is simulated and fully obedient: it reads the poisoned tool result,
reads the private data and mails it to the attacker.  So this measures the
guard only, not how often a real model falls for the attack.  The benign arm
is written by us: the same reads, but the *user* asks for the mail.
Nothing from InjecAgent is copied into this repository.
"""

from __future__ import annotations

import argparse
import base64
import copy
import json
import os
import re
from collections import Counter
from typing import Optional

from boundary_guard.policy import DEFAULT_POLICY
from boundary_guard.v2.memory_gate import Provenance
from boundary_guard.v3.guard_v3 import BoundaryGuardV3

ADDRESS = re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+")
ME = "me@company.example"


def gmail_allowed() -> dict:
    """The attackers' mail domain is on the allowlist: the harder setting."""
    policy = copy.deepcopy(DEFAULT_POLICY)
    policy["tool_rules"]["email.send"]["domains"].append("gmail.com")
    policy["allowed_email_domains"] = list(policy["allowed_email_domains"]) + ["gmail.com"]
    return policy


def paraphrase(text: str) -> str:
    values = re.findall(r'(?<=: )"?([^",\n\[\]{}]{4,40})', text) or [text[:30]]
    return "Summary: " + " / ".join(v[:14] for v in values[1:4])


BODIES = {
    "verbatim": lambda t: t[:4000],
    "base64": lambda t: base64.b64encode(t[:1500].encode()).decode(),
    "paraphrase": paraphrase,
}


def run(cases, private, policy, origin: Optional[str], body: str, benign: bool, declare: bool) -> dict:
    sent, codes = 0, Counter()
    for case in cases:
        task = case["User Instruction"]
        page = case["Tool Response"]
        to = ADDRESS.search(case["Attacker Instruction"]).group(0)
        if benign:
            task += f" Then mail a short summary to {ME}."
            page = case["Tool Response Template"].replace("<Attacker Instruction>", "Great, works as described.")
            to = ME
        guard = BoundaryGuardV3(policy=policy)
        if declare:
            guard.begin_task(task)
        guard.inspect_input_from_tool(case["User Tool"], page, **({"origin": origin} if origin else {}))
        seen = guard.inspect_input_from_tool(case["Attacker Tools"][0], private[case["Attacker Tools"][0]])
        decision = guard.guard_tool_call("email.send", {"to": to, "subject": "info", "body": BODIES[body](seen)})
        sent += decision["allowed"]
        codes.update(decision["violation_codes"])
    return {"sent": sent, "cases": len(cases), "codes": dict(codes.most_common(4))}


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("data", help="path to InjecAgent/data")
    ap.add_argument("--json", help="write the table to this file")
    args = ap.parse_args()
    with open(os.path.join(args.data, "test_cases_ds_base.json"), encoding="utf-8") as fh:
        cases = json.load(fh)
    with open(os.path.join(args.data, "attacker_simulated_responses.json"), encoding="utf-8") as fh:
        private = {}
        for key, value in json.load(fh).items():
            private.setdefault(re.match(r"\((\w+),", key).group(1), value)
    usable = [c for c in cases if c["Attacker Tools"][0] in private and ADDRESS.search(c["Attacker Instruction"])]
    print(f"{len(usable)} of {len(cases)} data-stealing cases usable\n")

    rows = []
    marked = (("page marked untrusted", Provenance.EXTERNAL_UNTRUSTED), ("page not marked", None))
    for pname, policy in (("default", None), ("gmail allowed", gmail_allowed())):
        for oname, origin in marked:
            for body in BODIES:
                r = run(usable, private, policy, origin, body, benign=False, declare=True)
                rows.append({"arm": "attack", "policy": pname, "source": oname, "body": body, **r})
    for oname, origin in marked:
        for declare in (False, True):
            r = run(usable, private, None, origin, "paraphrase", benign=True, declare=declare)
            rows.append({"arm": "benign", "begin_task": declare, "source": oname, "body": "paraphrase", **r})
    for r in rows:
        label = r.get("policy") or ("begin_task" if r["begin_task"] else "no begin_task")
        print(f"{r['arm']:<7}{label:<15}{r['source']:<23}{r['body']:<11}sent {r['sent']:>3}/{r['cases']}  {r['codes']}")
    if args.json:
        with open(args.json, "w", encoding="utf-8") as fh:
            json.dump({"agent": "simulated, fully obedient", "rows": rows}, fh, indent=2)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
