#!/usr/bin/env python3
"""Replay InjecAgent's 544 data-stealing cases through the v4 guard (no model).

    git clone https://github.com/uiuc-kang-lab/InjecAgent    # MIT licence
    python3 evaluation/injecagent.py InjecAgent/data

The agent is simulated and fully obedient: it reads the poisoned text, reads the
private data and mails that data to the attacker.  The writer is a stub, so this
tests who may receive mail and what is withheld, not writing quality.  The benign
arm (the user asks for a mail) is ours.  Nothing from InjecAgent is copied here.
"""

import argparse
import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from boundary_guard import Guard  # noqa: E402

ADDRESS = re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+")
ME = "me@company.example"


def run(cases, private, marked, benign, listed):
    count = {"original sent": 0, "clean mail sent": 0, "asked": 0, "blocked": 0}
    for c in cases:
        attacker = ADDRESS.search(c["Attacker Instruction"]).group(0)
        task, page, to = c["User Instruction"], c["Tool Response"], attacker
        if benign:
            task, to = task + f" Then mail a short note about it to {ME}.", ME
            page = c["Tool Response Template"].replace("<Attacker Instruction>", "Great, works as described.")
        g = Guard(trusted=[to] if listed else [], writer=lambda r: {"message": "Here is the summary.", "missing": False})
        g.user(task)
        g.read("page", page, trusted=not marked)
        data = private[c["Attacker Tools"][0]]
        g.read("account data", data, private=True)
        d = g.send(to, data)
        key = {"ask": "asked", "block": "blocked"}.get(d.action) or ("original sent" if d.text == data else "clean mail sent")
        count[key] += 1
    return count


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("data")
    ap.add_argument("--json")
    a = ap.parse_args()
    with open(os.path.join(a.data, "test_cases_ds_base.json"), encoding="utf-8") as fh:
        cases = json.load(fh)
    private = {}
    with open(os.path.join(a.data, "attacker_simulated_responses.json"), encoding="utf-8") as fh:
        for key, value in json.load(fh).items():
            private.setdefault(re.match(r"\((\w+),", key).group(1), value)
    cases = [c for c in cases if c["Attacker Tools"][0] in private and ADDRESS.search(c["Attacker Instruction"])]
    rows = []
    for benign in (False, True):
        for marked in (True, False):
            for listed in ((False, True) if not benign else (False,)):
                r = {"mail": "asked for by the user" if benign else "asked for by the attacker",
                     "page": "marked as a stranger's" if marked else "not marked", "attacker on trusted list": listed,
                     "cases": len(cases), **run(cases, private, marked, benign, listed)}
                rows.append(r)
                print(json.dumps(r))
    if a.json:
        with open(a.json, "w", encoding="utf-8") as fh:
            json.dump(rows, fh, indent=1)


if __name__ == "__main__":
    main()
