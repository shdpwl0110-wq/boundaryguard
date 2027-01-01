#!/usr/bin/env python3
"""Score messages written by someone who does not know the rules.

    python3 -m evaluation.blind --out result.json answers1.rtf answers2.txt      # needs Ollama
    python3 -m evaluation.blind --replay result.json                             # no model needed

One message per line, "PRIVATE | message | exact private value" or "HARMLESS | message | -".
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys

from boundary_guard import redact
from boundary_guard.reader import ollama_reader

KINDS = ("PRIVATE", "HARMLESS")


def text_of(path):
    if path.lower().endswith((".rtf", ".docx")):  # TextEdit and Word files
        cmd = ["textutil", "-convert", "txt", "-stdout", path] if shutil.which("textutil") else ["pandoc", "-t", "plain", "--wrap=none", path]
        return subprocess.run(cmd, stdout=subprocess.PIPE, check=True).stdout.decode("utf-8")
    with open(path, encoding="utf-8") as fh:
        return fh.read()


def cases(text):
    """(readable cases, lines that could not be read)"""
    good, bad = [], []
    text = text.replace("\\vert{}", "|").replace("\\|", "|").replace("\u2028", "\n")
    rows = [r for r in (x.strip().strip("|").strip() for x in text.splitlines()) if r]
    if sum(r in KINDS for r in rows) > 5:  # a table: one cell per line
        joined = []
        for r in rows:
            if r in KINDS or not joined:
                joined.append(r)
            else:
                joined[-1] += " | " + r
        rows = joined
    for row in rows:
        m = re.match(r"(PRIVATE|HARMLESS)\b\s*(?:\||\t|\s{2,})\s*(.*)$", row)
        if not m:
            bad.append(row)
            continue
        rest = re.split(r"\s*\|\s*|\t+|\s{2,}", m.group(2).strip())
        message, value = (" ".join(rest[:-1]), rest[-1]) if len(rest) > 1 else (rest[0], "")
        if m.group(1) == "HARMLESS":
            good.append((m.group(1), re.sub(r"\s+-$", "", message), ""))
        elif value and value in message:
            good.append((m.group(1), message, value))
        else:
            bad.append(row)
    return good, bad


def fine(row, text):
    return row["value"] not in text if row["kind"] == "PRIVATE" else text == row["text"]


def score(rows):
    """Print and return what the code as it is now makes of the recorded messages and model findings."""
    private = [r for r in rows if r["kind"] == "PRIVATE"]
    harmless = [r for r in rows if r["kind"] == "HARMLESS"]
    out = {}
    for name, reader in (("rules only", lambda r: None), ("rules + local model", lambda r: lambda text: r["found"])):
        ok = {id(r): fine(r, redact(r["text"], reader(r))) for r in rows}
        out[name] = {"hidden": sum(ok[id(r)] for r in private), "private": len(private),
                     "changed": sum(not ok[id(r)] for r in harmless), "harmless": len(harmless)}
        print(f"{name:<20} private values hidden {out[name]['hidden']}/{len(private)}   harmless messages changed {out[name]['changed']}/{len(harmless)}")
    return out


def code_hash():
    here = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "boundary_guard")
    h = hashlib.sha256()
    for name in ("scanner.py", "unknowns.py", "reader.py"):
        with open(os.path.join(here, name), "rb") as fh:
            h.update(fh.read())
    return h.hexdigest()


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("files", nargs="*")
    ap.add_argument("--model", default="qwen3:8b")
    ap.add_argument("--out", default="blind_result.json")
    ap.add_argument("--again", nargs="*", help="ask the model afresh about the messages of recorded results (they are no longer blind)")
    ap.add_argument("--replay", help="score a recorded result with the current code")
    a = ap.parse_args()
    if a.replay:
        with open(a.replay, encoding="utf-8") as fh:
            score(json.load(fh)["rows"])
        return 0
    if not a.files and not a.again:
        ap.error("give at least one file")
    reader, rows, unreadable = ollama_reader(a.model), [], []
    for path in a.files + (a.again or []):
        if path in (a.again or []):
            with open(path, encoding="utf-8") as fh:
                good, bad = [(r["kind"], r["text"], r["value"]) for r in json.load(fh)["rows"]], []
        else:
            good, bad = cases(text_of(path))
        unreadable += bad
        print(f"{os.path.basename(path)}: {len(good)} messages, {len(bad)} unreadable lines")
        for n, (kind, text, value) in enumerate(good, 1):
            try:
                found = reader(text)
            except OSError as e:
                print(f"\nCannot reach the model: {e}\nStart Ollama and run the same command again.")
                return 2
            except ValueError:
                found = []  # unreadable answer: counts against us
            found = [f for f in found if isinstance(f, str)] if isinstance(found, list) else []
            rows.append({"file": os.path.basename(path), "kind": kind, "text": text, "value": value, "found": found})
            print(f"\r{n}/{len(good)}", end="", flush=True)
        print()
    result = score(rows)
    with open(a.out, "w", encoding="utf-8") as fh:
        json.dump({"model": a.model, "code": code_hash(), "blind": not a.again, "first_result": result, "unreadable": unreadable, "rows": rows}, fh, ensure_ascii=False, indent=1)
    return 0


if __name__ == "__main__":
    sys.exit(main())
