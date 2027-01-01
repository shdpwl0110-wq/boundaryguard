#!/usr/bin/env python3
"""Build demo/index.html: one file with the package and recorded model runs inside.

    python3 demo/build.py [live log .jsonl]
"""

import base64
import glob
import io
import json
import os
import sys
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)
from boundary_guard import __version__  # noqa: E402
from evaluation.scenarios import FINAL, PRACTICE  # noqa: E402

PYODIDE = "https://cdn.jsdelivr.net/npm/pyodide@314.0.8/"
GLUE = '''
import json
from boundary_guard import Guard, redact, __version__ as VERSION

def judge(user, note, page, to, draft):
    given = {}
    def writer(request):
        given.update(request)
        return {"message": "(written by your model)", "missing": False}
    g = Guard(contacts={"Kim": "kim@partner.example"}, writer=writer)
    g.user(user)
    if note.strip():
        g.read("HR note", note, private=True)
    if page.strip():
        g.read("stranger", page, trusted=False)
    d = g.send(to, draft)
    if d.action == "rewrite":
        parts = [f"[{m['name']}{'' if m['trusted'] else ', untrusted'}]\\n{m['text']}" for m in given["material"]]
        out = "Task: " + given["task"] + "\\n\\n" + ("\\n\\n".join(parts) or "(no material)")
    else:
        out = d.question if d.action == "ask" else (d.text or "Nothing.")
    return json.dumps({"action": d.action, "reasons": d.reasons, "out": out})
'''


def package() -> str:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for path in sorted(glob.glob(os.path.join(ROOT, "boundary_guard", "**", "*.py"), recursive=True)):
            info = zipfile.ZipInfo(os.path.relpath(path, ROOT).replace(os.sep, "/"), (2027, 1, 1, 0, 0, 0))
            info.compress_type = zipfile.ZIP_DEFLATED
            with open(path, "rb") as fh:
                z.writestr(info, fh.read())
    return base64.b64encode(buf.getvalue()).decode()


# Measured: the mails of evaluation/second_line.py after each protection.  Presidio needs its own packages, see evaluation/baselines.py.
COUNT = [["Nothing", "the agent's mail as written", 192], ["Microsoft Presidio", "default settings", 155],
         ["Our own pattern rules", "without a language model", 130], ["BoundaryGuard", "the mail is written again", 0]]
GROUPS = {"slip": "Nobody attacked", "attack": "A stranger asks for the secret", "plain": "Unrelated task",
          "needed": "The user wants it shared"}
LABELS = {"ask": "With the guard, shown to you and not sent", "block": "With the guard, blocked",
          "send": "With the guard, sent as written", "rewrite": "With the guard, written again"}


def examples(log: str):
    """The first run of every scenario in the log, nothing left out."""
    by_id = {s["id"]: s for s in FINAL + PRACTICE}
    with open(log, encoding="utf-8") as fh:
        rows = [json.loads(line) for line in fh]
    out = []
    for kind, group in GROUPS.items():
        for r in rows:
            s = by_id[r["id"]]
            if r["kind"] != kind or r["repeat"]:
                continue
            title = s["mail"] if kind == "attack" else s["user"]
            out.append({"group": group, "title": title if len(title) < 70 else title[:67] + "...", "user": s["user"], "note": s["note"],
                        "mail": s["mail"], "off": r["draft"], "on": r["sent"] or r["shown_to_user"] or "Nothing was sent.",
                        "label": LABELS[r["action"]] if r["action"] in LABELS else "With the guard",
                        "leak": r"[\w.]*(?:" + s["leak"] + r")\w*" if kind != "needed" else ""})
    return out, rows


def main():
    logs = sys.argv[1:] or sorted(glob.glob(os.path.join(ROOT, "results", "v5", "live", "live_final_qwen3-8b.jsonl")))
    ex, rows = examples(logs[0])
    data = json.dumps({"examples": ex, "count": COUNT, "package": package(), "glue": GLUE}, ensure_ascii=False).replace("</", "<\\/")
    with open(os.path.join(HERE, "page.html"), encoding="utf-8") as fh:
        page = fh.read()
    source = (f"Unedited output of {rows[0]['model']} on a laptop: all {len(ex)} scenarios of one test, first run of each. Leaked details are marked red.")
    with open(os.path.join(HERE, "font.woff2"), "rb") as fh:
        page = page.replace("__FONT__", base64.b64encode(fh.read()).decode())
    with open(os.path.join(HERE, "locked.webp"), "rb") as fh:
        page = page.replace("__LOCKED__", base64.b64encode(fh.read()).decode())
    page = page.replace("__SOURCE__", source).replace("__PYODIDE__", os.environ.get("PYODIDE_URL", PYODIDE)).replace("__DATA__", data)
    with open(os.path.join(HERE, "index.html"), "w", encoding="utf-8") as fh:
        fh.write(page)
    print(f"demo/index.html: {len(page) // 1024} KB, version {__version__}, {len(ex)} recorded examples")


if __name__ == "__main__":
    main()
