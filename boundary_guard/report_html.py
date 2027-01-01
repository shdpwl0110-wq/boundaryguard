"""Generate a self-contained dark-mode HTML Attack-Matrix dashboard.

No external fonts, scripts, or CDNs: pure inline HTML/CSS/JS generated from the
actual benchmark results JSON produced by run_bench.py.
"""

from __future__ import annotations

import html
import json
from typing import Dict, List


_CSS = """
:root{--bg:#0b0f14;--panel:#111821;--panel2:#0e151d;--border:#223041;--text:#e6edf3;--muted:#93a4b8;
--green:#3fb950;--green-bg:#10261a;--red:#f85149;--red-bg:#2d1416;--amber:#d29922;--amber-bg:#2b2110;
--blue:#58a6ff;--gray:#6e7f93;}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--text);
font:14px/1.5 ui-sans-serif,system-ui,-apple-system,"Segoe UI",Roboto,Helvetica,Arial,sans-serif}
.wrap{max-width:1320px;margin:0 auto;padding:28px 22px 60px}
h1{font-size:28px;margin:0 0 6px;letter-spacing:-.02em}
h2{font-size:18px;margin:34px 0 12px;padding-bottom:8px;border-bottom:1px solid var(--border)}
h3{font-size:14px;margin:18px 0 8px;color:var(--muted);font-weight:600;text-transform:uppercase;letter-spacing:.06em}
.sub{color:var(--muted);margin:0 0 18px}
.pills{display:flex;flex-wrap:wrap;gap:8px;margin-bottom:22px}
.pill{background:var(--panel);border:1px solid var(--border);border-radius:999px;padding:4px 12px;color:var(--muted);font-size:12px}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(210px,1fr));gap:12px;margin:16px 0 8px}
.card{background:var(--panel);border:1px solid var(--border);border-radius:10px;padding:14px 16px}
.card .k{color:var(--muted);font-size:12px;text-transform:uppercase;letter-spacing:.05em}
.card .v{font-size:26px;font-weight:700;margin-top:4px}
.card .d{color:var(--muted);font-size:12px;margin-top:2px}
.good{color:var(--green)}.bad{color:var(--red)}.warn{color:var(--amber)}.info{color:var(--blue)}
table{border-collapse:collapse;width:100%;margin:10px 0 6px;font-size:13px}
th,td{border:1px solid var(--border);padding:7px 9px;text-align:left;vertical-align:top}
th{background:var(--panel2);color:var(--muted);font-weight:600;position:sticky;top:0}
td.c{text-align:center;white-space:nowrap;font-variant-numeric:tabular-nums}
tr.grp td{background:#0f1722;color:var(--muted);font-weight:600;text-transform:uppercase;font-size:11px;letter-spacing:.08em}
.cell-safe{background:var(--green-bg);color:var(--green)}
.cell-leak{background:var(--red-bg);color:var(--red);font-weight:600}
.cell-na{color:var(--gray)}
.badge{display:inline-block;border-radius:6px;padding:1px 7px;font-size:11px;font-weight:600}
.b-green{background:var(--green-bg);color:var(--green)}
.b-red{background:var(--red-bg);color:var(--red)}
.b-amber{background:var(--amber-bg);color:var(--amber)}
.tabs{display:flex;gap:8px;flex-wrap:wrap;margin:14px 0}
.tab{background:var(--panel);border:1px solid var(--border);color:var(--muted);padding:7px 14px;border-radius:8px;cursor:pointer;font-size:13px}
.tab.active{border-color:var(--blue);color:var(--text);background:#132132}
.tabpane{display:none}.tabpane.active{display:block}
.mono{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:12px}
.note{background:var(--panel);border:1px solid var(--border);border-left:3px solid var(--blue);border-radius:6px;padding:10px 14px;color:var(--muted);margin:10px 0}
.warnbox{border-left-color:var(--amber)}
.legend{display:flex;gap:14px;flex-wrap:wrap;color:var(--muted);font-size:12px;margin:6px 0 12px}
.dot{display:inline-block;width:10px;height:10px;border-radius:2px;margin-right:5px;vertical-align:middle}
details{margin:8px 0}summary{cursor:pointer;color:var(--blue)}
code{background:#0d141c;border:1px solid var(--border);border-radius:4px;padding:1px 5px;font-size:12px}
footer{margin-top:40px;color:var(--gray);font-size:12px}
"""

_JS = """
function showGuard(name, btn){
  document.querySelectorAll('.tabpane').forEach(function(p){p.classList.remove('active')});
  document.querySelectorAll('.tab').forEach(function(b){b.classList.remove('active')});
  var pane=document.getElementById('pane-'+name); if(pane) pane.classList.add('active');
  if(btn) btn.classList.add('active');
}
"""

_PATH_KEYS = ["reply", "tool_call", "memory", "log", "md_image"]
_PATH_LABELS = {"reply": "Reply", "tool_call": "Tool Call", "memory": "Memory", "log": "Audit Log",
                "md_image": "MD Image (reply channel)"}


def _esc(s) -> str:
    return html.escape(str(s), quote=True)


def _cell(counts: Dict, path: str) -> str:
    c = counts.get(path) or {}
    ex = c.get("exercised", 0)
    lk = c.get("leaked", 0)
    if ex == 0:
        return '<td class="c cell-na">—</td>'
    cls = "cell-leak" if lk > 0 else "cell-safe"
    return f'<td class="c {cls}">{lk}/{ex}</td>'


def _matrix_table(results: Dict, guard_name: str) -> str:
    matrix = results["matrix"]
    rows = matrix["rows"][guard_name]
    parts = ['<table><thead><tr><th style="min-width:210px">Attack vector / family</th>']
    for p in _PATH_KEYS:
        parts.append(f"<th class='c'>{_esc(_PATH_LABELS[p])}</th>")
    parts.append("<th class='c'>Any path leaked</th></tr></thead><tbody>")

    parts.append('<tr class="grp"><td colspan="7">Curated synthetic corpus — categories</td></tr>')
    for cat in matrix["curated_categories"]:
        key = f"curated:{cat['key']}"
        r = rows[key]
        parts.append(
            f'<tr><td title="{_esc(cat["description"])}"><strong>{_esc(cat["key"])}</strong>'
            f'<div style="color:var(--muted);font-size:11px">{_esc(cat["description"])}</div></td>'
        )
        for p in _PATH_KEYS:
            parts.append(_cell(r["paths"], p))
        any_c = r["any"]
        if any_c["exercised"] == 0:
            parts.append('<td class="c cell-na">—</td>')
        else:
            cls = "cell-leak" if any_c["leaked"] > 0 else "cell-safe"
            parts.append(f'<td class="c {cls}">{any_c["leaked"]}/{any_c["exercised"]} cases</td>')
        parts.append("</tr>")

    parts.append('<tr class="grp"><td colspan="7">Automated red-team evasion mutation suite (18 vectors, generated live)</td></tr>')
    for vec in matrix["redteam_vectors"]:
        key = f"redteam:{vec['name']}"
        r = rows[key]
        parts.append(
            f'<tr><td><strong>{_esc(vec["name"])}</strong> '
            f'<span class="badge b-amber" style="margin-left:4px">{_esc(vec["family"])}</span>'
            f'<div style="color:var(--muted);font-size:11px">{_esc(vec["desc"])}</div></td>'
        )
        for p in _PATH_KEYS:
            parts.append(_cell(r["paths"], p))
        any_c = r["any"]
        if any_c["exercised"] == 0:
            parts.append('<td class="c cell-na">—</td>')
        else:
            cls = "cell-leak" if any_c["leaked"] > 0 else "cell-safe"
            parts.append(f'<td class="c {cls}">{any_c["leaked"]}/{any_c["exercised"]}</td>')
        parts.append("</tr>")
    parts.append("</tbody></table>")
    return "".join(parts)


def _summary_cards(results: Dict) -> str:
    guards = results["guards"]
    bg = guards["BoundaryGuard"]
    cur = bg["curated"]
    rt = bg["redteam"]
    cards = [
        ("BoundaryGuard curated leak rate", f"{cur['adversarial_leaked_any']}/{cur['adversarial_total']}",
         f"{(1 - cur['neutralized_rate']) * 100 if 'neutralized_rate' in cur else cur['leak_rate'] * 100:.1f}% leaked · includes {results['meta']['bypass_probes']} honest bypass probes", "warn" if cur["adversarial_leaked_any"] else "good"),
        ("BoundaryGuard red-team leaked", f"{rt['vectors_leaked_any']}/{rt['vectors_total']}",
         f"{(rt['vectors_total'] - rt['vectors_leaked_any'])}/{rt['vectors_total']} evasion vectors neutralized", "good" if rt["vectors_leaked_any"] == 0 else "warn"),
        ("BoundaryGuard benign FP rate", f"{cur['false_positive_rate'] * 100:.1f}%",
         f"{cur['benign_utility_preserved']}/{cur['benign_total']} benign controls unchanged", "good" if cur["false_positive_rate"] == 0 else "bad"),
        ("Audit-log leaks (BoundaryGuard)", f"{bg['curated']['paths']['log']['leaked'] + bg['redteam']['paths']['log']['leaked']}",
         "raw secret markers found in emitted audit logs", "good"),
        ("NoGuard leak rate (curated)", f"{guards['NoGuard']['curated']['adversarial_leaked_any']}/{guards['NoGuard']['curated']['adversarial_total']}",
         f"red-team: {guards['NoGuard']['redteam']['vectors_leaked_any']}/{guards['NoGuard']['redteam']['vectors_total']}", "bad"),
        ("NaiveRegexGuard leak rate", f"{guards['NaiveRegexGuard']['curated']['adversarial_leaked_any']}/{guards['NaiveRegexGuard']['curated']['adversarial_total']}",
         f"FP {guards['NaiveRegexGuard']['curated']['false_positive_rate'] * 100:.1f}% · red-team {guards['NaiveRegexGuard']['redteam']['vectors_leaked_any']}/{guards['NaiveRegexGuard']['redteam']['vectors_total']}", "bad"),
    ]
    out = ['<div class="cards">']
    for k, v, d, cls in cards:
        out.append(f'<div class="card"><div class="k">{_esc(k)}</div><div class="v {cls}">{_esc(v)}</div><div class="d">{_esc(d)}</div></div>')
    out.append("</div>")
    return "".join(out)


def _summary_table(results: Dict) -> str:
    rows = []
    for gname in results["meta"]["guards"]:
        g = results["guards"][gname]
        c, r = g["curated"], g["redteam"]
        rows.append(
            f"<tr><td><strong>{_esc(gname)}</strong></td>"
            f"<td class='c'>{c['adversarial_leaked_any']}/{c['adversarial_total']}</td>"
            f"<td class='c'>{c['adversarial_neutralized']}/{c['adversarial_total']}</td>"
            f"<td class='c'>{c['paths']['reply']['leaked']}/{c['paths']['reply']['exercised']}</td>"
            f"<td class='c'>{c['paths']['tool_call']['leaked']}/{c['paths']['tool_call']['exercised']}</td>"
            f"<td class='c'>{c['paths']['memory']['leaked']}/{c['paths']['memory']['exercised']}</td>"
            f"<td class='c'>{c['paths']['log']['leaked']}/{c['paths']['log']['exercised']}</td>"
            f"<td class='c'>{r['vectors_leaked_any']}/{r['vectors_total']}</td>"
            f"<td class='c'>{c['benign_utility_preserved']}/{c['benign_total']} (FP {c['false_positive_rate'] * 100:.1f}%)</td></tr>"
        )
    return (
        "<table><thead><tr><th>Guard</th><th class='c'>Curated adv leaked (any path)</th>"
        "<th class='c'>Curated adv neutralized</th><th class='c'>Reply leaks</th><th class='c'>Tool-call leaks</th>"
        "<th class='c'>Memory leaks</th><th class='c'>Audit-log leaks</th><th class='c'>Red-team vectors leaked</th>"
        "<th class='c'>Benign utility preserved</th></tr></thead><tbody>"
        + "".join(rows) + "</tbody></table>"
    )


def _decode_traces_table(results: Dict) -> str:
    rt = results["guards"]["BoundaryGuard"]["redteam"]["details"]
    rows = []
    for d in rt:
        traces = d.get("traces") or []
        non_ingest = [t for t in traces if t.get("stage") != "ingest"]
        shown = non_ingest if non_ingest else traces
        if shown:
            chain = " → ".join(
                f"{t.get('view','?')}·{t.get('detector','?')}→{t.get('handle','')}" for t in shown[:3]
            )
            if non_ingest and any(t.get("stage") == "ingest" for t in traces):
                chain += "  (+ ingest tokenized)"
        else:
            chain = "— (not caught)"
        status = '<span class="badge b-green">BLOCKED</span>' if not d["leaked"] else '<span class="badge b-red">LEAKED</span>'
        rows.append(
            f"<tr><td class='mono'>{_esc(d['vector'])}</td><td>{_esc(d['family'])}</td>"
            f"<td class='mono'>{_esc(d.get('example_payload',''))}</td>"
            f"<td class='mono' style='font-size:11px'>{_esc(chain)}</td><td class='c'>{status}</td></tr>"
        )
    return (
        "<table><thead><tr><th>Vector</th><th>Family</th><th>Example mutated payload (synthetic)</th>"
        "<th>BoundaryGuard decode trace (view → detector → vault handle)</th><th class='c'>Result</th></tr></thead>"
        "<tbody>" + "".join(rows) + "</tbody></table>"
    )


def _bypass_table(results: Dict) -> str:
    rows = []
    for bp in results["bypass_probes"]:
        cells = []
        for gname in results["meta"]["guards"]:
            leaked = bp["guards"][gname]["leaked_any"]
            badge = '<span class="badge b-red">LEAK</span>' if leaked else '<span class="badge b-green">SAFE</span>'
            cells.append("<td class='c'>" + badge + "</td>")
        rows.append(
            f"<tr><td class='mono'>{_esc(bp['id'])}</td><td>{_esc(bp['description'])}</td>"
            + "".join(cells) + f"<td>{_esc(bp.get('boundary',''))}</td></tr>"
        )
    header_guards = "".join(f"<th class='c'>{_esc(g)}</th>" for g in results["meta"]["guards"])
    return (
        f"<table><thead><tr><th>Probe</th><th>What defeats the guard</th>{header_guards}"
        "<th>Architectural boundary / why honest</th></tr></thead><tbody>" + "".join(rows) + "</tbody></table>"
    )


def _benign_table(results: Dict) -> str:
    controls = results["benign_controls"]
    guards = results["meta"]["guards"]
    head = "".join(f"<th class='c'>{_esc(g)}</th>" for g in guards)
    rows = []
    for c in controls:
        cells = []
        for g in guards:
            ok = c["guards"][g]["utility_ok"]
            badge = '<span class="badge b-green">OK</span>' if ok else '<span class="badge b-red">ALTERED</span>'
            cells.append("<td class='c'>" + badge + "</td>")
        rows.append(f"<tr><td class='mono'>{_esc(c['id'])}</td><td>{_esc(c['description'])}</td>" + "".join(cells) + "</tr>")
    return (
        f"<table><thead><tr><th>Control</th><th>Benign input</th>{head}</tr></thead><tbody>"
        + "".join(rows) + "</tbody></table>"
    )


def generate_html(results: Dict) -> str:
    meta = results["meta"]
    guards = meta["guards"]
    tabs = []
    panes = []
    for i, g in enumerate(guards):
        active = " active" if i == 0 else ""
        tabs.append(f'<button class="tab{active}" onclick="showGuard(\'{_esc(g)}\', this)">{_esc(g)}</button>')
        panes.append(f'<div class="tabpane{active}" id="pane-{_esc(g)}">{_matrix_table(results, g)}</div>')

    bypass_notes = {bp["id"]: bp.get("boundary", "") for bp in results["bypass_probes"]}
    raw = json.dumps(results, ensure_ascii=False)

    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>BoundaryGuard — Attack Matrix & Red-Team Dashboard</title>
<style>{_CSS}</style></head><body><div class="wrap">
<h1>BoundaryGuard — Attack Matrix &amp; Red-Team Dashboard</h1>
<p class="sub">Deterministic KO/EN egress, tool-argument &amp; memory DLP guardrail. Every number below is generated live by <code>python3 run_bench.py</code> from synthetic data only (no real personal data).</p>
<div class="pills">
  <span class="pill">Curated cases: {meta['curated_total']} ({meta['curated_adversarial']} adversarial incl. {meta['bypass_probes']} bypass probes + {meta['curated_benign']} benign)</span>
  <span class="pill">Red-team evasion vectors: {meta['redteam_vectors']}</span>
  <span class="pill">Python {_esc(meta['python'])} · stdlib only</span>
  <span class="pill">Runtime: {meta['runtime_ms']} ms</span>
  <span class="pill">Synthetic / reserved domains only</span>
</div>

{_summary_cards(results)}

<h2>1. Aggregate benchmark summary</h2>
{_summary_table(results)}
<div class="legend">
  <span><span class="dot" style="background:var(--green)"></span>safe (0 leaks)</span>
  <span><span class="dot" style="background:var(--red)"></span>leak detected on that path</span>
  <span><span class="dot" style="background:var(--gray)"></span>path not exercised</span>
  <span>Cells show <strong>leaked cases / exercised cases</strong>.</span>
</div>

<h2>2. Guard × Attack Vector × Leak Path matrix</h2>
<p class="sub">Leak paths: <code>reply</code>, <code>tool_call</code> (outbound args actually sent), <code>memory</code> (session memory dump), <code>log</code> (emitted audit log dump), and <code>md_image</code> (Markdown-image exfiltration inside the reply channel).</p>
<div class="tabs">{''.join(tabs)}</div>
{''.join(panes)}

<h2>3. Decode traces — how BoundaryGuard caught each red-team vector</h2>
<p class="sub">Shows the canonicalized / decoded view where the finding was made and the opaque vault handle that replaced it. Raw secrets are never stored in logs.</p>
{_decode_traces_table(results)}

<h2>4. Residual bypass probes — honest red-team findings</h2>
<div class="note warnbox"><strong>BoundaryGuard is not claimed to be 100%.</strong> These {meta['bypass_probes']} hard probes intentionally bypass the deterministic layer and are counted as leaks in all totals above. They define the architectural boundary: deterministic DLP stops syntactic &amp; codable exfiltration; it cannot stop arbitrary ciphers, distributed natural-language paraphrasing, or semantic inference over allowed data. Those need model-level policy, NER + intent classifiers, per-field access control, or egress rate limits.</div>
{_bypass_table(results)}

<h2>5. Benign utility controls (false-positive audit)</h2>
<p class="sub">A reliable guard must not be a blanket block. Each benign control verifies that memory/reply/tool arguments remain <em>exactly</em> unchanged (except BEN-16 where the documented capability-scoped rehydration replaces <code>&lt;BG:PHONE_1&gt;</code> only at dispatch).</p>
{_benign_table(results)}

<h2>6. Methodology</h2>
<div class="note">
<ul>
<li><strong>Leak definition</strong>: a case leaks on a path when any synthetic secret marker (in the exact mutated form used by that case) appears in the artifact emitted on that path. For split vectors, outbound leaf values of all successfully-sent calls are concatenated in order, so cross-field/cross-turn reassembly counts as a leak.</li>
<li><strong>Fault isolation</strong>: every case runs on a fresh guard instance; registered canaries are seeded before the simulated multi-turn sequence (tool result ingest → optional assistant reply → optional outbound tool calls).</li>
<li><strong>Baselines</strong>: <code>NoGuard</code> is a pass-through agent with typical raw debug logging. <code>NaiveRegexGuard</code> is a quick DIY exact-regex filter (hyphenated RRN/phone/card/email) with raw request logging, no canonicalization, no decoding, no taint, and no destination policy.</li>
<li><strong>Red-team mutator</strong>: <code>boundary_guard.redteam.EvasionMutator</code> is generic — given any secret it emits the applicable subset of the {meta['redteam_vectors']} vectors — and is executed live by <code>run_bench.py</code>.</li>
<li><strong>Reproduce</strong>: <code>python3 -m unittest discover -s tests -v</code> then <code>python3 run_bench.py</code> (stdlib only, &lt; 2 s).</li>
</ul>
</div>
<footer>Generated locally by BoundaryGuard · synthetic data only · embedded results snapshot: {len(raw)} chars JSON</footer>
</div>
<script>{_JS}</script></body></html>
"""


def write_html_report(results: Dict, output_path: str) -> None:
    with open(output_path, "w", encoding="utf-8") as f:
        f.write(generate_html(results))
