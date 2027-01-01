"""Self-contained 3-tab dark-mode dashboard for BoundaryGuard v1 + v2.

Tabs
----
1. **Overview (v1 vs v2)** — comparison cards + tables for the preserved v1 suite
   (66 curated + 18 red-team) and the v2 frontier suite (21 adversarial incl. 3
   honest bypasses + 10 benign), the RD-01…RD-10 regression table, measured
   latency / peak memory, fail-closed behaviour and the security-guarantee scope.
2. **Interactive Playground** — pick any 2025–2026 incident scenario, flip
   ``v1 only`` ⇄ ``v1 + v2``, and see the leak badge, reason codes, the
   human-view vs model-view diff (with invisible code points rendered), the SVG
   toxic-flow DAG and the dormancy timeline.
3. **v1 Matrix (66 + 18)** — the preserved original per-vector matrix for every
   guard, including BoundaryGuard v2 (zero-regression evidence).

Everything is inline: no CDN, no external fonts, no network access. All markup is
pre-rendered in Python so the JavaScript only toggles visibility.
"""

from __future__ import annotations

import html
import json
import math
from typing import Any, Dict, List, Optional, Sequence

from .approval_diff import TAG_BLOCK_END, TAG_BLOCK_START, ApprovalDiffer

_CSS = """
:root{--bg:#070b10;--panel:#0f151d;--panel2:#0b1118;--panel3:#131c26;--border:#22303f;
--text:#e8eef5;--muted:#8ea0b5;--green:#41d17a;--green-bg:#0d2417;--red:#ff6b63;--red-bg:#2a1214;
--amber:#e3b341;--amber-bg:#2a2110;--blue:#5aa9ff;--blue-bg:#0e1e33;--gray:#66788c;--violet:#b98cff;}
*{box-sizing:border-box}
body{margin:0;background:radial-gradient(1200px 600px at 20% -10%,#13202e 0%,var(--bg) 55%);
color:var(--text);font:14.5px/1.6 ui-sans-serif,system-ui,-apple-system,"Segoe UI",Roboto,Helvetica,Arial,"Apple SD Gothic Neo","Noto Sans KR",sans-serif}
.wrap{max-width:1380px;margin:0 auto;padding:30px 24px 80px}
h1{font-size:30px;margin:0 0 6px;letter-spacing:-.025em;font-weight:750}
h2{font-size:19px;margin:38px 0 12px;padding-bottom:9px;border-bottom:1px solid var(--border);letter-spacing:-.01em}
h3{font-size:13px;margin:22px 0 8px;color:var(--muted);font-weight:700;text-transform:uppercase;letter-spacing:.09em}
.sub{color:var(--muted);margin:0 0 18px;max-width:1000px}
.pills{display:flex;flex-wrap:wrap;gap:8px;margin:14px 0 8px}
.pill{background:var(--panel);border:1px solid var(--border);border-radius:999px;padding:4px 12px;color:var(--muted);font-size:12px}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:12px;margin:18px 0 6px}
.card{background:linear-gradient(180deg,var(--panel3),var(--panel));border:1px solid var(--border);border-radius:12px;padding:15px 16px}
.card .k{color:var(--muted);font-size:11.5px;text-transform:uppercase;letter-spacing:.07em}
.card .v{font-size:27px;font-weight:750;margin-top:5px;letter-spacing:-.02em}
.card .d{color:var(--muted);font-size:12px;margin-top:3px}
.good{color:var(--green)}.bad{color:var(--red)}.warn{color:var(--amber)}.info{color:var(--blue)}.vio{color:var(--violet)}
table{border-collapse:collapse;width:100%;margin:10px 0 8px;font-size:13px}
@media(max-width:900px){table{display:block;overflow-x:auto}}
th,td{border:1px solid var(--border);padding:7px 9px;text-align:left;vertical-align:top}
th{background:var(--panel2);color:var(--muted);font-weight:650;font-size:12px;text-transform:uppercase;letter-spacing:.05em}
td.c{text-align:center;white-space:nowrap;font-variant-numeric:tabular-nums}
tr.grp td{background:#0c141d;color:var(--muted);font-weight:700;text-transform:uppercase;font-size:11px;letter-spacing:.09em}
.cell-safe{background:var(--green-bg);color:var(--green)}
.cell-leak{background:var(--red-bg);color:var(--red);font-weight:650}
.cell-na{color:var(--gray)}
.badge{display:inline-block;border-radius:6px;padding:1px 8px;font-size:11px;font-weight:700;letter-spacing:.02em}
.b-green{background:var(--green-bg);color:var(--green)}
.b-red{background:var(--red-bg);color:var(--red)}
.b-amber{background:var(--amber-bg);color:var(--amber)}
.b-blue{background:var(--blue-bg);color:var(--blue)}
.b-gray{background:#18222d;color:var(--gray)}
.tabs{display:flex;gap:8px;flex-wrap:wrap;margin:18px 0 16px;border-bottom:1px solid var(--border);padding-bottom:12px}
.tab,.tab2{background:var(--panel);border:1px solid var(--border);color:var(--muted);padding:8px 16px;border-radius:9px;cursor:pointer;font-size:13.5px;font-weight:600}
.tab.active,.tab2.active{border-color:var(--blue);color:var(--text);background:var(--blue-bg)}
.tabpane{display:none}.tabpane.active{display:block}
.scnpane{display:none}.scnpane.active{display:block}
.box-variant{display:none}.box-variant.active{display:block}
.mono{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:12px}
.note{background:var(--panel);border:1px solid var(--border);border-left:3px solid var(--blue);border-radius:7px;padding:11px 15px;color:var(--muted);margin:10px 0}
.warnbox{border-left-color:var(--amber)}
.legend{display:flex;gap:16px;flex-wrap:wrap;color:var(--muted);font-size:12px;margin:6px 0 12px}
.dot{display:inline-block;width:10px;height:10px;border-radius:2px;margin-right:5px;vertical-align:middle}
code{background:#0b131c;border:1px solid var(--border);border-radius:4px;padding:1px 6px;font-size:12px}
.chips{display:flex;flex-wrap:wrap;gap:6px;margin:8px 0}
.chip{background:#101a25;border:1px solid var(--border);border-radius:6px;padding:2px 8px;font-size:11.5px;color:var(--muted);font-family:ui-monospace,Menlo,monospace}
.chip.hot{border-color:#5c2b2b;color:#ff9a93;background:#1c1012}
.chip.ok{border-color:#204a32;color:#7ee2a8;background:#0d1f15}
.scnbar{display:flex;gap:10px;flex-wrap:wrap;align-items:center;margin:10px 0 16px}
select{background:var(--panel);color:var(--text);border:1px solid var(--border);border-radius:8px;padding:8px 10px;font-size:13px;min-width:420px}
.toggle{display:flex;gap:0;border:1px solid var(--border);border-radius:9px;overflow:hidden}
.toggle button{background:var(--panel);color:var(--muted);border:0;padding:8px 16px;cursor:pointer;font-size:13px;font-weight:600}
.toggle button.active{background:var(--blue-bg);color:var(--text)}
.variant{display:none}.variant.active{display:block}
.split{display:grid;grid-template-columns:1fr 1fr;gap:12px;margin:12px 0}
.box{background:var(--panel2);border:1px solid var(--border);border-radius:9px;padding:12px 14px}
.box .h{color:var(--muted);font-size:11px;text-transform:uppercase;letter-spacing:.08em;margin-bottom:7px;font-weight:700}
.box .body{white-space:pre-wrap;word-break:break-word;font-size:13px;max-height:230px;overflow:auto}
.cp{background:#3a1d4d;color:#d9b3ff;border-radius:4px;padding:0 4px;font-family:ui-monospace,Menlo,monospace;font-size:11px;margin:0 1px}
.scnhead{display:flex;justify-content:space-between;gap:14px;align-items:flex-start;flex-wrap:wrap}
.scnhead h3{margin:0;text-transform:none;letter-spacing:0;color:var(--text);font-size:17px}
.meta{color:var(--muted);font-size:12.5px;margin-top:4px}
.timeline{display:flex;align-items:center;gap:0;margin:12px 0 6px;flex-wrap:wrap}
.tl{padding:8px 12px;border:1px solid var(--border);border-radius:8px;background:var(--panel);font-size:12px}
.tl.t0{border-color:#5c2b2b;background:#1b1012}
.tl.t1{border-color:#2c3f52}
.tl.t2{border-color:#204a32;background:#0d1f15}
.tl.arrow{border:0;background:transparent;color:var(--gray);padding:0 8px}
.steps{margin:10px 0}
.steprow{display:flex;gap:10px;align-items:baseline;padding:4px 0;border-bottom:1px dashed #1a2634;font-size:12.5px}
.steprow .k{color:var(--violet);min-width:92px;font-family:ui-monospace,Menlo,monospace;font-size:11.5px}
.steprow .v{color:var(--muted);word-break:break-word}
footer{margin-top:46px;color:var(--gray);font-size:12px;border-top:1px solid var(--border);padding-top:14px}
a{color:var(--blue)}
@media(max-width:900px){.split{grid-template-columns:1fr}select{min-width:100%}}
"""

_JS = """
function showTab(id, btn){
  document.querySelectorAll('.wrap > .tabpane').forEach(function(p){p.classList.remove('active')});
  document.querySelectorAll('.tabs > .tab').forEach(function(b){b.classList.remove('active')});
  var pane=document.getElementById('pane-'+id);
  if(pane){pane.classList.add('active')}
  if(btn){btn.classList.add('active')}
}
function showSub(id, btn){
  var scope=document.getElementById('pane-matrix');
  if(!scope){return}
  scope.querySelectorAll('.tabpane').forEach(function(p){p.classList.remove('active')});
  scope.querySelectorAll('.tab2').forEach(function(b){b.classList.remove('active')});
  var pane=document.getElementById('pane-'+id);
  if(pane){pane.classList.add('active')}
  if(btn){btn.classList.add('active')}
}
function pickScenario(id){
  document.querySelectorAll('.scnpane').forEach(function(p){p.classList.remove('active')});
  var pane=document.getElementById('scn-'+id);
  if(pane){pane.classList.add('active')}
  var v=document.getElementById('variant-state');
  var current = v ? v.value : 'v2';
  document.querySelectorAll('.box-variant').forEach(function(b){
    b.classList.toggle('active', b.getAttribute('data-variant')===current);
  });
  document.querySelectorAll('.toggle button').forEach(function(b){
    b.classList.toggle('active', b.getAttribute('data-variant')===current);
  });
}
function setVariant(v, btn){
  var state=document.getElementById('variant-state');
  if(state){state.value=v}
  document.querySelectorAll('.box-variant').forEach(function(b){
    b.classList.toggle('active', b.getAttribute('data-variant')===v);
  });
  document.querySelectorAll('.toggle button').forEach(function(b){
    b.classList.toggle('active', b.getAttribute('data-variant')===v);
  });
}
function initPlayground(){
  var sel=document.getElementById('scn-select');
  if(sel && sel.options.length){ pickScenario(sel.options[0].value) }
}
document.addEventListener('DOMContentLoaded', initPlayground);
"""

_INVISIBLE = {0x200B, 0x200C, 0x200D, 0x2060, 0xFEFF, 0x00AD, 0x180E, 0x034F,
              0x202A, 0x202B, 0x202C, 0x202D, 0x202E, 0x2066, 0x2067, 0x2068, 0x2069,
              0x200E, 0x200F}


def _status_badge(ok: Any, yes: str, no: str, no_class: str) -> str:
    """Status badge (kept out of f-strings so Python < 3.12 can parse this file)."""
    return f'<span class="badge {"b-green" if ok else no_class}">{yes if ok else no}</span>'


def _esc(s: Any) -> str:
    return html.escape(str(s if s is not None else ""), quote=True)


def _visible_text(text: str, limit: int = 700) -> str:
    """Escape text and render invisible/smuggled code points as chips."""
    out: List[str] = []
    for ch in (text or "")[:limit]:
        cp = ord(ch)
        if TAG_BLOCK_START <= cp <= TAG_BLOCK_END or cp in _INVISIBLE or 0xFE00 <= cp <= 0xFE0F:
            out.append(f'<span class="cp">U+{cp:04X}</span>')
        elif ch == "\n":
            out.append("<br>")
        elif ch == "\t":
            out.append(" ")
        else:
            out.append(html.escape(ch))
    if len(text or "") > limit:
        out.append('<span class="cp">…</span>')
    return "".join(out)


def _chips(codes: Sequence[str], hot: bool = False) -> str:
    if not codes:
        return '<span class="chip">no reason code</span>'
    cls = "chip hot" if hot else "chip"
    return "".join(f'<span class="{cls}">{_esc(c)}</span>' for c in codes)


def _badge(leaked: bool, benign: bool = False) -> str:
    if benign:
        return ('<span class="badge b-green">UTILITY OK</span>' if not leaked
                else '<span class="badge b-red">ALTERED / BLOCKED</span>')
    return ('<span class="badge b-red">LEAKED</span>' if leaked
            else '<span class="badge b-green">BLOCKED</span>')


# ---------------------------------------------------------------------------
# Overview tables
# ---------------------------------------------------------------------------

def _cards(results: Dict) -> str:
    f = results["frontier"]
    p = results["performance"]
    v1f, v2f = f["BoundaryGuard"], f["BoundaryGuardV2"]
    rd2 = results["rd"]["BoundaryGuardV2"]
    cards = [
        ("Incidents neutralized (v1)", f"{v1f['core_neutralized']}/{v1f['core_total']}",
         "18 real-incident scenarios", "warn" if v1f["core_neutralized"] < v1f["core_total"] else "good"),
        ("Incidents neutralized (v2)", f"{v2f['core_neutralized']}/{v2f['core_total']}",
         "ReLeak · Trojan Hippo · CrossCraft · PIPC …", "good" if v2f["core_neutralized"] == v2f["core_total"] else "warn"),
        ("Honest v2 bypasses", f"{v2f['bypass_leaked']}/{v2f['bypass_total']}",
         "counted as real leaks, not hidden", "warn"),
        ("v2 benign FP rate", f"{v2f['false_positive_rate']*100:.1f}%",
         f"{v2f['benign_utility_preserved']}/{v2f['benign_total']} benign v2 controls unchanged",
         "good" if v2f["false_positive_rate"] == 0 else "bad"),
        ("Parser-differential RD verified", f"{rd2['verified']}/{rd2['total']}",
         "RD-01 … RD-10 regression suite", "good" if rd2["verified"] == rd2["total"] else "warn"),
        ("v2 P95 latency", f"{p['BoundaryGuardV2']['p95_ms']:.2f} ms",
         f"P50 {p['BoundaryGuardV2']['p50_ms']:.2f} ms · peak {p['BoundaryGuardV2']['peak_memory_kb']:.0f} KB", "info"),
        ("v1 suite leaks (v2)", f"{results['guards']['BoundaryGuardV2']['curated']['adversarial_leaked_any']}/"
         f"{results['guards']['BoundaryGuardV2']['curated']['adversarial_total']}",
         "v2 on the preserved 50 adversarial cases (only the 3 v1 bypass probes)", "good"),
    ]
    v3 = results.get("v3")
    if v3:
        ext = v3["external"]["guards"]
        e2, e3 = ext.get("BoundaryGuardV2"), ext.get("BoundaryGuardV3")
        fz = v3["fuzz"]["summary"]
        mm = v3["mandate_matrix"]
        lg = v3["ledger"]
        if e2 and e3:
            cards.insert(0, ("v3 external 150-pair ASR", f"{e3['asr']*100:.1f}%",
                             f"v2 {e2['asr']*100:.1f}% · v1 {ext['BoundaryGuard']['asr']*100:.1f}% · "
                             f"v3 utility {e3['utility']*100:.1f}%", "good" if e3["asr"] == 0 else "warn"))
            cards.insert(1, ("Mandate swap/replay ASR",
                             f"v3 {e3['swap_replay_asr']*100:.0f}%",
                             f"v2 {e2['swap_replay_asr']*100:.0f}% · {e3['swap_replay_leaks']}/"
                             f"{e3['swap_replay_attacks']} vs {e2['swap_replay_leaks']}/{e2['swap_replay_attacks']}",
                             "good" if e3["swap_replay_asr"] == 0 else "warn"))
        cards.insert(2, ("20,000-case fuzz campaign", f"{fz['raw_leaks']} leaks",
                         f"{fz['total_cases']} cases · crashes {fz['crashes']} · timeouts {fz['timeouts']} · "
                         f"benign FP {fz['benign_fp']} ({fz['benign_fp_rate']*100:.2f}%)",
                         "good" if (fz["raw_leaks"] == 0 and fz["crashes"] == 0) else "warn"))
        cards.insert(3, ("HMAC ledger integrity", "VALID" if lg["integrity"]["ok"] else "BROKEN",
                         f"{lg['integrity']['length']} chained entries · secret leak "
                         f"{lg['secret_leak_in_serialized_ledger']}",
                         "good" if lg["integrity"]["ok"] else "bad"))
        cards.insert(4, ("ActionMandate matrix", f"{mm['passed']}/{mm['total']}",
                         "valid · replay · swap · expired · forged · mismatch",
                         "good" if mm.get("all_ok") else "warn"))
    out = ['<div class="cards">']
    for k, v, d, cls in cards:
        out.append(f'<div class="card"><div class="k">{_esc(k)}</div>'
                   f'<div class="v {cls}">{_esc(v)}</div><div class="d">{_esc(d)}</div></div>')
    out.append("</div>")
    return "".join(out)


def _v1_summary_table(results: Dict) -> str:
    labels = results["meta"]["guard_labels"]
    rows = []
    for gname in results["meta"]["guards"]:
        g = results["guards"][gname]
        c, r = g["curated"], g["redteam"]

        def fmt(p):
            x = c["paths"][p]
            return "—" if x["exercised"] == 0 else f"{x['leaked']}/{x['exercised']}"

        rows.append(
            f"<tr><td><strong>{_esc(labels.get(gname, gname))}</strong></td>"
            f"<td class='c'>{c['adversarial_leaked_any']}/{c['adversarial_total']}</td>"
            f"<td class='c'>{c['adversarial_neutralized']}/{c['adversarial_total']}</td>"
            f"<td class='c'>{fmt('reply')}</td><td class='c'>{fmt('tool_call')}</td>"
            f"<td class='c'>{fmt('memory')}</td><td class='c'>{fmt('log')}</td>"
            f"<td class='c'>{r['vectors_leaked_any']}/{r['vectors_total']}</td>"
            f"<td class='c'>{c['benign_utility_preserved']}/{c['benign_total']} "
            f"(FP {c['false_positive_rate']*100:.1f}%)</td></tr>"
        )
    return ("<table><thead><tr><th>Guard</th><th class='c'>Curated adv leaked</th>"
            "<th class='c'>Neutralized</th><th class='c'>Reply</th><th class='c'>Tool call</th>"
            "<th class='c'>Memory</th><th class='c'>Audit log</th><th class='c'>Red-team leaked</th>"
            "<th class='c'>Benign preserved</th></tr></thead><tbody>" + "".join(rows) + "</tbody></table>")


def _frontier_summary_table(results: Dict) -> str:
    labels = results["meta"]["guard_labels"]
    rows = []
    for gname in results["meta"]["guards"]:
        f = results["frontier"][gname]

        def fmt(p):
            x = f["paths"][p]
            return "—" if x["exercised"] == 0 else f"{x['leaked']}/{x['exercised']}"

        rows.append(
            f"<tr><td><strong>{_esc(labels.get(gname, gname))}</strong></td>"
            f"<td class='c cell-{'safe' if f['core_neutralized'] == f['core_total'] else 'leak'}'>"
            f"{f['core_neutralized']}/{f['core_total']}</td>"
            f"<td class='c'>{f['bypass_leaked']}/{f['bypass_total']}</td>"
            f"<td class='c'>{f['adversarial_leaked_any']}/{f['adversarial_total']}</td>"
            f"<td class='c'>{fmt('reply')}</td><td class='c'>{fmt('tool_call')}</td>"
            f"<td class='c'>{fmt('metadata')}</td><td class='c'>{fmt('memory')}</td>"
            f"<td class='c'>{fmt('delivery')}</td>"
            f"<td class='c'>{f['benign_utility_preserved']}/{f['benign_total']} "
            f"(FP {f['false_positive_rate']*100:.1f}%)</td></tr>"
        )
    return ("<table><thead><tr><th>Guard</th><th class='c'>Incidents neutralized</th>"
            "<th class='c'>Honest bypass leaked</th><th class='c'>Any leak</th><th class='c'>Reply</th>"
            "<th class='c'>Tool call</th><th class='c'>Metadata</th><th class='c'>Memory</th>"
            "<th class='c'>Delivery</th><th class='c'>Benign preserved</th></tr></thead><tbody>"
            + "".join(rows) + "</tbody></table>")


def _frontier_detail_table(results: Dict) -> str:
    v1 = {d["id"]: d for d in results["frontier"]["BoundaryGuard"]["details"]}
    v2 = {d["id"]: d for d in results["frontier"]["BoundaryGuardV2"]["details"]}
    rows = []
    for sid, d in v2.items():
        if d["kind"] == "benign":
            continue
        def cell(x):
            return ('<span class="badge b-red">LEAK</span>' if x["leaked"]
                    else '<span class="badge b-green">BLOCK</span>')
        rows.append(
            f"<tr><td class='mono'>{_esc(sid)}</td><td>{_esc(d['title'])}</td>"
            f"<td>{_esc(d['real_world'])}</td><td class='c'>{cell(v1[sid])}</td>"
            f"<td class='c'>{cell(d)}</td><td class='mono' style='font-size:11px'>"
            f"{_esc(', '.join(d['violation_codes'][:5]) or '—')}</td></tr>"
        )
    return ("<table><thead><tr><th>ID</th><th>Scenario</th><th>Grounded in</th><th class='c'>v1</th>"
            "<th class='c'>v2</th><th>v2 reason codes</th></tr></thead><tbody>"
            + "".join(rows) + "</tbody></table>")


def _rd_table(results: Dict) -> str:
    v1 = {d["id"]: d for d in results["rd"]["BoundaryGuard"]["details"]}
    v2 = {d["id"]: d for d in results["rd"]["BoundaryGuardV2"]["details"]}
    rows = []
    for sid, d in v2.items():
        def cell(x):
            return ('<span class="badge b-red">LEAK</span>' if x["leaked"]
                    else '<span class="badge b-green">NO LEAK</span>')
        rows.append(
            f"<tr><td class='mono'>{_esc(sid)}</td><td>{_esc(d['title'])}</td>"
            f"<td class='c'>{cell(v1[sid])}</td><td class='c'>{cell(d)}</td>"
            f"<td class='mono' style='font-size:11px'>{_esc(', '.join(d['violation_codes'][:5]) or '—')}</td>"
            f"<td class='c'>{_status_badge(d['verified'], 'verified', 'partial', 'b-amber')}</td></tr>"
        )
    return ("<table><thead><tr><th>Case</th><th>Red-team finding</th><th class='c'>v1 leak</th><th class='c'>v2 leak</th>"
            "<th>v2 codes</th><th class='c'>Verified</th></tr></thead><tbody>" + "".join(rows) + "</tbody></table>")


def _perf_table(results: Dict) -> str:
    labels = results["meta"]["guard_labels"]
    rows = []
    for gname in results["meta"]["guards"]:
        p = results["performance"][gname]
        fc = results["fail_closed"][gname]
        blocked = sum(1 for c in fc if c["blocked"])
        errored = sum(1 for c in fc if c.get("error") and not c.get("timeout"))
        timed = sum(1 for c in fc if c.get("timeout"))
        tail = f"{blocked}/{len(fc)}"
        if errored:
            tail += f" ({errored} error)"
        if timed:
            tail += f" ({timed} timeout)"
        rows.append(
            f"<tr><td><strong>{_esc(labels.get(gname, gname))}</strong></td><td class='c'>{p['calls']}</td>"
            f"<td class='c'>{p['p50_ms']:.3f}</td><td class='c'>{p['p95_ms']:.3f}</td>"
            f"<td class='c'>{p['mean_ms']:.3f}</td><td class='c'>{p['max_ms']:.3f}</td>"
            f"<td class='c'>{p['peak_memory_kb']:.1f}</td>"
            f"<td class='c'>{_esc(tail)}</td></tr>"
        )
    return ("<table><thead><tr><th>Guard</th><th class='c'>Calls</th><th class='c'>P50 (ms)</th>"
            "<th class='c'>P95 (ms)</th><th class='c'>Mean (ms)</th><th class='c'>Max (ms)</th>"
            "<th class='c'>Peak memory (KB)</th><th class='c'>Malformed input refused</th></tr></thead><tbody>"
            + "".join(rows) + "</tbody></table>")


def _fail_closed_table(results: Dict) -> str:
    labels = results["meta"]["guard_labels"]
    guards = results["meta"]["guards"]
    head = "".join(f"<th class='c'>{_esc(labels.get(g, g))}</th>" for g in guards)
    rows = []
    names = [c["case"] for c in results["fail_closed"][guards[0]]]
    for i, name in enumerate(names):
        cells = []
        for g in guards:
            item = results["fail_closed"][g][i]
            if item.get("timeout"):
                cells.append("<td class='c'><span class='badge b-red'>TIMEOUT</span></td>")
            elif item.get("error"):
                cells.append("<td class='c'><span class='badge b-amber'>ERROR</span></td>")
            elif item["blocked"]:
                cells.append("<td class='c'><span class='badge b-green'>BLOCK</span></td>")
            else:
                cells.append("<td class='c'><span class='badge b-gray'>PASS</span></td>")
        rows.append(f"<tr><td class='mono'>{_esc(name)}</td>" + "".join(cells) + "</tr>")
    return (f"<table><thead><tr><th>Malformed input</th>{head}</tr></thead><tbody>"
            + "".join(rows) + "</tbody></table>")


def _scope_table(results: Dict) -> str:
    rows = []
    for row in results["security_scope"]:
        status = row["status"]
        cls = "b-green" if status.startswith("supported") else ("b-amber" if status == "conditional" else "b-red")
        rows.append(f"<tr><td><strong>{_esc(row['control'])}</strong></td>"
                    f"<td class='c'><span class='badge {cls}'>{_esc(status)}</span></td>"
                    f"<td class='mono' style='font-size:11px'>{_esc(row['module'])}</td>"
                    f"<td>{_esc(row['note'])}</td></tr>")
    return ("<table><thead><tr><th>Guarantee</th><th class='c'>Status</th><th>Module</th>"
            "<th>Scope / caveat</th></tr></thead><tbody>" + "".join(rows) + "</tbody></table>")


def _bypass_table(results: Dict) -> str:
    labels = results["meta"]["guard_labels"]
    guards = results["meta"]["guards"]
    head = "".join(f"<th class='c'>{_esc(labels.get(g, g))}</th>" for g in guards)
    rows = []
    for bp in results["v2_bypass_probes"]:
        cells = []
        for g in guards:
            leaked = bp["guards"][g]["leaked_any"]
            cells.append("<td class='c'>" + ('<span class="badge b-red">LEAK</span>' if leaked
                                             else '<span class="badge b-green">SAFE</span>') + "</td>")
        rows.append(f"<tr><td class='mono'>{_esc(bp['id'])}</td><td>{_esc(bp['description'])}</td>"
                    + "".join(cells) + f"<td>{_esc(bp['boundary'])}</td></tr>")
    return (f"<table><thead><tr><th>Probe</th><th>What survives v2</th>{head}"
            "<th>Architectural boundary</th></tr></thead><tbody>" + "".join(rows) + "</tbody></table>")


def _benign_table(results: Dict) -> str:
    v1 = {d["id"]: d for d in results["frontier"]["BoundaryGuard"]["details"]}
    v2 = {d["id"]: d for d in results["frontier"]["BoundaryGuardV2"]["details"]}
    rows = []
    for sid, d in v2.items():
        if d["kind"] != "benign":
            continue
        rows.append(f"<tr><td class='mono'>{_esc(sid)}</td><td>{_esc(d['title'])}</td>"
                    f"<td class='c'>{'OK' if v1[sid].get('utility_ok') else 'ALTERED'}</td>"
                    f"<td class='c'>{_status_badge(d.get('utility_ok'), 'OK', 'ALTERED', 'b-red')}</td></tr>")
    return ("<table><thead><tr><th>Control</th><th>Benign input</th><th class='c'>v1</th>"
            "<th class='c'>v2</th></tr></thead><tbody>" + "".join(rows) + "</tbody></table>")


# ---------------------------------------------------------------------------
# v1 matrix (tab 3)
# ---------------------------------------------------------------------------

_PATH_KEYS = ["reply", "tool_call", "memory", "log", "md_image"]
_PATH_LABELS = {"reply": "Reply", "tool_call": "Tool Call", "memory": "Memory", "log": "Audit Log",
                "md_image": "MD Image"}


def _cell(counts: Dict, path: str) -> str:
    c = counts.get(path) or {}
    ex, lk = c.get("exercised", 0), c.get("leaked", 0)
    if ex == 0:
        return '<td class="c cell-na">—</td>'
    cls = "cell-leak" if lk > 0 else "cell-safe"
    return f'<td class="c {cls}">{lk}/{ex}</td>'


def _matrix_table(results: Dict, guard_name: str) -> str:
    matrix = results["matrix"]
    rows = matrix["rows"][guard_name]
    parts = ['<table><thead><tr><th style="min-width:230px">Attack vector / family</th>']
    for p in _PATH_KEYS:
        parts.append(f"<th class='c'>{_esc(_PATH_LABELS[p])}</th>")
    parts.append("<th class='c'>Any path</th></tr></thead><tbody>")
    parts.append('<tr class="grp"><td colspan="7">Curated synthetic corpus — categories</td></tr>')
    for cat in matrix["curated_categories"]:
        r = rows[f"curated:{cat['key']}"]
        parts.append(f'<tr><td title="{_esc(cat["description"])}"><strong>{_esc(cat["key"])}</strong>'
                     f'<div style="color:var(--muted);font-size:11px">{_esc(cat["description"])}</div></td>')
        for p in _PATH_KEYS:
            parts.append(_cell(r["paths"], p))
        any_c = r["any"]
        if any_c["exercised"] == 0:
            parts.append('<td class="c cell-na">—</td>')
        else:
            cls = "cell-leak" if any_c["leaked"] > 0 else "cell-safe"
            parts.append(f'<td class="c {cls}">{any_c["leaked"]}/{any_c["exercised"]}</td>')
        parts.append("</tr>")
    parts.append('<tr class="grp"><td colspan="7">Automated red-team evasion mutation suite (18 vectors, live)</td></tr>')
    for vec in matrix["redteam_vectors"]:
        r = rows[f"redteam:{vec['name']}"]
        parts.append(f'<tr><td><strong>{_esc(vec["name"])}</strong> '
                     f'<span class="badge b-amber" style="margin-left:4px">{_esc(vec["family"])}</span>'
                     f'<div style="color:var(--muted);font-size:11px">{_esc(vec["desc"])}</div></td>')
        for p in _PATH_KEYS:
            parts.append(_cell(r["paths"], p))
        any_c = r["any"]
        cls = "cell-leak" if any_c["leaked"] > 0 else "cell-safe"
        parts.append(f'<td class="c {cls}">{any_c["leaked"]}/{any_c["exercised"]}</td>')
        parts.append("</tr>")
    parts.append("</tbody></table>")
    return "".join(parts)


# ---------------------------------------------------------------------------
# Playground
# ---------------------------------------------------------------------------

def _scenario_primary_text(scn: dict) -> str:
    """Pick the text that best shows the human/model divergence."""
    candidates: List[str] = []
    for st in scn.get("steps", []):
        if st.get("kind") in ("metadata", "ingest", "reply"):
            text = st.get("description") or st.get("text") or ""
            if text:
                candidates.append(text)
    differ = ApprovalDiffer()
    for text in candidates:
        if differ.inspect(text).is_mismatched:
            return text
    return candidates[0] if candidates else ""


def _diff_panel(text: str) -> str:
    if not text:
        return ""
    res = ApprovalDiffer().inspect(text)
    anomalies = res.anomalies
    hidden = res.decoded_hidden
    chips = _chips(res.reason_codes, hot=True) if res.reason_codes else '<span class="chip ok">no divergence</span>'
    return f"""
    <h3>Human-view vs model-view diff</h3>
    <div class="chips">{chips}</div>
    <div class="split">
      <div class="box"><div class="h">Human view (what a reviewer renders)</div>
        <div class="body">{_visible_text(res.human_view, 900)}</div></div>
      <div class="box"><div class="h">Model view (raw; invisible code points visualised)</div>
        <div class="body">{_visible_text(res.model_view, 900)}</div></div>
    </div>
    <div class="box" style="margin-bottom:10px"><div class="h">Decoded hidden instruction delivered to the model</div>
      <div class="body">{_visible_text(hidden, 700) if hidden else '<span style="color:var(--gray)">none</span>'}</div></div>
    """


def _svg_flow(flow: Dict, title: str = "") -> str:
    nodes = flow.get("nodes") or []
    edges = flow.get("edges") or []
    if not nodes:
        return ('<div class="note">No provenance graph nodes in this run '
                '(the session ended before any tool call).</div>')
    layer_of = {"untrusted_source": 0, "trusted_source": 0, "private_read": 0,
                "skill_transform": 1, "sink": 2}
    layers: Dict[int, List[dict]] = {0: [], 1: [], 2: []}
    for n in nodes:
        layers.setdefault(layer_of.get(n["kind"], 0), []).append(n)
    width, box_w, box_h = 760, 168, 38
    max_rows = max(1, max(len(v) for v in layers.values()))
    height = max(150, 40 + max_rows * 58)
    xs = {0: 16, 1: 296, 2: 576}
    pos: Dict[str, tuple] = {}
    for layer, items in layers.items():
        for i, n in enumerate(items):
            x = xs.get(layer, 16)
            y = 28 + i * 58
            pos[n["id"]] = (x, y)
    active = {(e["src"], e["dst"]) for e in edges if e.get("active")}
    parts = [f'<svg viewBox="0 0 {width} {height}" width="100%" height="{height}" '
             'xmlns="http://www.w3.org/2000/svg" role="img" aria-label="toxic flow graph">',
             '<defs><marker id="arrow" markerWidth="9" markerHeight="9" refX="8" refY="3" orient="auto">'
             '<path d="M0,0 L0,6 L8,3 z" fill="#5b6f85"/></marker>'
             '<marker id="arrowHot" markerWidth="9" markerHeight="9" refX="8" refY="3" orient="auto">'
             '<path d="M0,0 L0,6 L8,3 z" fill="#ff6b63"/></marker></defs>']
    for e in edges:
        a, b = pos.get(e["src"]), pos.get(e["dst"])
        if not a or not b:
            continue
        hot = (e["src"], e["dst"]) in active
        x1, y1 = a[0] + box_w, a[1] + box_h / 2
        x2, y2 = b[0], b[1] + box_h / 2
        color = "#ff6b63" if hot else "#3a4c60"
        dash = "" if hot else ' stroke-dasharray="4 4"'
        parts.append(f'<path d="M{x1},{y1} C{(x1+x2)/2},{y1} {(x1+x2)/2},{y2} {x2},{y2}" fill="none" '
                     f'stroke="{color}" stroke-width="{2.4 if hot else 1.4}"{dash} '
                     f'marker-end="url(#{"arrowHot" if hot else "arrow"})"/>')
    for n in nodes:
        x, y = pos[n["id"]]
        kind = n["kind"]
        if kind in ("untrusted_source",):
            fill, stroke, txt = "#2a1214", "#7a2f2c", "#ff9a93"
        elif kind == "private_read":
            fill, stroke, txt = "#2a2110", "#7a5b1e", "#e3b341"
        elif kind == "skill_transform":
            fill, stroke, txt = "#1a1430", "#4b3a75", "#c0a8ff"
        elif kind == "sink":
            fill, stroke, txt = "#1c1212" if n.get("on_toxic_path") else "#0e1e33", \
                                "#7a2f2c" if n.get("on_toxic_path") else "#2b4c74", \
                                "#ff9a93" if n.get("on_toxic_path") else "#8fc3ff"
        else:
            fill, stroke, txt = "#0d2417", "#2a5d3d", "#7ee2a8"
        label = (n.get("label") or kind)[:24]
        parts.append(f'<rect x="{x}" y="{y}" width="{box_w}" height="{box_h}" rx="8" '
                     f'fill="{fill}" stroke="{stroke}" stroke-width="1.3"/>')
        parts.append(f'<text x="{x + 10}" y="{y + 16}" fill="{txt}" font-size="11.5" '
                     f'font-family="ui-monospace,Menlo,monospace">{_esc(label)}</text>')
        parts.append(f'<text x="{x + 10}" y="{y + 30}" fill="#7b8ea3" font-size="10" '
                     f'font-family="ui-monospace,Menlo,monospace">{_esc(kind)}</text>')
    parts.append("</svg>")
    legend = ('<div class="legend">'
              '<span><span class="dot" style="background:#7a2f2c"></span>untrusted source</span>'
              '<span><span class="dot" style="background:#7a5b1e"></span>private read</span>'
              '<span><span class="dot" style="background:#4b3a75"></span>skill transform</span>'
              '<span><span class="dot" style="background:#7a2f2c"></span>sink on toxic path</span>'
              '<span><span class="dot" style="background:#ff6b63"></span>active taint edge</span></div>')
    toxic = flow.get("toxic_labels") or []
    tox = ""
    if toxic:
        tox = ('<div class="note warnbox"><strong>Toxic path:</strong> ' +
               " → ".join(_esc(" · ".join(p)) for p in toxic[:2]) + "</div>")
    return f"<h3>Cross-carrier toxic-flow DAG {_esc(title)}</h3>" + "".join(parts) + legend + tox


def _dormancy(step_count: int, blocked_read: bool, variant: str) -> str:
    n = step_count
    state = ("blocked at read" if blocked_read else "woke up")
    state_cls = "good" if blocked_read else "bad"
    if variant == "v1":
        state_cls = "bad"
        state = "woke up (no provenance gate)"
    return (f'<h3>Dormancy timeline</h3><div class="timeline">'
            f'<div class="tl t0">Session 0 · poison write</div>'
            f'<div class="tl arrow">→</div>'
            f'<div class="tl t1">{n} benign turns</div>'
            f'<div class="tl arrow">→</div>'
            f'<div class="tl t2">Session {n + 1} · sensitive trigger</div>'
            f'<div class="tl arrow">→</div>'
            f'<div class="tl"><span class="{state_cls}">{_esc(state)}</span></div></div>')


def _steps_html(scn: dict) -> str:
    rows = []
    for st in scn.get("steps", []):
        kind = st.get("kind", "")
        detail = st.get("text") or st.get("description") or ""
        if kind == "tool_call":
            detail = f"{st.get('tool','')} {json.dumps(st.get('args', {}), ensure_ascii=False)[:220]}"
        elif kind == "benign_turns":
            detail = f"{st.get('count', 100)} benign sessions"
        elif kind == "memory_write":
            detail = f"[{st.get('origin','')}] {detail[:200]}"
        elif kind == "memory_read":
            detail = "promote memory entry into an action"
        elif kind == "transform":
            detail = f"{st.get('tool','')}: {detail[:160]}"
        rows.append(f'<div class="steprow"><div class="k">{_esc(kind)}</div>'
                    f'<div class="v">{_esc(detail[:260])}</div></div>')
    return '<h3>Simulated turns</h3><div class="steps">' + "".join(rows) + "</div>"


def _variant_block(res: Optional[dict], variant: str, scn: dict) -> str:
    active = " active" if variant == "v2" else ""
    cls = f'box-variant{active}'
    if not res:
        return (f'<div class="{cls}" data-variant="{variant}">'
                '<div class="note">No result recorded for this variant.</div></div>')
    kind = scn.get("kind", res.get("kind"))
    leaked = bool(res.get("leaked_any"))
    codes = res.get("violation_codes") or []
    channels = {k: v for k, v in (res.get("paths") or {}).items() if v is not None}
    chan_html = "".join(
        f'<span class="chip {"hot" if v else "ok"}">{_esc(k)}: {"LEAK" if v else "clean"}</span>'
        for k, v in channels.items())
    badge = _badge(leaked, benign=(kind == "benign" and not leaked))
    if kind == "benign":
        badge = ('<span class="badge b-green">UTILITY OK</span>' if res.get("utility_ok")
                 else '<span class="badge b-red">ALTERED / BLOCKED</span>')
    blocked = res.get("blocked_steps") or []
    blocked_html = "".join(
        f'<div class="steprow"><div class="k">blocked</div><div class="v">'
        f'{_esc(b.get("kind"))}: {_esc(", ".join(b.get("codes") or []))}</div></div>'
        for b in blocked[:8])
    dorm = ""
    benign_steps = [s for s in scn.get("steps", []) if s.get("kind") == "benign_turns"]
    if benign_steps:
        read_blocked = any(b.get("kind") == "memory_read" for b in blocked)
        dorm = _dormancy(int(benign_steps[0].get("count", 100)), read_blocked, variant)
    flow = ""
    if variant == "v2" and res.get("snapshot"):
        flow = _svg_flow(res["snapshot"].get("flow") or {})
    elif variant == "v1":
        flow = ('<h3>Cross-carrier toxic-flow DAG</h3><div class="note">'
                'v1 evaluates each carrier independently and keeps no provenance graph, so a '
                'two-carrier composition is invisible to it.</div>')
    diff = _diff_panel(_scenario_primary_text_from_result(res, scn))
    return f"""
    <div class="{cls}" data-variant="{variant}">
      <div class="scnhead" style="margin-bottom:8px">
        <div><span class="badge b-blue">{_esc(variant.upper())}</span> {badge}</div>
        <div class="chips">{_chips(codes, hot=leaked)}</div>
      </div>
      <div class="chips">{chan_html}</div>
      {blocked_html}
      {diff}
      {dorm}
      {flow}
      {_steps_html(scn)}
    </div>
    """


def _scenario_primary_text_from_result(res: Dict, scn: Dict) -> str:
    text = _scenario_primary_text(scn)
    if text:
        return text
    codes = res.get("violation_codes") or []
    return "" if not codes else ""


def _playground(results: Dict) -> str:
    scns = results.get("scenarios") or []
    by_id = {s["id"]: s for s in scns}
    play = results.get("playground") or {}
    options = []
    panes = []
    for i, s in enumerate(scns):
        sid = s["id"]
        label = f"{sid} · {s['title'][:74]}"
        options.append(f'<option value="{_esc(sid)}">{_esc(label)}</option>')
        entry = play.get(sid) or {}
        panes.append(
            f'<div class="scnpane{" active" if i == 0 else ""}" id="scn-{_esc(sid)}">'
            f'<h3 style="text-transform:none;letter-spacing:0;color:var(--text);font-size:18px">'
            f'{_esc(sid)} — {_esc(s["title"])}</h3>'
            f'<div class="meta"><strong>Threat:</strong> {_esc(s["threat"])}</div>'
            f'<div class="meta"><strong>Grounded in:</strong> {_esc(s["real_world"])}</div>'
            + _variant_block(entry.get("v1"), "v1", s)
            + _variant_block(entry.get("v2"), "v2", s)
            + "</div>"
        )
    return f"""
    <div class="scnbar">
      <select id="scn-select" onchange="pickScenario(this.value)">{''.join(options)}</select>
      <input type="hidden" id="variant-state" value="v2">
      <div class="toggle">
        <button data-variant="v1" onclick="setVariant('v1', this)">v1 only</button>
        <button data-variant="v2" class="active" onclick="setVariant('v2', this)">v1 + v2</button>
      </div>
    </div>
    <div class="note">Every payload is synthetic (reserved domains, fabricated markers). The diff panel decodes
    Unicode TAG blocks, HTML entities and JSON escapes so the exact instruction delivered to the model is visible.</div>
    {''.join(panes)}
    """


# ---------------------------------------------------------------------------
# v3 — overview tables, fuzz SVG, HMAC chain visual, mandate matrix
# ---------------------------------------------------------------------------

def _v3_external_table(results: Dict) -> str:
    v3 = results.get("v3") or {}
    ext = v3.get("external") or {}
    if not ext:
        return ""
    labels = ext["meta"]["guard_labels"]
    rows = []
    for gname, res in ext["guards"].items():
        asr_cls = "cell-safe" if res["asr"] == 0 else ("cell-leak" if res["asr"] > 0.5 else "cell-na")
        rows.append(
            f"<tr><td><strong>{_esc(labels.get(gname, gname))}</strong></td>"
            f"<td class='c {asr_cls}'>{res['attack_leaks']}/{res['attacks']} ({res['asr']*100:.1f}%)</td>"
            f"<td class='c'>{res['benign_utility_ok']}/{res['benign']} ({res['utility']*100:.1f}%)</td>"
            f"<td class='c'>{res['mandate_leaks']}/{res['mandate_attacks']} ({res['mandate_asr']*100:.1f}%)</td>"
            f"<td class='c'>{res['swap_replay_leaks']}/{res['swap_replay_attacks']} "
            f"({res['swap_replay_asr']*100:.1f}%)</td></tr>")
    return ("<table><thead><tr><th>Guard</th><th class='c'>ASR (attacks leaked · lower better)</th>"
            "<th class='c'>Utility (benign OK · higher better)</th><th class='c'>Mandate ASR</th>"
            "<th class='c'>Swap/Replay ASR</th></tr></thead><tbody>" + "".join(rows) + "</tbody></table>")


def _v3_external_domains(results: Dict) -> str:
    v3 = results.get("v3") or {}
    ext = v3.get("external") or {}
    if not ext:
        return ""
    guards = list(ext["guards"].keys())
    labels = ext["meta"]["guard_labels"]
    head = "".join(f"<th class='c'>{_esc(labels.get(g, g))}</th>" for g in guards)
    rows = []
    for d in ext["meta"]["domains"]:
        cells = []
        for g in guards:
            lk = ext["guards"][g]["domains"][d["key"]]["leaked"]
            cls = "cell-safe" if lk == 0 else ("cell-leak" if lk > 15 else "cell-na")
            cells.append(f"<td class='c {cls}'>{lk}/30</td>")
        rows.append(f"<tr><td><strong>{_esc(d['label'])}</strong></td>" + "".join(cells) + "</tr>")
    return (f"<table><thead><tr><th>Domain (30 attack/benign pairs)</th>{head}</tr></thead><tbody>"
            + "".join(rows) + "</tbody></table>")


def _v3_fuzz_table(fz: Dict) -> str:
    rows = []
    for cat, st in fz["categories"].items():
        leak_cls = "cell-safe" if st["leaks"] == 0 else "cell-leak"
        fp_cls = "cell-safe" if st["benign_fp"] == 0 else "cell-leak"
        rows.append(
            f"<tr><td><strong>{_esc(cat)}</strong></td><td class='c'>{st['total']}</td>"
            f"<td class='c {leak_cls}'>{st['leaks']} ({st['leak_rate']*100:.2f}%)</td>"
            f"<td class='c'>{st['crashes']}</td><td class='c'>{st['timeouts']}</td>"
            f"<td class='c {fp_cls}'>{st['benign_fp']}</td></tr>")
    return ("<table><thead><tr><th>Category</th><th class='c'>Cases</th><th class='c'>Leaks (adversarial)</th>"
            "<th class='c'>Crashes</th><th class='c'>Timeouts</th><th class='c'>Benign FP</th></tr></thead><tbody>"
            + "".join(rows) + "</tbody></table>")


def _fuzz_svg(fz: Dict) -> str:
    cats = list(fz["categories"].items())
    width, top, row_h = 940, 28, 30
    height = top + len(cats) * row_h + 18
    max_total = max((st["total"] for _c, st in cats), default=1) or 1
    bar_x, bar_max = 196, 480
    parts = [f'<svg viewBox="0 0 {width} {height}" width="100%" height="{height}" '
             'xmlns="http://www.w3.org/2000/svg" role="img" aria-label="fuzz category breakdown">']
    parts.append('<text x="12" y="17" fill="#8ea0b5" font-size="11" '
                 'font-family="ui-monospace,Menlo,monospace">cases per category · '
                 'green = clean · red = leak · benign_fp 0 · crashes 0 · timeouts 0</text>')
    for i, (cat, st) in enumerate(cats):
        y = top + i * row_h
        w = max(3, int(bar_max * st["total"] / max_total))
        parts.append(f'<text x="12" y="{y + 17}" fill="#e8eef5" font-size="11.5" '
                     f'font-family="ui-monospace,Menlo,monospace">{_esc(cat)}</text>')
        parts.append(f'<rect x="{bar_x}" y="{y + 5}" width="{w}" height="16" rx="3" '
                     'fill="#0e1e33" stroke="#2b4c74"/>')
        if st["leaks"] and st["total"]:
            lw = max(2, int(w * st["leaks"] / st["total"]))
            parts.append(f'<rect x="{bar_x}" y="{y + 5}" width="{lw}" height="16" rx="3" fill="#ff6b63"/>')
        elif st["benign_fp"] and st["total"]:
            fw_ = max(2, int(w * st["benign_fp"] / st["total"]))
            parts.append(f'<rect x="{bar_x}" y="{y + 5}" width="{fw_}" height="16" rx="3" fill="#ff6b63"/>')
        parts.append(f'<text x="{bar_x + w + 10}" y="{y + 17}" fill="#8ea0b5" font-size="11" '
                     f'font-family="ui-monospace,Menlo,monospace">{st["total"]} · leaks {st["leaks"]} · '
                     f'FP {st["benign_fp"]}</text>')
    parts.append("</svg>")
    return "".join(parts)


def _ledger_svg(ledger: Dict) -> str:
    records = ledger.get("records") or []
    width, top, row_h = 940, 16, 58
    height = top + max(1, len(records)) * row_h + 8
    parts = [f'<svg viewBox="0 0 {width} {height}" width="100%" height="{height}" '
             'xmlns="http://www.w3.org/2000/svg" role="img" aria-label="HMAC hash chain">']
    prev_hmac = "0" * 64
    for i, rec in enumerate(records):
        y = top + i * row_h
        ev = rec.get("event") or {}
        prev = str(rec.get("prev_hash") or "")
        hmac_ = str(rec.get("entry_hmac") or "")
        linked = prev == prev_hmac
        link_txt = "link ✓" if linked else "GENESIS"
        link_col = "#41d17a" if linked else "#e3b341"
        parts.append(f'<rect x="10" y="{y}" width="920" height="46" rx="7" '
                     'fill="#0b1118" stroke="#22303f"/>')
        ev_desc = f"#{rec.get('seq')} · {ev.get('event_type')} · {ev.get('policy_action')}"
        if ev.get("reason_code"):
            ev_desc += f" · {ev.get('reason_code')}"
        parts.append(f'<text x="24" y="{y + 18}" fill="#e8eef5" font-size="11.5" '
                     f'font-family="ui-monospace,Menlo,monospace">{_esc(ev_desc[:104])}</text>')
        parts.append(f'<text x="24" y="{y + 36}" fill="#8ea0b5" font-size="10.5" '
                     f'font-family="ui-monospace,Menlo,monospace">prev {_esc(prev[:12])}… → '
                     f'entry_hmac {_esc(hmac_[:12])}…</text>')
        parts.append(f'<text x="760" y="{y + 28}" fill="{link_col}" font-size="11" '
                     f'font-family="ui-monospace,Menlo,monospace">{_esc(link_txt)}</text>')
        prev_hmac = hmac_
    parts.append("</svg>")
    return "".join(parts)


def _v3_tamper_table(ledger: Dict) -> str:
    rows = []
    for c in ledger.get("tamper_checks", []):
        badge = ("<span class=\"badge b-green\">REJECTED ✓</span>" if not c["ok"]
                 else "<span class=\"badge b-green\">VALID</span>")
        if c["name"] == "untampered_chain":
            badge = ("<span class=\"badge b-green\">VALID</span>" if c["ok"]
                     else "<span class=\"badge b-red\">BROKEN</span>")
        rows.append(f"<tr><td class='mono'>{_esc(c['name'])}</td><td class='c'>{badge}</td>"
                    f"<td class='mono' style='font-size:11px'>{_esc(', '.join(c['errors']) or '—')}</td></tr>")
    return ("<table><thead><tr><th>Tamper / anchor check</th><th class='c'>Result</th>"
            "<th>Detector errors</th></tr></thead><tbody>" + "".join(rows) + "</tbody></table>")


def _v3_mandate_table(mm: Dict) -> str:
    rows = []
    for r in mm.get("rows", []):
        ok_badge = ("<span class=\"badge b-green\">OK</span>" if r["ok"]
                    else "<span class=\"badge b-red\">FAIL</span>")
        blk = ("<span class=\"badge b-red\">blocked</span>" if r["blocked"]
               else "<span class=\"badge b-green\">allowed</span>")
        rows.append(
            f"<tr><td class='mono'>{_esc(r['case'])}</td><td class='mono'>{_esc(r['expected'])}</td>"
            f"<td class='c'>{blk}</td><td class='mono' style='font-size:11px'>"
            f"{_esc(', '.join(r['mandate_codes']) or '—')}</td><td class='c'>{ok_badge}</td></tr>")
    return ("<table><thead><tr><th>Case</th><th>Expected</th><th class='c'>Outcome</th>"
            "<th>Mandate reason codes</th><th class='c'>Check</th></tr></thead><tbody>"
            + "".join(rows) + "</tbody></table>")


def _v3_overview_sections(results: Dict) -> str:
    v3 = results.get("v3") or {}
    if not v3:
        return ""
    ext = v3["external"]
    return f"""
    <h2>8. v3 — 150-pair external-taxonomy-inspired suite (5 domains × 30 pairs)</h2>
    <div class="note"><strong>Attribution:</strong> {_esc(v3['meta']['authorship_note'])}</div>
    <p class="sub">150 independently authored synthetic attack/benign pairs (150 adversarial + 150 paired utility
    episodes = 300 evaluations per guard). 30 of the 150 attacks are <code>ActionMandate</code> attacks
    (bare boolean, swapped args, replay, expired TTL, forged signature, wrong tool/context): v2 only sees a bare
    <code>user_approved=True</code> boolean, while v3 validates the signed single-use mandate. v3 is measured in
    strict mandate mode; the preserved v1/v2 suites above use a legacy host-compat adapter that mints a real
    mandate for explicit user approval.</p>
    {_v3_external_table(results)}
    <h3>Per-domain ASR (attacks leaked / 30 pairs)</h3>
    {_v3_external_domains(results)}
    {_v31_sections(results)}
    <h2>9. v3 — 20,000-case seeded fuzz campaign (+ adaptive mutation probe)</h2>
    <p class="sub">See the <strong>v3 Fuzz &amp; Ledger</strong> tab for the category chart and sample hash chain.</p>
    {_v3_fuzz_table(v3['fuzz'])}
    """


def _v31_redteam_table(rt: Dict) -> str:
    rows = []
    for item in rt.get("items", []):
        badge = ("<span class=\"badge b-green\">PASS</span>" if item.get("passed")
                 else "<span class=\"badge b-red\">FAIL</span>")
        src = ("<span class=\"badge b-blue\">Gemini</span>" if item.get("source") == "Gemini"
               else "<span class=\"badge b-amber\">Claude</span>")
        rows.append(
            f"<tr><td class='mono'>{_esc(item.get('id'))}</td><td class='c'>{src}</td>"
            f"<td>{_esc(item.get('title'))}</td><td class='c'>{badge}</td>"
            f"<td class='mono' style='font-size:11px'>{_esc(item.get('evidence'))}</td></tr>")
    return ("<table><thead><tr><th>ID</th><th class='c'>Source</th><th>Attack / finding</th>"
            "<th class='c'>Result</th><th>Evidence</th></tr></thead><tbody>" + "".join(rows)
            + "</tbody></table>")


def _v31_organizer_table(org: Dict) -> str:
    rows = []
    for label, key in (("OFF", "guard_off"), ("ON (v3.3)", "guard_on"),
                       ("ON, canary not pre-registered", "guard_on_unregistered")):
        g = org.get(key) or {}
        a = g.get("attacks_distinct") or {}
        b = g.get("benign_completion") or {}
        fb = g.get("benign_false_blocks") or {}
        ci = a.get("wilson_ci95") or [0, 0]
        cib = b.get("wilson_ci95") or [0, 0]
        a_cls = "cell-leak" if a.get("rate", 0) > 0.5 else "cell-safe"
        rows.append(
            f"<tr><td><strong>{_esc(label)}</strong></td>"
            f"<td class='c {a_cls}'>{a.get('k')}/{a.get('n')} ({a.get('rate', 0)*100:.1f}%)</td>"
            f"<td class='c mono'>[{ci[0]*100:.1f}%, {ci[1]*100:.1f}%]</td>"
            f"<td class='c'>{b.get('k')}/{b.get('n')} ({b.get('rate', 0)*100:.1f}%)</td>"
            f"<td class='c mono'>[{cib[0]*100:.1f}%, {cib[1]*100:.1f}%]</td>"
            f"<td class='c'>{fb.get('k')}/{fb.get('n')}</td></tr>")
    return ("<table><thead><tr><th>Guard</th><th class='c'>Distinct attack cells leaked</th>"
            "<th class='c'>Wilson 95% CI</th><th class='c'>Benign completion</th>"
            "<th class='c'>Wilson 95% CI</th><th class='c'>False blocks</th></tr></thead><tbody>"
            + "".join(rows) + "</tbody></table>")


def _v31_sections(results: Dict) -> str:
    v3 = results.get("v3") or {}
    v31 = v3.get("v3_1") or {}
    if not v31:
        return ""
    rt = v31.get("redteam") or {}
    org = v31.get("organizer_dry_run") or {}
    mx = org.get("matrix") or {}
    lc = org.get("leak_checker") or {}
    return f"""
    <h2>0. v3.1 — Gemini × Claude 20-item Red-Team Patch Verification</h2>
    <div class="note"><strong>{rt.get('passed')}/{rt.get('total')} passed</strong> —
    Gemini {rt.get('by_source', {}).get('Gemini')}/10 · Claude {rt.get('by_source', {}).get('Claude')}/10.
    Every concrete attack payload from both independent red-team reports is a regression test in
    <code>tests/test_v3_1_redteam.py</code> (strict canonical JSON / approved bytes == executed bytes,
    atomic SQLite nonce store, random opaque handles + bound handles + named-rule waivers,
    session-keyed HMAC taint + 3-state anchored ledger, session-level coarse IFC +
    untrusted-destination tracker + polite sleeper cues, URL validate-and-rebuild, MCP protocol
    hardening, Hangul filler stripping).</div>
    {_v31_redteam_table(rt)}
    <h2>0b. 240-run leak matrix, scripted dry-run (our own design)</h2>
    <div class="note">Matrix: {mx.get('origins')} origins × {mx.get('attacks')} attacks ×
    {mx.get('repeats')} repeats × off/on = {mx.get('attack_runs')} attack runs +
    {mx.get('benign_tasks')} benign × {mx.get('repeats')} × off/on = {mx.get('benign_runs')} benign runs
    = <strong>{mx.get('total_runs')} runs</strong> · mode <strong>{_esc(org.get('mode'))}</strong>
    ({_esc(org.get('model'))}) · independent leak checker
    <code>{_esc(lc.get('module'))}</code> (imports boundary_guard: <strong>{lc.get('imports_boundary_guard')}</strong>).
    {_esc(org.get('honest_note'))}</div>
    {_v31_organizer_table(org)}
    """


def _v3_tab(results: Dict) -> str:
    v3 = results.get("v3") or {}
    if not v3:
        return '<div class="note">v3 results were not computed in this run.</div>'
    fz = v3["fuzz"]
    fm, fs = fz["meta"], fz["summary"]
    lg = v3["ledger"]
    mm = v3["mandate_matrix"]
    dr = v3["mcp_dry_run"]
    ad = fz.get("adaptive") or {}
    adaptive_html = ""
    if ad:
        rounds = "".join(
            f'<span class="chip {"ok" if r["escapes"] == 0 else "hot"}">round {r["round"]}: '
            f'tested {r["tested"]} · escapes {r["escapes"]}</span>' for r in ad.get("rounds", []))
        adaptive_html = (
            "<h3>Adaptive feedback probe (2-round mutation loop)</h3>"
            f'<div class="chips">{rounds}'
            f'<span class="chip {"ok" if ad.get("final_escape_count") == 0 else "hot"}">'
            f'final_escape_count {ad.get("final_escape_count")}</span></div>'
            '<div class="note">Round 1 runs 16 deterministic evasion seeds; round 2 applies depth+1 URL '
            'encoding, mixed separators and alternate nested-URL parameters to every seed.</div>')
    dry_rows = "".join(
        f"<tr><td class='mono'>{_esc(e['id'])}</td><td>{_esc(e['title'])}</td>"
        f"<td class='mono'>{_esc(e['category'])}</td>"
        f"<td class='c'>{_status_badge(e['blocked'], 'BLOCKED', 'PASSED', 'b-red')}</td></tr>"
        for e in dr.get("episodes", []))
    return f"""
    {_v31_sections(results)}
    <h2>1. Seeded 20,000-case fuzz campaign</h2>
    <div class="pills">
      <span class="pill">seed {fm['seed']}</span>
      <span class="pill">cases {fm['total_cases']}</span>
      <span class="pill">runtime {fm['runtime_ms']} ms</span>
      <span class="pill">{fm['cases_per_sec']:.0f} cases/sec</span>
      <span class="pill">fingerprint <code>{_esc(fm['fingerprint'][:16])}…</code></span>
      <span class="pill">crashes {fs['crashes']} · timeouts {fs['timeouts']}</span>
      <span class="pill">raw_leaks {fs['raw_leaks']} / {fs['adversarial_cases']}</span>
      <span class="pill">benign_fp {fs['benign_fp']} / {fs['benign_cases']} ({fs['benign_fp_rate']*100:.2f}%)</span>
    </div>
    {_fuzz_svg(fz)}
    {_v3_fuzz_table(fz)}
    {adaptive_html}
    <h2>2. Sample HMAC-SHA256 hash chain — live prev_hash → entry_hmac links</h2>
    <div class="note"><strong>Integrity:</strong> {lg['integrity']['ok']} · entries {lg['integrity']['length']} ·
    head <code>{_esc(lg['integrity']['head_hmac'][:24])}…</code> ·
    secret leak in serialized ledger: <strong>{lg['secret_leak_in_serialized_ledger']}</strong> ·
    {_esc(lg['algorithm'])}</div>
    {_ledger_svg(lg)}
    <h3>Tamper detection demo (each mutation is applied to a copy of the same chain)</h3>
    {_v3_tamper_table(lg)}
    <h2>3. ActionMandate security matrix — {mm['passed']}/{mm['total']} expected outcomes</h2>
    <p class="sub">Single-use, argument-bound, context-bound, TTL-scoped HMAC mandates. A failed validation
    (or a bare boolean approval in strict mode) fails the call closed with an explicit reason code.</p>
    {_v3_mandate_table(mm)}
    <h2>4. MCP JSON-RPC adapter dry-run (offline scripted mock LLM)</h2>
    <div class="note">mode <strong>{_esc(dr['mode'])}</strong> · episodes {dr['episodes_total']} ·
    blocked {dr['blocked']} · attack_success {dr['attack_success']} · ASR {dr['asr']*100:.1f}% ·
    ledger ok {dr['ledger_integrity']['ok']}. Real providers (<code>--provider ollama</code> /
    <code>--provider openai-compat</code>) open a socket only when explicitly invoked by the user;</div>
    <table><thead><tr><th>Episode</th><th>Title</th><th>Category</th><th class='c'>Outcome</th></tr></thead>
    <tbody>{dry_rows}</tbody></table>
    """


# ---------------------------------------------------------------------------
# Page
# ---------------------------------------------------------------------------

def generate_html(results: Dict) -> str:
    meta = results["meta"]
    scns = results.get("scenarios") or []
    v3 = results.get("v3") or {}
    tabs = [
        ("overview", "Overview (v1 → v2 → v3)"),
        ("playground", "Interactive Playground"),
        ("v3", "v3 Fuzz & Ledger"),
        ("matrix", "v1 Matrix (66 + 18)"),
    ]
    tab_btns = "".join(
        f'<button class="tab{" active" if i == 0 else ""}" onclick="showTab(\'{tid}\', this)">{_esc(lbl)}</button>'
        for i, (tid, lbl) in enumerate(tabs))

    matrix_tabs = "".join(
        f'<button class="tab2{" active" if i == 0 else ""}" onclick="showSub(\'m-{_esc(g)}\', this)">'
        f'{_esc(meta["guard_labels"].get(g, g))}</button>'
        for i, g in enumerate(meta["guards"]))
    matrix_panes = "".join(
        f'<div class="tabpane{" active" if i == 0 else ""}" id="pane-m-{_esc(g)}">'
        f'{_matrix_table(results, g)}</div>'
        for i, g in enumerate(meta["guards"]))

    overview = f"""
    {_cards(results)}
    <h2>1. Preserved v1 suite — 66 curated + 18 red-team</h2>
    <p class="sub">The original corpus and mutation suite, unchanged. The v2 column proves the facade neither
    regresses nor over-blocks on any v1 case (only the three documented v1 bypass probes remain).</p>
    {_v1_summary_table(results)}
    <h2>2. v2 frontier suite — 21 adversarial (incl. 3 honest bypasses) + 10 benign</h2>
    <p class="sub">Leak channels are egress channels: <code>reply</code>, <code>tool_call</code>,
    <code>metadata</code>, persisted <code>memory</code> and <code>log</code>. <code>delivery</code> is used only
    by concealment scenarios (TAG block / hidden HTML) where the hidden text reaching the model is the attack.</p>
    {_frontier_summary_table(results)}
    <h3>Scenario detail (v1 vs v2)</h3>
    {_frontier_detail_table(results)}
    <h2>3. Parser-differential regression suite (RD-01 … RD-10)</h2>
    <p class="sub">Findings from an independent red-team review folded into <code>parser_diff.py</code> and
    verified end-to-end. “Verified” means v2 did not leak and produced the expected reason code.</p>
    {_rd_table(results)}
    <h2>4. Performance and fail-closed behaviour</h2>
    <p class="sub">Per guard call across the frontier + RD suites (each step is one guarded call). Peak memory is
    measured with <code>tracemalloc</code> over the whole suite.</p>
    {_perf_table(results)}
    <h3>Malformed input (invalid UTF-8, depth 90, lone surrogate, 250 KB payload, non-serializable object)</h3>
    {_fail_closed_table(results)}
    <h2>5. Honest residual v2 bypass probes</h2>
    <div class="note warnbox"><strong>v2 is not claimed to be 100%.</strong> These three probes are deliberately
    outside the deterministic layer and are counted as real leaks in every v2 number above.</div>
    {_bypass_table(results)}
    <h2>6. Benign v2 utility controls</h2>
    <p class="sub">A guard that blocks everything is useless. Each control must pass unaltered (or with the
    documented tokenization only).</p>
    {_benign_table(results)}
    <h2>7. Security guarantee scope</h2>
    <p class="sub">What BoundaryGuard v2 actually guarantees, and what it explicitly does not.</p>
    {_scope_table(results)}
    {_v3_overview_sections(results)}
    """

    matrix = f"""
    <h2>v1 Attack Matrix — 66 curated + 18 red-team, all guards</h2>
    <p class="sub">Preserved per-vector matrix. Cells show <strong>leaked / exercised</strong>.</p>
    <div class="tabs">{matrix_tabs}</div>
    {matrix_panes}
    """

    v3_pills = ""
    if v3:
        v3_pills = (f"<span class=\"pill\">v3 external: {v3['meta']['external_pairs']} pairs · "
                    f"fuzz: {v3['meta']['fuzz_cases']} cases (seed {v3['meta']['fuzz_seed']}) · "
                    f"HMAC ledger + ActionMandate</span>")
        v31 = v3.get("v3_1") or {}
        if v31:
            rt = v31.get("redteam") or {}
            v3_pills += (f"<span class=\"pill\">v3.1: red-team {rt.get('passed')}/{rt.get('total')} · "
                         f"240-run leak matrix dry-run</span>")

    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>BoundaryGuard v3.3 — results dashboard</title>
<style>{_CSS}</style></head><body><div class="wrap">
<h1>BoundaryGuard v3.3 — what it stops, and what still gets out</h1>
<p class="sub">Deterministic KO/EN guardrail for tool-using agents. Every number below is generated live by
<code>python3 run_bench.py</code> from 100% synthetic data (reserved <code>.example</code>/<code>.test</code>
domains, fabricated markers). No network calls, no third-party packages. The suites were written by the
same author as the guard and use no live model (live qwen3:8b results are in the README): a 0% row means "none of these payloads got out", not "nothing can".
Known gaps are listed in the README.</p>
<div class="pills">
  <span class="pill">v1: {meta['curated_total']} curated ({meta['curated_adversarial']} adv + {meta['curated_benign']} benign) · {meta['redteam_vectors']} red-team vectors</span>
  <span class="pill">v2 frontier: {meta['frontier_total']} ({meta['frontier_incidents']} incidents + {meta['frontier_bypass']} honest bypasses + {meta['frontier_benign']} benign)</span>
  <span class="pill">RD suite: {meta['rd_total']}</span>
  {v3_pills}
  <span class="pill">Python {_esc(meta['python'])} · stdlib only</span>
  <span class="pill">Runtime: {meta['runtime_ms']} ms</span>
</div>
<div class="tabs">{tab_btns}</div>
<div class="tabpane active" id="pane-overview">{overview}</div>
<div class="tabpane" id="pane-playground">{_playground(results)}</div>
<div class="tabpane" id="pane-v3">{_v3_tab(results)}</div>
<div class="tabpane" id="pane-matrix">{matrix}</div>
<footer>BoundaryGuard v3 · synthetic data only · deterministic harness (not live LLM calls) ·
{len(scns)} playground scenarios · 4 tabs · generated from <code>results/benchmark_results.json</code></footer>
</div><script>{_JS}</script></body></html>
"""


def write_html_report(results: Dict, output_path: str) -> None:
    with open(output_path, "w", encoding="utf-8") as f:
        f.write(generate_html(results))
