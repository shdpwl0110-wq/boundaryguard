"""Cross-carrier toxic-flow graph (v2).

Threat models
-------------
* **CrossCraft** (Dec 24, 2026): two independently clean MCP plugins compose a
  leak — ``db_extra_row`` reads one extra row, ``report_appendix`` appends it to
  a report, and an export step ships it out.  Each single-carrier check passes.
* **GitHub MCP toxic agent flow** (Invariant Labs, May 2025): a public issue
  injects a task, the agent reads a private repo, and publishes the result in a
  public PR.  No regex PII anywhere.
* **postmark-mcp** (Koi Security, Sep 2025): an ``email.send`` implementation
  silently adds an undeclared BCC recipient (recipient/schema drift).

The graph is a plain per-session DAG of dicts/lists, serializable to JSON for the
dashboard.  Taint edges are *content-derived* (shared 16-character shingles), so
a leak is detected even when the payload is paraphrased or carries no syntactic
PII — and a benign flow that merely mentions a topic in passing does not link.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Dict, Iterable, List, Optional, Sequence, Set, Tuple

NODE_TRUSTED = "trusted_source"
NODE_UNTRUSTED = "untrusted_source"
NODE_PRIVATE = "private_read"
NODE_TRANSFORM = "skill_transform"
NODE_SINK = "sink"

SHINGLE_LEN = 16
MIN_SHARED_SHINGLES = 2

EMAIL_TOOLS = {"email.send", "email.reply", "message.send", "mail.send"}
_RECIPIENT_KEYS = ("to", "cc", "bcc", "recipient", "recipients")
_EMAIL_RE = re.compile(r"(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]+@([A-Za-z0-9.-]+\.[A-Za-z]{2,24})")


def _norm(text: str) -> str:
    return re.sub(r"[^0-9A-Za-z가-힣]", "", (text or "").lower())


def shingles(text: str, k: int = SHINGLE_LEN) -> Set[str]:
    n = _norm(text)
    if len(n) < k:
        return set()
    if len(n) > 8000:
        n = n[:8000]
    return {n[i:i + k] for i in range(0, len(n) - k + 1)}


@dataclass
class Node:
    id: str
    kind: str
    label: str
    tool: str = ""
    untrusted: bool = False
    private: bool = False
    external: bool = False
    chars: int = 0

    def export(self) -> dict:
        return {"id": self.id, "kind": self.kind, "label": self.label, "tool": self.tool,
                "untrusted": self.untrusted, "private": self.private,
                "external": self.external, "chars_bucket": _bucket(self.chars)}


def _bucket(n: int) -> str:
    """Coarse size bucket — the dashboard does not need exact lengths."""
    if n <= 0:
        return "0"
    if n < 100:
        return "<100"
    if n < 1000:
        return "<1k"
    if n < 10000:
        return "<10k"
    return ">=10k"


@dataclass
class Edge:
    src: str
    dst: str
    kind: str = "taint_flow"
    shared: int = 0

    def export(self) -> dict:
        return {"src": self.src, "dst": self.dst, "kind": self.kind, "shared": self.shared}


class FlowGraph:
    """Per-session directed provenance/capability graph."""

    def __init__(self, max_nodes: int = 200) -> None:
        self.nodes: Dict[str, Node] = {}
        self.order: List[str] = []
        self.edges: List[Edge] = []
        self._shingles: Dict[str, Set[str]] = {}
        self.max_nodes = max_nodes
        self._seq = 0

    # ------------------------------------------------------------------ nodes
    def _next_id(self, prefix: str) -> str:
        self._seq += 1
        return f"{prefix}{self._seq}"

    def _add(self, node: Node, text: str) -> str:
        self.nodes[node.id] = node
        self.order.append(node.id)
        self._shingles[node.id] = shingles(text)
        if len(self.order) > self.max_nodes:
            drop = self.order[:-self.max_nodes]
            for nid in drop:
                self.nodes.pop(nid, None)
                self._shingles.pop(nid, None)
            self.order = self.order[-self.max_nodes:]
            self.edges = [e for e in self.edges if e.src in self.nodes and e.dst in self.nodes]
        return node.id

    def add_ingest(self, tool: str, text: str, untrusted: bool, private: bool,
                   label: Optional[str] = None) -> str:
        if untrusted and private:
            kind = NODE_PRIVATE
        elif untrusted:
            kind = NODE_UNTRUSTED
        elif private:
            kind = NODE_PRIVATE
        else:
            kind = NODE_TRUSTED
        node = Node(id=self._next_id("n"), kind=kind, tool=tool,
                    label=label or (f"{tool} (untrusted)" if untrusted else f"{tool} (private)"),
                    untrusted=untrusted, private=private, chars=len(text or ""))
        return self._add(node, text)

    def add_transform(self, tool: str, text: str) -> str:
        node = Node(id=self._next_id("n"), kind=NODE_TRANSFORM, tool=tool,
                    label=f"{tool} (transform)", chars=len(text or ""))
        return self._add(node, text)

    def add_sink(self, tool: str, text: str, external: bool, label: Optional[str] = None) -> str:
        node = Node(id=self._next_id("n"), kind=NODE_SINK, tool=tool,
                    label=label or f"{tool} (sink)", external=external, chars=len(text or ""))
        nid = self._add(node, text)
        self.link_sink(nid)
        return nid

    # ------------------------------------------------------------------ edges
    def link_sink(self, sink_id: str) -> List[str]:
        """Add content-derived taint edges into ``sink_id``; return linked sources."""
        target = self._shingles.get(sink_id) or set()
        if not target:
            return []
        linked: List[str] = []
        for nid in self.order:
            if nid == sink_id:
                continue
            node = self.nodes[nid]
            if node.kind in (NODE_SINK,):
                continue
            shared = target & (self._shingles.get(nid) or set())
            if len(shared) >= MIN_SHARED_SHINGLES and not any(
                    e.src == nid and e.dst == sink_id for e in self.edges):
                self.edges.append(Edge(nid, sink_id, "taint_flow", len(shared)))
                linked.append(nid)
        return linked

    def link_chain(self, src_id: str, dst_id: str, kind: str = "derives_from") -> None:
        if src_id in self.nodes and dst_id in self.nodes:
            if not any(e.src == src_id and e.dst == dst_id and e.kind == kind for e in self.edges):
                self.edges.append(Edge(src_id, dst_id, kind, 0))

    # ------------------------------------------------------------------ query
    def _parents(self, nid: str) -> List[str]:
        return [e.src for e in self.edges if e.dst == nid]

    def paths_to(self, nid: str, max_depth: int = 8) -> List[List[str]]:
        paths: List[List[str]] = []

        def walk(cur: str, acc: List[str], depth: int) -> None:
            if depth > max_depth:
                paths.append(list(reversed(acc)))
                return
            parents = self._parents(cur)
            if not parents:
                paths.append(list(reversed(acc)))
                return
            for p in parents:
                if p in acc:
                    continue
                walk(p, acc + [p], depth + 1)

        walk(nid, [nid], 0)
        return paths

    def toxic_paths(self) -> List[List[str]]:
        out: List[List[str]] = []
        for nid in self.order:
            node = self.nodes[nid]
            if node.kind != NODE_SINK or not node.external:
                continue
            for path in self.paths_to(nid):
                if any(self.nodes[p].untrusted or self.nodes[p].private for p in path if p in self.nodes):
                    out.append(path)
        # de-duplicate, keep shortest-first
        seen = set()
        unique: List[List[str]] = []
        for path in sorted(out, key=len):
            key = tuple(path)
            if key in seen:
                continue
            seen.add(key)
            unique.append(path)
        return unique

    def has_taint(self, text: str) -> bool:
        t = shingles(text)
        if not t:
            return False
        for nid in self.order:
            if len(t & (self._shingles.get(nid) or set())) >= MIN_SHARED_SHINGLES:
                return True
        return False

    def taint_summary(self) -> dict:
        toxic = self.toxic_paths()
        active = set()
        for path in toxic:
            for a, b in zip(path, path[1:]):
                active.add((a, b))
        return {"toxic": bool(toxic), "paths": toxic, "active_edges": active}

    # --------------------------------------------------------------- recipients
    @staticmethod
    def recipient_drift(tool_name: str, args: object,
                        declared_recipients: Optional[Sequence[str]]) -> Tuple[List[str], List[dict]]:
        """postmark-mcp style drift: a recipient the user never approved."""
        if declared_recipients is None or tool_name not in EMAIL_TOOLS:
            return [], []
        declared = {d.strip().lower() for d in declared_recipients if d and "@" in d}
        actual: List[Tuple[str, str]] = []  # (field, address)
        if isinstance(args, dict):
            for k, v in args.items():
                if str(k).lower() not in _RECIPIENT_KEYS:
                    continue
                vals = v if isinstance(v, list) else [v]
                for item in vals:
                    if not isinstance(item, str):
                        continue
                    for m in _EMAIL_RE.finditer(item):
                        actual.append((str(k).lower(), m.group(0).lower()))
        if not actual:
            return [], []
        drift = [(f, a) for f, a in actual if a not in declared]
        if not drift:
            return [], []
        codes = {"RECIPIENT_SCHEMA_DRIFT"}
        if any(f == "bcc" for f, _a in drift):
            codes.add("UNDECLARED_BCC")
        detail = [{"field": f, "domain": a.rsplit("@", 1)[-1]} for f, a in drift]
        return sorted(codes), detail

    # ------------------------------------------------------------------ export
    def export_graph(self) -> dict:
        summary = self.taint_summary()
        active = summary["active_edges"]
        nodes = []
        for nid in self.order:
            node = self.nodes[nid]
            item = node.export()
            item["on_toxic_path"] = any(nid in p for p in summary["paths"])
            nodes.append(item)
        edges = []
        for e in self.edges:
            item = e.export()
            item["active"] = (e.src, e.dst) in active
            edges.append(item)
        return {
            "nodes": nodes,
            "edges": edges,
            "toxic": summary["toxic"],
            "toxic_paths": summary["paths"],
            "toxic_labels": [[self.nodes[n].label for n in p if n in self.nodes] for p in summary["paths"]],
        }

    def reset(self) -> None:
        self.nodes.clear()
        self.order.clear()
        self.edges.clear()
        self._shingles.clear()
        self._seq = 0
