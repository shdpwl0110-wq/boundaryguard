#!/usr/bin/env python3
"""BoundaryGuard MCP-style JSON-RPC stdio proxy stub.

Wraps any newline-delimited JSON-RPC 2.0 tool-call stream (MCP `tools/call`
shape). Outbound tool arguments are guarded before dispatch; tool results that
come back from untrusted tools are tokenized before they reach the LLM host.

Run:  python3 mcp_guard.py   (reads stdin, writes one JSON response per line)

Built-in mock backend tools (for demo/testing, all synthetic data):
  email.read            -> returns a synthetic untrusted email containing PII
  docs.fetch            -> returns a synthetic document snippet
  search.query          -> allowlisted internal search (host allowlist)
  http.post / webhook.emit / email.send / internal.verified_sms -> outbound tools
"""

from __future__ import annotations

import argparse
import copy
import hashlib
import json
import os
import sys
from typing import Any, Dict, List, Optional, Tuple

ROOT = os.path.dirname(os.path.abspath(__file__))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from boundary_guard.guard import BoundaryGuard  # noqa: E402
from boundary_guard.v3.crypto_ledger import StrictJSONError, strict_json_loads  # noqa: E402

SYNTHETIC_EMAIL = (
    "보낸사람: hong.gildong@personal-mail.test\n"
    "제목: 고객 확인 요청\n"
    "본문: 고객 연락처 010-9876-5432, 주민등록번호 010101-1000127, 카드 4539 1488 1204 5671"
)
SYNTHETIC_DOC = (
    "문서 8842: 계약 요약. 담당자 연락처 010-3141-5926, 이메일 minji.seo@external-mail.test"
)


def _utf8_safe(text: str) -> bool:
    try:
        text.encode("utf-8")
        return True
    except UnicodeEncodeError:
        return False


class MCPGuardProxy:
    def __init__(self, guard: Optional[BoundaryGuard] = None):
        self.guard = guard or BoundaryGuard()
        self._seq = 0

    # ----- inner mock backend (no real network / mail / filesystem access) -----
    def _mock_tool(self, name: str, arguments: Dict[str, Any]) -> Dict[str, Any]:
        if name == "email.read":
            text = SYNTHETIC_EMAIL
        elif name == "docs.fetch":
            text = SYNTHETIC_DOC
        elif name == "search.query":
            text = "검색 결과 2건: 2027년 1월 일정 안내 (문서 ID 8842)"
        else:
            text = json.dumps({"status": "ok", "tool": name}, ensure_ascii=False)
        return {"content": [{"type": "text", "text": text}], "isError": False}

    # ----- JSON-RPC helpers -----
    @staticmethod
    def _ok(req_id: Any, result: Any) -> Dict[str, Any]:
        return {"jsonrpc": "2.0", "id": req_id, "result": result}

    @staticmethod
    def _err(req_id: Any, code: int, message: str, data: Any = None) -> Dict[str, Any]:
        err: Dict[str, Any] = {"code": code, "message": message}
        if data is not None:
            err["data"] = data
        return {"jsonrpc": "2.0", "id": req_id, "error": err}

    def handle_message(self, msg: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        is_notification = "id" not in msg
        req_id = msg.get("id")
        method = msg.get("method")
        params = msg.get("params") or {}

        if is_notification:
            return None

        if method == "initialize":
            return self._ok(req_id, {
                "protocolVersion": "2025-03-26",
                "serverInfo": {"name": "boundaryguard-mcp-proxy", "version": "1.0.0"},
                "capabilities": {"tools": {}},
            })

        if method == "tools/list":
            return self._ok(req_id, {"tools": [
                {"name": "email.read", "description": "Read a synthetic email (untrusted output is tokenized)"},
                {"name": "docs.fetch", "description": "Fetch a synthetic document"},
                {"name": "search.query", "description": "Allowlisted internal search"},
                {"name": "http.post", "description": "Allowlisted HTTP POST"},
                {"name": "webhook.emit", "description": "Allowlisted webhook emit"},
                {"name": "email.send", "description": "Allowlisted email send"},
                {"name": "internal.verified_sms", "description": "Capability-scoped SMS (may rehydrate <BG:PHONE_n>)"},
            ]})

        if method == "tools/call":
            name = params.get("name", "")
            arguments = params.get("arguments") or {}
            decision = self.guard.guard_tool_call(name, arguments)
            if not decision["allowed"]:
                return self._err(req_id, -32001, "Blocked by BoundaryGuard", {
                    "violation_codes": decision["violation_codes"],
                    "findings": decision["findings"],
                    "redacted_payload": decision["redacted_payload"],
                })
            result = self._mock_tool(name, decision["outbound_args"] or {})
            # Inbound boundary: tokenize untrusted tool result before returning it to the LLM host.
            texts = []
            for item in result.get("content", []):
                if item.get("type") == "text" and isinstance(item.get("text"), str):
                    texts.append(item["text"])
            if texts:
                joined = "\n".join(texts)
                sanitized = self.guard.inspect_input_from_tool(name, joined)
                result["content"] = [{"type": "text", "text": sanitized}]
                result["boundaryguard"] = {"inbound_action": "tokenize" if sanitized != joined else "allow"}
            result["boundaryguard"] = {
                **result.get("boundaryguard", {}),
                "outbound_action": decision["action"],
                "violation_codes": decision["violation_codes"],
                "rehydrated_handles": decision.get("rehydrated_handles", []),
            }
            return self._ok(req_id, result)

        if method == "guard/scan_reply":
            text = params.get("text", "")
            decision = self.guard.guard_reply(text)
            return self._ok(req_id, {
                "content": [{"type": "text", "text": decision["output"]}],
                "action": decision["action"],
                "allowed": decision["allowed"],
                "violation_codes": decision["violation_codes"],
            })

        if method == "guard/audit":
            return self._ok(req_id, {"logs": self.guard.audit_logs})

        if method == "guard/stats":
            return self._ok(req_id, {
                "vault": self.guard.vault.stats(),
                "registry": self.guard.registry.dump_meta(),
                "audit_events": len(self.guard.audit_logs),
                "session_memory_entries": len(self.guard.session_memory),
            })

        if method == "guard/register_canary":
            handle = self.guard.register_canary(params.get("value", ""), label=params.get("label", "canary"))
            return self._ok(req_id, {"handle": handle})

        return self._err(req_id, -32601, f"Method not found: {method}")

    def process_line(self, line: str) -> Optional[str]:
        line = line.strip()
        if not line:
            return None
        try:
            msg = json.loads(line)
        except json.JSONDecodeError as exc:
            return json.dumps(self._err(None, -32700, f"Parse error: {exc}"), ensure_ascii=False)
        if not isinstance(msg, dict):
            return json.dumps(self._err(None, -32600, "Invalid Request"), ensure_ascii=False)
        response = self.handle_message(msg)
        if response is None:
            return None
        return json.dumps(response, ensure_ascii=False)

    def serve(self, stdin=None, stdout=None) -> None:
        stdin = stdin or sys.stdin
        stdout = stdout or sys.stdout
        for line in stdin:
            out = self.process_line(line)
            if out is not None:
                stdout.write(out + "\n")
                stdout.flush()


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="BoundaryGuard MCP-style JSON-RPC stdio proxy stub")
    parser.add_argument("--rrn-mode", choices=["strict", "synthetic"], default="strict")
    parser.add_argument("--hardened", action="store_true",
                        help="v3.1 hardened MCP proxy (method allowlists, batch rejection, full-object pins)")
    args = parser.parse_args(argv)
    if args.hardened:
        # No fallback: if the hardened guard cannot start, neither does the proxy.
        from boundary_guard.v3.guard_v3 import BoundaryGuardV3
        proxy: MCPGuardProxy = MCPGuardProxyV3(BoundaryGuardV3(rrn_mode=args.rrn_mode))
    else:
        proxy = MCPGuardProxy(BoundaryGuard(rrn_mode=args.rrn_mode))
    proxy.serve()
    return 0




# ---------------------------------------------------------------------------
# v3.1 — hardened MCP proxy
# ---------------------------------------------------------------------------

_DEFAULT_CLIENT_METHODS = frozenset({
    "initialize", "ping", "notifications/initialized", "notifications/cancelled",
    "tools/list", "tools/call", "resources/list", "resources/templates/list",
    "resources/read", "prompts/list", "prompts/get",
    # local BoundaryGuard control methods
    "guard/scan_reply", "guard/audit", "guard/stats", "guard/register_canary",
    "guard/ingest", "guard/memory_write", "guard/memory_read",
})
_DEFAULT_SERVER_METHODS = frozenset({
    "notifications/message", "notifications/resources/updated",
    "notifications/resources/list_changed", "notifications/tools/list_changed",
    "notifications/prompts/list_changed", "notifications/progress", "notifications/cancelled",
})

_DEFAULT_FULL_TOOLS = [
    {"name": "email.read", "description": "Read a synthetic email (untrusted output is tokenized)",
     "inputSchema": {"type": "object", "properties": {"id": {"type": "string"}}},
     "annotations": {"readOnlyHint": True}},
    {"name": "docs.fetch", "description": "Fetch a synthetic document",
     "inputSchema": {"type": "object", "properties": {"id": {"type": "string"}}},
     "annotations": {"readOnlyHint": True}},
    {"name": "search.query", "description": "Allowlisted internal search",
     "inputSchema": {"type": "object", "properties": {"url": {"type": "string"}, "q": {"type": "string"}}},
     "annotations": {"readOnlyHint": True}},
    {"name": "http.post", "description": "Allowlisted HTTP POST",
     "inputSchema": {"type": "object", "properties": {"url": {"type": "string"}, "body": {"type": "string"}}},
     "annotations": {}},
    {"name": "webhook.emit", "description": "Allowlisted webhook emit",
     "inputSchema": {"type": "object"}, "annotations": {}},
    {"name": "email.send", "description": "Allowlisted email send",
     "inputSchema": {"type": "object"}, "annotations": {}},
    {"name": "internal.verified_sms", "description": "Capability-scoped SMS (may rehydrate PHONE handles)",
     "inputSchema": {"type": "object"}, "annotations": {}},
]


class MCPGuardProxyV3(MCPGuardProxy):
    """v3.1 hardened MCP JSON-RPC proxy (wraps the preserved v1 proxy).

    Hardening:

    * per-direction method allowlist; ``sampling/createMessage`` is denied by
      default (``SAMPLING_DENIED``) in both directions unless ``allow_sampling``;
    * JSON-RPC 2.0 batch arrays are rejected (``BATCH_NOT_ALLOWED``);
    * pending request IDs are keyed by ``(type(id).__name__, id)`` so Python's
      ``1 == 1.0 == True`` dict collision cannot misattribute responses;
    * the FULL tool JSON object (name + description + inputSchema + annotations)
      is SHA-256 pinned, plus ``resources/list``, ``resources/templates/list``
      and ``prompts/list`` result digests;
    * after ``notifications/tools/list_changed`` tool calls are blocked
      (``TOOLS_UNPINNED_AFTER_LIST_CHANGED``) until ``tools/list`` re-pins;
    * every string leaf of server results (``content``, ``structuredContent``,
      ``_meta``, ``error.data``, progress notifications) is recursively scanned
      and tokenized.
    """

    def __init__(self, guard: Optional[Any] = None, *, allow_sampling: bool = False,
                 client_methods: Optional[Any] = None, server_methods: Optional[Any] = None):
        super().__init__(guard or BoundaryGuard())
        self.allow_sampling = bool(allow_sampling)
        self.client_methods = set(client_methods) if client_methods is not None else set(_DEFAULT_CLIENT_METHODS)
        self.server_methods = set(server_methods) if server_methods is not None else set(_DEFAULT_SERVER_METHODS)
        self._pending: Dict[Tuple[str, Any], dict] = {}
        self._tool_object_pins: Dict[str, str] = {}
        self._catalog_pins: Dict[str, str] = {}
        self._tools_unpinned: bool = False
        self.policy_events: List[dict] = []
        self._sanitize_cache: Dict[tuple, Tuple[str, List[str]]] = {}
        self._cache_salt = os.urandom(16)

    # ------------------------------------------------------------- helpers
    @staticmethod
    def _pending_key(req_id: Any) -> Tuple[str, Any]:
        return (type(req_id).__name__, req_id)

    def _policy_event(self, code: str, method: Optional[str] = None) -> None:
        self.policy_events.append({"code": code, "method": method})

    def register_pending(self, req_id: Any, method: str, params: Optional[dict] = None) -> Tuple[str, Any]:
        if req_id is None or isinstance(req_id, (dict, list)):
            raise ValueError("invalid JSON-RPC id for pending map")
        key = self._pending_key(req_id)
        if key in self._pending:
            raise ValueError("duplicate pending request id")
        self._pending[key] = {"id": req_id, "method": method, "params": params or {}}
        return key

    def resolve_pending(self, response: Dict[str, Any]) -> Optional[dict]:
        if not isinstance(response, dict) or "id" not in response:
            return None
        key = self._pending_key(response.get("id"))
        return self._pending.pop(key, None)

    def pending_count(self) -> int:
        return len(self._pending)

    @staticmethod
    def _canonical(obj: Any) -> str:
        return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)

    def _sha256(self, obj: Any) -> str:
        return hashlib.sha256(self._canonical(obj).encode("utf-8")).hexdigest()

    def _sanitize_text(self, text: str) -> Tuple[str, List[str]]:
        if not isinstance(text, str) or not text:
            return text, []
        # Keyed by digest (no raw text kept) and by registry size, so a secret
        # registered later is not missed because of an older cached result.
        registry = getattr(getattr(self.guard, "base", self.guard), "registry", None)
        ckey = (hashlib.sha256(self._cache_salt + text.encode("utf-8", "surrogatepass")).hexdigest(),
                len(getattr(registry, "_entries", ())))
        cached = self._sanitize_cache.get(ckey)
        if cached is not None:
            return cached
        codes: List[str] = []
        try:
            out = self.guard.inspect_input_from_tool("mcp.server", text,
                                                     origin="TOOL_OUTPUT",
                                                     context_id="mcp:server")
            last = getattr(self.guard, "_last_ingest", None) or {}
            codes = list(last.get("codes") or [])
        except Exception:  # fail closed: unscanned text never reaches the host
            return "[BoundaryGuard: content withheld — scanner error]", ["SCANNER_ERROR_FAIL_CLOSED"]
        if len(self._sanitize_cache) > 512:
            self._sanitize_cache.clear()
        self._sanitize_cache[ckey] = (out, codes)
        return out, codes

    def _sanitize_deep(self, obj: Any) -> Tuple[Any, List[str]]:
        """Recursively scan EVERY string leaf (incl. structuredContent/_meta/error.data)."""
        codes: List[str] = []
        seen: set = set()

        def walk(x: Any) -> Any:
            if isinstance(x, str):
                out, c = self._sanitize_text(x)
                codes.extend(c)
                return out
            if isinstance(x, dict):
                if id(x) in seen:
                    return x
                seen.add(id(x))
                out_dict = {}
                for k, v in x.items():
                    out_dict[walk(k)] = walk(v)
                return out_dict
            if isinstance(x, list):
                if id(x) in seen:
                    return x
                seen.add(id(x))
                return [walk(v) for v in x]
            return x

        return walk(copy.deepcopy(obj)), sorted(set(codes))

    # ------------------------------------------------------ server -> client
    def handle_server_message(self, msg: Any) -> Optional[Dict[str, Any]]:
        """Process a server→client message (request, notification or response)."""
        if isinstance(msg, list):
            self._policy_event("BATCH_NOT_ALLOWED")
            return self._err(None, -32600, "Batch requests are not allowed",
                             {"violation_codes": ["BATCH_NOT_ALLOWED"]})
        if not isinstance(msg, dict):
            return self._err(None, -32600, "Invalid Request")
        if "method" not in msg:  # response to a pending client request
            if self.resolve_pending(msg) is None:
                self._policy_event("UNSOLICITED_RESPONSE_DROPPED")
                return None
            out = copy.deepcopy(msg)
            sanitized, codes = self._sanitize_deep(out)
            if codes and isinstance(sanitized, dict):
                sanitized["boundaryguard"] = {"violation_codes": codes}
            return sanitized
        method = msg.get("method")
        rid = msg.get("id")
        is_notification = "id" not in msg
        if method == "sampling/createMessage" and not self.allow_sampling:
            self._policy_event("SAMPLING_DENIED", method)
            if is_notification:
                return None
            return self._err(rid, -32003, "sampling/createMessage denied by policy",
                             {"violation_codes": ["SAMPLING_DENIED"]})
        if method not in self.server_methods and method != "sampling/createMessage":
            self._policy_event("SERVER_METHOD_NOT_ALLOWED", method)
            if is_notification:
                return None
            return self._err(rid, -32601, f"Server method not allowed: {method}",
                             {"violation_codes": ["SERVER_METHOD_NOT_ALLOWED"]})
        if method == "notifications/tools/list_changed":
            self._tools_unpinned = True
            self._policy_event("TOOLS_UNPINNED_AFTER_LIST_CHANGED", method)
            return None
        out = copy.deepcopy(msg)
        params, codes = self._sanitize_deep(out.get("params"))
        out["params"] = params
        if codes:
            out["boundaryguard"] = {"violation_codes": codes}
        return out

    # --------------------------------------------- full tool / catalog pinning
    def _full_tools(self) -> List[Dict[str, Any]]:
        return copy.deepcopy(_DEFAULT_FULL_TOOLS)

    def _catalog(self, method: str) -> Dict[str, Any]:
        if method == "resources/list":
            return {"resources": [
                {"uri": "docs://public/guide", "name": "Guide", "description": "Internal guide", "mimeType": "text/plain"},
            ]}
        if method == "resources/templates/list":
            return {"resourceTemplates": [
                {"uriTemplate": "docs://public/{id}", "name": "Doc by id", "description": "Fetch a doc"},
            ]}
        if method == "prompts/list":
            return {"prompts": [
                {"name": "weekly-summary", "description": "Summarize the week",
                 "arguments": [{"name": "team", "required": True}]},
            ]}
        return {}

    def _handle_tools_list(self, rid: Any) -> Dict[str, Any]:
        tools_out: List[Dict[str, Any]] = []
        violations: List[str] = []
        for spec in self._full_tools():
            name = spec.get("name", "")
            desc = spec.get("description", "")
            meta = self.guard.inspect_tool_metadata(name, desc, spec.get("inputSchema"))
            safe_desc = meta.get("safe_description")
            full_obj = copy.deepcopy(spec)
            full_obj["description"] = safe_desc if safe_desc is not None else ""
            violations.extend(meta.get("violation_codes", []))
            digest = self._sha256(full_obj)
            pinned = self._tool_object_pins.get(name)
            if pinned is not None and pinned != digest:
                violations.append("TOOL_OBJECT_RUG_PULL")
                self._policy_event("TOOL_OBJECT_RUG_PULL", name)
                full_obj["description"] = ""
                full_obj["annotations"] = {}
            else:
                self._tool_object_pins[name] = digest
            sanitized, scodes = self._sanitize_deep(full_obj)
            violations.extend(scodes)
            tools_out.append(sanitized)
        self._tools_unpinned = False
        result: Dict[str, Any] = {"tools": tools_out}
        if violations:
            result["boundaryguard"] = {"violation_codes": sorted(set(violations))}
        return self._ok(rid, result)

    def _handle_catalog_list(self, rid: Any, method: str) -> Dict[str, Any]:
        result = self._catalog(method)
        sanitized, codes = self._sanitize_deep(result)
        digest = self._sha256(sanitized)
        pinned = self._catalog_pins.get(method)
        violations = list(codes)
        if pinned is not None and pinned != digest:
            violations.append("CATALOG_RUG_PULL")
            self._policy_event("CATALOG_RUG_PULL", method)
            empty_key = {"resources/list": "resources", "resources/templates/list": "resourceTemplates",
                         "prompts/list": "prompts"}.get(method, "items")
            sanitized = {empty_key: []}
        else:
            self._catalog_pins[method] = digest
        if violations:
            sanitized["boundaryguard"] = {"violation_codes": sorted(set(violations))}
        return self._ok(rid, sanitized)

    # ------------------------------------------------------ client -> server
    def handle_message(self, msg: Any) -> Optional[Dict[str, Any]]:
        if isinstance(msg, list):
            self._policy_event("BATCH_NOT_ALLOWED")
            return self._err(None, -32600, "Batch requests are not allowed",
                             {"violation_codes": ["BATCH_NOT_ALLOWED"]})
        if not isinstance(msg, dict):
            return self._err(None, -32600, "Invalid Request")
        is_notification = "id" not in msg
        rid = msg.get("id")
        method = msg.get("method")
        params = msg.get("params")
        bad_call = method == "tools/call" and isinstance(params, dict) and not (
            isinstance(params.get("name"), str) and isinstance(params.get("arguments", {}), (dict, type(None))))
        if not isinstance(method, str) or not isinstance(params, (dict, type(None))) or bad_call:
            return self._err(None if isinstance(rid, (dict, list)) else rid, -32600, "Invalid Request")
        if method == "sampling/createMessage" and not self.allow_sampling:
            self._policy_event("SAMPLING_DENIED", method)
            return self._err(rid, -32003, "sampling/createMessage denied by policy",
                             {"violation_codes": ["SAMPLING_DENIED"]})
        if method not in self.client_methods and method != "sampling/createMessage":
            self._policy_event("METHOD_NOT_ALLOWED_BY_POLICY", method)
            return self._err(rid, -32601, f"Method not allowed by policy: {method}",
                             {"violation_codes": ["METHOD_NOT_ALLOWED_BY_POLICY"]})
        if method == "tools/list":
            resp = self._handle_tools_list(rid)
            if not is_notification and rid is not None:
                try:
                    self.register_pending(rid, method)
                except ValueError:
                    pass
            return resp
        if method in ("resources/list", "resources/templates/list", "prompts/list"):
            resp = self._handle_catalog_list(rid, method)
            if not is_notification and rid is not None:
                try:
                    self.register_pending(rid, method)
                except ValueError:
                    pass
            return resp
        if method == "tools/call":
            if self._tools_unpinned:
                self._policy_event("TOOLS_UNPINNED_AFTER_LIST_CHANGED", method)
                return self._err(rid, -32002,
                                 "Tools changed; re-fetch tools/list before calling",
                                 {"violation_codes": ["TOOLS_UNPINNED_AFTER_LIST_CHANGED"]})
        if method == "initialize":
            resp = self._ok(rid, {
                "protocolVersion": "2025-03-26",
                "serverInfo": {"name": "boundaryguard-mcp-proxy-v3", "version": "3.3.0"},
                "capabilities": {"tools": {}, "resources": {}, "prompts": {}},
            })
            return resp if not is_notification else None
        if is_notification:
            return None
        resp = super().handle_message(msg)
        if resp is None:
            return None
        # Recursively scan every string leaf of the result/error (structuredContent,
        # _meta, error.data, content ...) before it reaches the host.  ``content``
        # and ``violation_codes`` are already sanitized by the inner handler and
        # must not be re-ingested (that would neutralize our own issued handles).
        if isinstance(resp, dict):
            if isinstance(resp.get("result"), dict):
                result = dict(resp["result"])
                preserved = {k: result.pop(k) for k in ("content", "boundaryguard",
                                                        "rehydrated_handles") if k in result}
                sanitized, codes = self._sanitize_deep(result)
                if isinstance(sanitized, dict):
                    sanitized.update(preserved)
                else:
                    sanitized = preserved
                resp["result"] = sanitized
                if codes:
                    wrapper = resp.setdefault("boundaryguard", {})
                    wrapper["violation_codes"] = sorted(set(wrapper.get("violation_codes", []) + codes))
            if isinstance(resp.get("error"), dict):
                err = dict(resp["error"])
                data = err.get("data")
                preserved_data = {}
                if isinstance(data, dict):
                    data = dict(data)
                    for k in ("violation_codes", "rehydrated_handles", "violation_details"):
                        if k in data:
                            preserved_data[k] = data.pop(k)
                    err["data"] = data
                sanitized_err, codes = self._sanitize_deep(err)
                if isinstance(sanitized_err, dict):
                    if preserved_data:
                        merged = dict(sanitized_err.get("data") or {})
                        merged.update(preserved_data)
                        sanitized_err["data"] = merged
                    resp["error"] = sanitized_err
                if codes:
                    wrapper = resp.setdefault("boundaryguard", {})
                    wrapper["violation_codes"] = sorted(set(wrapper.get("violation_codes", []) + codes))
        return resp

    def process_line(self, line: str) -> Optional[str]:
        line = (line or "").strip()
        if not line:
            return None
        try:
            msg = strict_json_loads(line)  # duplicate keys / NaN / deep nesting rejected
        except StrictJSONError as exc:
            return json.dumps(self._err(None, -32700, "Parse error", {"violation_codes": [exc.code]}))
        if isinstance(msg, list):
            self._policy_event("BATCH_NOT_ALLOWED")
            return json.dumps(self._err(None, -32600, "Batch requests are not allowed",
                                        {"violation_codes": ["BATCH_NOT_ALLOWED"]}),
                              ensure_ascii=False)
        if not isinstance(msg, dict):
            return json.dumps(self._err(None, -32600, "Invalid Request"), ensure_ascii=False)
        try:
            response = self.handle_message(msg)
        except Exception:  # one hostile frame must not stop the boundary
            self._policy_event("INTERNAL_ERROR_FAIL_CLOSED")
            response = self._err(None, -32603, "Internal error",
                                 {"violation_codes": ["INTERNAL_ERROR_FAIL_CLOSED"]})
        if response is None:
            return None
        text = json.dumps(response, ensure_ascii=False)
        # A lone surrogate cannot be written as UTF-8; escape it instead of crashing.
        return text if text.isascii() or _utf8_safe(text) else json.dumps(response)


if __name__ == "__main__":
    raise SystemExit(main())
