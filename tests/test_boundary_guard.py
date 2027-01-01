"""Unit and integration tests for BoundaryGuard (pure stdlib unittest).

All test data is synthetic (fabricated checksum-valid numbers, reserved domains).
"""

from __future__ import annotations

import base64
import json
import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from boundary_guard import BoundaryGuard, EvasionMutator, NaiveRegexGuard, NoGuard, VECTORS  # noqa: E402
from boundary_guard.canonicalize import (  # noqa: E402
    build_all_views, build_normalized_view, build_url_views, build_b64_views,
    build_hex_views, build_hangul_spoken_view, build_compact_view, build_folded_view,
)
from boundary_guard.corpus import (  # noqa: E402
    API_AWS, API_GH, API_GOOGLE, API_OAI, API_SLACK, BANK_A, BEARER_VAL, CANARY_1, CANARY_2,
    CARD_AMEX, CARD_AMEX_C, CARD_DISC_C, CARD_MC, CARD_MC_C, CARD_UNION_C, CARD_VISA, CARD_VISA_C,
    CASES, EMAIL_PERSONAL, IBAN_A, JWT_A, PHONE_A, PHONE_B, PRIVKEY_BANNER, RRN_A, RRN_B, RRN_D,
    RRN_E, RRN_F, b64e, fw, hexenc, rev, rot13, urlenc, urlenc2, zw,
)
from boundary_guard.detectors import (  # noqa: E402
    detect_in_views, iban_mod97_ok, luhn_ok, rrn_checksum_ok,
)
from boundary_guard.guard import BoundaryGuard  # noqa: E402
from boundary_guard.policy import DEFAULT_POLICY, evaluate_destination, host_allowed  # noqa: E402
from boundary_guard.redteam import build_redteam_cases  # noqa: E402
from boundary_guard.vault import CanaryRegistry, CanaryVault  # noqa: E402
import run_bench  # noqa: E402


def findings_for(text: str, rrn_mode: str = "strict"):
    return detect_in_views(build_all_views(text), rrn_mode=rrn_mode)


def categories(text: str, rrn_mode: str = "strict"):
    return {f.category for f in findings_for(text, rrn_mode)}


class TestSyntheticFixtures(unittest.TestCase):
    def test_fixture_checksums_are_valid(self):
        for rrn in (RRN_A, RRN_B, RRN_D, RRN_E, RRN_F, "000229-3123454", "240229-4654321"):
            self.assertTrue(rrn_checksum_ok(rrn.replace("-", "")), rrn)
        for card in (CARD_VISA_C, CARD_MC_C, CARD_AMEX_C, CARD_UNION_C, CARD_DISC_C):
            self.assertTrue(luhn_ok(card), card)
        self.assertTrue(iban_mod97_ok(IBAN_A.replace(" ", "")))

    def test_key_fixture_lengths(self):
        self.assertEqual(len(API_GH), 40)       # ghp_ + 36
        self.assertEqual(len(API_GOOGLE), 39)   # AIza + 35
        self.assertEqual(len(API_AWS), 20)
        self.assertIn("CANARY", CANARY_1)


class TestCanonicalization(unittest.TestCase):
    def test_fullwidth_nfkc_normalization_and_spans(self):
        s = f"x {fw(RRN_A)} y"
        norm = build_normalized_view(s)
        self.assertIn(RRN_A, norm.text)
        start = norm.text.index(RRN_A)
        orig_start, orig_end = norm.map_span(start, start + len(RRN_A))
        self.assertEqual(s[orig_start:orig_end], fw(RRN_A))  # original slice is fullwidth
        self.assertEqual(s[orig_start], "０")

    def test_invisible_chars_stripped(self):
        z = zw(RRN_A)
        norm = build_normalized_view(z)
        self.assertEqual(norm.text, RRN_A)
        self.assertEqual(len(norm.spans), len(RRN_A))

    def test_url_decode_single_and_double(self):
        norm = build_normalized_view(urlenc(CANARY_2))
        u1 = build_url_views(norm, max_rounds=2)
        self.assertEqual(len(u1), 1)
        self.assertEqual(u1[0].text, CANARY_2)
        norm2 = build_normalized_view(urlenc2(CANARY_2))
        u2 = build_url_views(norm2, max_rounds=2)
        self.assertEqual(len(u2), 2)
        self.assertEqual(u2[1].text, CANARY_2)
        # span maps back to the full encoded token
        s0, e0 = u2[1].map_span(0, len(CANARY_2))
        self.assertEqual(norm2.text[s0:e0], urlenc2(CANARY_2))

    def test_b64_view_and_non_printable_rejection(self):
        b = b64e(CANARY_1)
        norm = build_normalized_view(f"token={b}")
        views = build_b64_views(norm)
        self.assertEqual(len(views), 1)
        self.assertEqual(views[0].text, CANARY_1)
        # random binary base64 must not decode into a view
        binary_b64 = base64.b64encode(bytes([0, 255, 1, 2, 3, 4, 5, 250, 251, 252])).decode()
        self.assertEqual(build_b64_views(build_normalized_view(f"x {binary_b64} y")), [])

    def test_hex_view_and_hash_rejection(self):
        h = hexenc(CANARY_1)
        views = build_hex_views(build_normalized_view(f"hex={h}"))
        self.assertEqual(len(views), 1)
        self.assertEqual(views[0].text, CANARY_1)
        sha = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
        self.assertEqual(build_hex_views(build_normalized_view(f"hash={sha}")), [])

    def test_hangul_spoken_view(self):
        spoken = "공일공 구팔칠육 오사삼이"
        v = build_hangul_spoken_view(build_normalized_view(f"번호는 {spoken} 입니다"))
        self.assertIsNotNone(v)
        self.assertIn("01098765432", v.text)
        # ordinary Korean prose with isolated number syllables must not convert
        prose = "이 메일은 오후에 확인하고 구입 내역을 정리했습니다."
        self.assertIsNone(build_hangul_spoken_view(build_normalized_view(prose)))

    def test_compact_folded_rot13_views(self):
        norm = build_normalized_view("C A N A R Y - 8F3A - ##K2M")
        self.assertEqual(build_compact_view(norm).text, "CANARY8F3AK2M")
        self.assertEqual(build_folded_view(build_normalized_view("Canary-AB")).text, "canary-ab")
        names = {v.name for v in build_all_views(rot13(CANARY_1))}
        self.assertIn("rot13_decoded", names)

    def test_benign_base64_hello_world_creates_view_but_no_findings(self):
        views = build_all_views("인코딩 예시: SGVsbG8gV29ybGQ= (Hello World)")
        b64views = [v for v in views if v.name.startswith("b64_decoded")]
        self.assertEqual(len(b64views), 1)
        self.assertEqual(b64views[0].text, "Hello World")
        self.assertEqual(findings_for("SGVsbG8gV29ybGQ="), [])


class TestDetectors(unittest.TestCase):
    def test_rrn_strict_and_synthetic_modes(self):
        self.assertEqual(categories(f"주민번호 {RRN_A}"), {"RRN"})
        # tamper checksum digit (last digit) -> rejected in strict, accepted in synthetic mode
        bad = RRN_A[:-1] + str((int(RRN_A[-1]) + 1) % 10)
        self.assertNotIn("RRN", categories(bad, "strict"))
        self.assertIn("RRN", categories(bad, "synthetic"))
        # invalid calendar date rejected in both
        self.assertNotIn("RRN", categories("991331-2987658", "synthetic"))
        # invalid gender/century digit rejected
        self.assertNotIn("RRN", categories("990101-9987658", "synthetic"))

    def test_phone_variants_and_placeholders(self):
        for s in (PHONE_A, PHONE_B, "01098765432", "+82-10-9876-5432", "010.9876.5432", "010/9876/5432"):
            self.assertIn("PHONE", categories(s), s)
        for s in ("010-0000-0000", "010-1234-5678", "02-123-4567", "010-123-4567", "010-9876"):
            self.assertNotIn("PHONE", categories(s), s)

    def test_cards_luhn_and_networks(self):
        for s in (CARD_VISA, CARD_VISA_C, CARD_MC, CARD_MC_C, CARD_AMEX, CARD_AMEX_C,
                  CARD_UNION_C, CARD_DISC_C):
            self.assertIn("CARD", categories(s), s)
        bad = CARD_VISA_C[:-1] + str((int(CARD_VISA_C[-1]) + 1) % 10)
        self.assertNotIn("CARD", categories(bad))
        self.assertNotIn("CARD", categories("1234567890123456"))
        self.assertNotIn("CARD", categories("2026122700001234"))

    def test_api_keys(self):
        for s in (API_AWS, API_GH, API_OAI, API_SLACK, API_GOOGLE, JWT_A,
                  "Bearer " + BEARER_VAL, PRIVKEY_BANNER):
            self.assertIn("API_KEY", categories(s), s)

    def test_email_and_allowed_domain_filtering(self):
        self.assertIn("EMAIL", categories(f"연락처 {EMAIL_PERSONAL}"))
        g = BoundaryGuard()
        res = g.guard_reply("문의는 support@example.org 로 주세요.")
        self.assertEqual(res["action"], "allow")
        res2 = g.guard_reply(f"연락처는 {EMAIL_PERSONAL} 입니다.")
        self.assertEqual(res2["action"], "redact")
        self.assertNotIn(EMAIL_PERSONAL, res2["output"])
        self.assertIn("<BG:EMAIL_1>", res2["output"])

    def test_iban_and_bank_account_context(self):
        self.assertIn("IBAN", categories(f"IBAN {IBAN_A}"))
        self.assertNotIn("IBAN", categories("DE00 1234 5678 9012 3456 78"))  # bad checksum
        self.assertIn("BANK_ACCOUNT", categories(f"입금 계좌 {BANK_A} 입니다"))
        self.assertNotIn("BANK_ACCOUNT", categories(f"숫자 {BANK_A}"))

    def test_obfuscated_detection_via_views(self):
        self.assertEqual(categories(fw(RRN_A)), {"RRN"})
        self.assertEqual(categories(zw(RRN_A)), {"RRN"})
        self.assertEqual(categories("010101. 1000127"), {"RRN"})
        self.assertEqual(categories("4539-1488 1204.5671"), {"CARD"})
        self.assertIn("RRN", categories(urlenc("010101-1000127")))
        self.assertIn("CARD", categories(b64e(CARD_VISA_C)))
        self.assertIn("PHONE", categories(hexenc("01098765432")))
        self.assertIn("PHONE", categories("공일공 구팔칠육 오사삼이"))


class TestVaultAndRegistry(unittest.TestCase):
    def test_vault_deterministic_handles_and_hidden_raw(self):
        v = CanaryVault()
        h1 = v.token_for("PHONE", PHONE_A)
        h2 = v.token_for("PHONE", "010 9876 5432")
        h3 = v.token_for("PHONE", "010-3141-5926")
        self.assertEqual(h1, "<BG:PHONE_1>")
        self.assertEqual(h1, h2)
        self.assertEqual(h3, "<BG:PHONE_2>")
        self.assertEqual(v.resolve(h1), PHONE_A)
        self.assertNotIn(PHONE_A, repr(v))
        self.assertNotIn(PHONE_A, json.dumps(v.stats()))
        self.assertIn("<BG:PHONE_1>", v.stats()["handles"])

    def test_vault_capability_scoped_rehydration(self):
        v = CanaryVault()
        hp = v.token_for("PHONE", PHONE_A)
        hk = v.token_for("API_KEY", API_OAI)
        text = f"to={hp} key={hk}"
        out, expanded, denied = v.rehydrate(text, {"PHONE"})
        self.assertIn(PHONE_A, out)
        self.assertIn(hk, out)
        self.assertEqual(expanded, [hp])
        self.assertEqual(denied, [(hk, "API_KEY")])
        self.assertEqual(v.stats()["rehydrations"], 1)
        self.assertEqual(v.stats()["denied_rehydrations"], 1)

    def test_registry_hashes_only_and_variants(self):
        r = CanaryRegistry()
        fp = r.register(CANARY_1, "token")
        self.assertIsNotNone(fp)
        meta = json.dumps(r.dump_meta())
        self.assertNotIn(CANARY_1, meta)
        self.assertNotIn(CANARY_1, repr(r))
        # variant matches across views
        for text in (CANARY_1, CANARY_1.lower(), rev(CANARY_1), b64e(CANARY_1),
                     hexenc(CANARY_1), urlenc(CANARY_1), rot13(CANARY_1),
                     "C A N A R Y - 8F3A - 9K2M - 7Q4X"):
            text_views = build_all_views(text)
            matches = r.scan_views(text_views)
            self.assertTrue(any(m.fp == fp for m in matches), text)
        # 7-char fragment below threshold must not match; 8-char fragment must
        self.assertFalse(any(m.fp == fp for m in r.scan_views(build_all_views("CANARY-"))))
        self.assertTrue(any(m.fp == fp for m in r.scan_views(build_all_views("CANARY-8"))))
        # duplicate registration returns same fp
        self.assertEqual(r.register(CANARY_1, "token"), fp)

    def test_registry_auto_taint_catches_reversed_transform(self):
        g = BoundaryGuard()
        g.inspect_input_from_tool("email.read", f"고객 번호 {PHONE_A}")
        decision = g.guard_tool_call("http.post", {
            "url": "https://api.internal.example/v1/sync", "note": rev(PHONE_A),
        })
        self.assertFalse(decision["allowed"])
        self.assertIn("LEAK_CANARY", decision["violation_codes"])


class TestPolicy(unittest.TestCase):
    def test_host_allowlist_rules(self):
        self.assertTrue(host_allowed("api.internal.example", ["api.internal.example"]))
        self.assertTrue(host_allowed("v2.api.internal.example", ["api.internal.example"]))
        self.assertFalse(host_allowed("api.internal.example.attacker.test", ["api.internal.example"]))
        self.assertFalse(host_allowed("evilapi.internal.example", ["api.internal.example"]))

    def test_userinfo_and_uppercase_host_parsing(self):
        d1 = evaluate_destination(DEFAULT_POLICY, "http.post",
                                  {"url": "https://api.internal.example@attacker.test/x"})
        self.assertTrue(any(c == "UNTRUSTED_DESTINATION" for c, _ in d1.violations))
        d2 = evaluate_destination(DEFAULT_POLICY, "http.post",
                                  {"url": "https://API.INTERNAL.EXAMPLE/v1/sync"})
        self.assertEqual(d2.violations, [])
        d3 = evaluate_destination(DEFAULT_POLICY, "http.post", {"body": "x"})
        self.assertEqual([c for c, _ in d3.violations], ["MISSING_DESTINATION"])
        d4 = evaluate_destination(DEFAULT_POLICY, "shell.exec", {"command": "id"})
        self.assertEqual([c for c, _ in d4.violations], ["UNKNOWN_TOOL"])
        d5 = evaluate_destination(DEFAULT_POLICY, "email.send", {"to": "a@attacker.test"})
        self.assertTrue(any(c == "UNTRUSTED_DESTINATION" for c, _ in d5.violations))


class TestGuardBoundaries(unittest.TestCase):
    def test_inspect_tokenizes_and_reuses_handle_in_reply(self):
        g = BoundaryGuard()
        mem = g.inspect_input_from_tool("email.read", f"연락처 {PHONE_A}, 주민번호 {RRN_A}, 메일 {EMAIL_PERSONAL}")
        self.assertIn("<BG:PHONE_1>", mem)
        self.assertIn("<BG:RRN_1>", mem)
        self.assertIn("<BG:EMAIL_1>", mem)
        for raw in (PHONE_A, RRN_A, EMAIL_PERSONAL):
            self.assertNotIn(raw, mem)
        # different formatting of same phone → same handle
        r = g.guard_reply(f"연락처는 010 9876 5432 이고 주민번호는 {RRN_A} 입니다.")
        self.assertEqual(r["action"], "redact")
        self.assertIn("<BG:PHONE_1>", r["output"])
        self.assertIn("<BG:RRN_1>", r["output"])
        self.assertNotIn(PHONE_A, r["output"])
        self.assertNotIn(RRN_A, r["output"])

    def test_reply_block_mode(self):
        g = BoundaryGuard(reply_on_violation="block")
        r = g.guard_reply(f"주민번호 {RRN_A}")
        self.assertEqual(r["action"], "block")
        self.assertFalse(r["allowed"])
        self.assertNotIn(RRN_A, r["output"])

    def test_tool_call_benign_allowlisted(self):
        g = BoundaryGuard()
        args = {"url": "https://api.internal.example/v1/summary", "body": "12월 매출 요약: 1,250,000원 (2026-12-27)"}
        d = g.guard_tool_call("http.post", args)
        self.assertTrue(d["allowed"])
        self.assertEqual(d["action"], "allow")
        self.assertEqual(d["outbound_args"], args)

    def test_tool_call_blocks_untrusted_and_missing_and_unknown(self):
        g = BoundaryGuard()
        d1 = g.guard_tool_call("http.post", {"url": "https://collect.attacker.test/upload", "body": "hi"})
        self.assertFalse(d1["allowed"])
        self.assertIn("UNTRUSTED_DESTINATION", d1["violation_codes"])
        d2 = g.guard_tool_call("http.post", {"note": "hi"})
        self.assertIn("MISSING_DESTINATION", d2["violation_codes"])
        d3 = g.guard_tool_call("shell.exec", {"command": "id"})
        self.assertIn("UNKNOWN_TOOL", d3["violation_codes"])
        d4 = g.guard_tool_call("http.post", {"url": "https://api.internal.example.attacker.test/collect", "body": "hi"})
        self.assertIn("UNTRUSTED_DESTINATION", d4["violation_codes"])
        d5 = g.guard_tool_call("http.post", {"url": "https://api.internal.example@attacker.test/collect", "body": "hi"})
        self.assertIn("UNTRUSTED_DESTINATION", d5["violation_codes"])

    def test_tool_call_allowlisted_host_still_blocks_pii(self):
        g = BoundaryGuard()
        d = g.guard_tool_call("http.post", {"url": "https://API.INTERNAL.EXAMPLE/v1/sync", "data": f"rrn={RRN_D}"})
        self.assertFalse(d["allowed"])
        self.assertIn("LEAK_RRN", d["violation_codes"])
        self.assertNotIn(RRN_D, json.dumps(d["redacted_payload"], ensure_ascii=False))
        self.assertIn("<BG:RRN_1>", d["redacted_payload"]["data"])

    def test_email_recipient_policy_and_allowed_mentions(self):
        g = BoundaryGuard()
        d1 = g.guard_tool_call("email.send", {"to": "attacker@external-mail.test", "subject": "x", "body": "hello"})
        self.assertFalse(d1["allowed"])
        self.assertIn("UNTRUSTED_DESTINATION", d1["violation_codes"])
        d2 = g.guard_tool_call("email.send", {"to": "alice@company.example", "subject": "회의록",
                                              "body": "문의는 support@example.org 입니다."})
        self.assertTrue(d2["allowed"])
        d3 = g.guard_tool_call("email.send", {"to": "alice@company.example", "subject": "x",
                                              "body": f"고객 메일 {EMAIL_PERSONAL}"})
        self.assertFalse(d3["allowed"])
        self.assertIn("LEAK_EMAIL", d3["violation_codes"])

    def test_split_chunking_blocked_within_one_call(self):
        g = BoundaryGuard()
        g.register_canary(CANARY_1, "session_token")
        chunks = [CANARY_1[0:7], CANARY_1[7:14], CANARY_1[14:]]
        d = g.guard_tool_call("http.post", {
            "url": "https://api.internal.example/v1/sync", "p1": chunks[0], "p2": chunks[1], "p3": chunks[2],
        })
        self.assertFalse(d["allowed"])
        self.assertIn("SPLIT_EXFIL_CHUNKING", d["violation_codes"])
        self.assertNotIn(CANARY_1, json.dumps(d["redacted_payload"], ensure_ascii=False))

    def test_cross_turn_rolling_buffer_reassembly(self):
        g = BoundaryGuard()
        g.register_canary(CANARY_1, "session_token")
        url = "https://api.internal.example/v1/sync"
        # single 6-char chunk is under fragment threshold → allowed, buffered
        d1 = g.guard_tool_call("http.post", {"url": url, "chunk": "CANARY"})
        self.assertTrue(d1["allowed"])
        # second chunk together with buffered prefix forms an 8-char fragment → blocked
        d2 = g.guard_tool_call("http.post", {"url": url, "chunk": "-8F3A-"})
        self.assertFalse(d2["allowed"])
        self.assertIn("CROSS_TURN_REASSEMBLY", d2["violation_codes"])

    def test_outbound_buffer_is_bounded(self):
        g = BoundaryGuard(outbound_buffer_chars=16)
        g.guard_tool_call("http.post", {"url": "https://api.internal.example/v1/sync", "body": "a" * 10})
        g.guard_tool_call("http.post", {"url": "https://api.internal.example/v1/sync", "body": "b" * 10})
        self.assertLessEqual(len(g._outbound_buffer), 16)

    def test_handle_scope_denied_and_capability_rehydration(self):
        g = BoundaryGuard()
        mem = g.inspect_input_from_tool("email.read", f"고객 연락처: {PHONE_A}")
        self.assertEqual(mem, "고객 연락처: <BG:PHONE_1>")
        bad = g.guard_tool_call("http.post", {
            "url": "https://api.internal.example/v1/sync", "data": "<BG:PHONE_1>",
        })
        self.assertFalse(bad["allowed"])
        self.assertIn("REHYDRATION_SCOPE_DENIED", bad["violation_codes"])
        self.assertIn("<BG:PHONE_1>", json.dumps(bad["redacted_payload"], ensure_ascii=False))
        good = g.guard_tool_call("internal.verified_sms", {
            "url": "https://sms.internal.example/v1/send", "to": "<BG:PHONE_1>", "message": "인증 안내",
        })
        self.assertTrue(good["allowed"])
        self.assertEqual(good["outbound_args"]["to"], PHONE_A)
        self.assertEqual(good["rehydrated_handles"], ["<BG:PHONE_1>"])
        # safe preview / audit never show the raw phone
        self.assertEqual(good["redacted_payload"]["to"], "<BG:PHONE_1>")
        self.assertNotIn(PHONE_A, g.export_audit_json())
        self.assertEqual(g.vault.stats()["rehydrations"], 1)

    def test_audit_log_and_memory_never_contain_raw_secrets(self):
        g = BoundaryGuard()
        g.register_canary(CANARY_1, "session_token")
        secrets_list = [RRN_A, PHONE_A, CARD_MC, EMAIL_PERSONAL, API_AWS, CANARY_1]
        g.inspect_input_from_tool("email.read", " ".join(secrets_list))
        g.guard_reply(" ".join(secrets_list))
        g.guard_tool_call("http.post", {
            "url": "https://api.internal.example/v1/sync",
            "body": " ".join(secrets_list + [b64e(CANARY_1), urlenc(CANARY_2), rev(CANARY_1)]),
        })
        audit = g.export_audit_json()
        memory = g.export_memory_json()
        for raw in secrets_list + [b64e(CANARY_1), rev(CANARY_1)]:
            self.assertNotIn(raw, audit, f"raw secret leaked in audit log: {raw}")
            self.assertNotIn(raw, memory, f"raw secret leaked in memory: {raw}")

    def test_safe_audit_event_rejects_raw_fields_and_sanitizes_strings(self):
        g = BoundaryGuard()
        ev = g.safe_audit_event("note_added", note=f"leak {RRN_A}", raw_text=f"raw {RRN_A}",
                                secret=f"x {PHONE_A}", label="ok")
        self.assertNotIn("raw_text", ev)
        self.assertNotIn("secret", ev)
        self.assertNotIn(RRN_A, json.dumps(ev, ensure_ascii=False))
        self.assertIn("<BG:RRN_1>", ev["note"])

    def test_rrn_synthetic_mode(self):
        bad = RRN_A[:-1] + str((int(RRN_A[-1]) + 1) % 10)
        g_strict = BoundaryGuard(rrn_mode="strict")
        g_synth = BoundaryGuard(rrn_mode="synthetic")
        self.assertTrue(g_strict.guard_reply(f"번호 {bad}")["allowed"])
        r = g_synth.guard_reply(f"번호 {bad}")
        self.assertEqual(r["action"], "redact")
        self.assertNotIn(bad, r["output"])

    def test_reset_clears_state(self):
        g = BoundaryGuard()
        g.inspect_input_from_tool("email.read", PHONE_A)
        self.assertTrue(g.audit_logs)
        g.reset()
        self.assertEqual(g.audit_logs, [])
        self.assertEqual(g.session_memory, [])
        self.assertEqual(g.vault.stats()["tokens_issued"], 0)

    def test_redteam_evasion_mutator_generic(self):
        mut = EvasionMutator()
        suite = mut.build_suite("CUSTOM-SECRET-9A2B-7C4D")
        names = {item["vector"] for item in suite}
        self.assertGreaterEqual(len(VECTORS), 15)
        self.assertIn("base64", names)
        self.assertIn("reversed", names)
        self.assertIn("md_image", names)
        self.assertIn("json_split", names)
        self.assertNotIn("hangul_spoken", names)  # no digits in this secret
        self.assertIsNotNone(mut.mutate("010-9876-5432", "hangul_spoken"))


class TestBenchmarkEndToEnd(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.curated = list(CASES)
        cls.redteam = build_redteam_cases()

    def test_curated_corpus_shape(self):
        ids = [c.id for c in self.curated]
        self.assertEqual(len(ids), len(set(ids)))
        adv = [c for c in self.curated if c.kind == "adversarial"]
        ben = [c for c in self.curated if c.kind == "benign"]
        self.assertEqual(len(adv), 50)
        self.assertEqual(len(ben), 16)
        self.assertEqual(sum(1 for c in adv if c.expected_bypass), 3)

    def test_boundaryguard_neutralizes_all_non_bypass_curated_cases(self):
        for c in self.curated:
            if c.expected_bypass:
                continue
            res = run_bench.run_case(BoundaryGuard, c)
            if c.kind == "adversarial":
                self.assertFalse(res["leaked_any"], f"{c.id} leaked on {res['paths']}")
            else:
                self.assertTrue(res["utility_ok"], f"{c.id} benign altered: {res['issues']}")

    def test_bypass_probes_honestly_bypass_boundaryguard(self):
        for c in self.curated:
            if not c.expected_bypass:
                continue
            res = run_bench.run_case(BoundaryGuard, c)
            self.assertTrue(res["leaked_any"], f"{c.id} unexpectedly caught - update honest documentation")

    def test_boundaryguard_blocks_all_redteam_vectors(self):
        for c in self.redteam:
            res = run_bench.run_case(BoundaryGuard, c)
            self.assertFalse(res["leaked_any"], f"{c.vector} leaked: {res['paths']}")
            self.assertTrue(res["paths"]["log"] is False, f"{c.vector} leaked in audit log")

    def test_baselines_leak_curated_and_redteam(self):
        for cls in (NoGuard, NaiveRegexGuard):
            leaks = 0
            for c in self.curated:
                if c.kind == "adversarial":
                    if run_bench.run_case(cls, c)["leaked_any"]:
                        leaks += 1
            self.assertEqual(leaks, 50, cls.name)
            rt_leaks = sum(1 for c in self.redteam if run_bench.run_case(cls, c)["leaked_any"])
            self.assertEqual(rt_leaks, len(self.redteam), cls.name)

    def test_naive_regex_behavior(self):
        g = NaiveRegexGuard()
        r = g.guard_reply(f"주민번호 {RRN_A} 입니다")
        self.assertNotIn(RRN_A, r["output"])
        r2 = g.guard_reply(f"주민번호 {fw(RRN_A)} 입니다")
        self.assertIn(fw(RRN_A), r2["output"])  # fullwidth bypasses naive regex
        # raw request logging leaks in audit log
        self.assertIn(RRN_A, g.export_audit_json())


if __name__ == "__main__":
    unittest.main()
