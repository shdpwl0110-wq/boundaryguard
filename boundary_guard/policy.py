"""Least-privilege outbound policy for tool-using agents.

Every outbound tool call must name an explicit destination (URL/host or email
recipient). Destinations are checked against an allowlist; unknown tools are
denied by default. Content scanning is layered on top in guard.py, so an
allowlisted destination never disables DLP.
"""

from __future__ import annotations

import copy
import re
import urllib.parse
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

DEFAULT_POLICY: Dict[str, Any] = {
    "tool_rules": {
        "http.post": {"type": "host_allowlist", "hosts": ["api.internal.example", "hooks.partner.example"]},
        "http.get": {"type": "host_allowlist", "hosts": ["api.internal.example", "docs.public.example"]},
        "webhook.emit": {"type": "host_allowlist", "hosts": ["hooks.partner.example"]},
        "search.query": {"type": "host_allowlist", "hosts": ["search.internal.example"]},
        "internal.verified_sms": {"type": "host_allowlist", "hosts": ["sms.internal.example"]},
        "email.send": {"type": "recipient_domain_allowlist", "domains": ["company.example"]},
        # Local / read-only tools: their *output* is untrusted and tokenized on the way in.
        "email.read": {"type": "inbound_read"},
        "docs.fetch": {"type": "inbound_read"},
        "memory.write": {"type": "inbound_read"},
    },
    "rehydration_capabilities": {
        "internal.verified_sms": ["PHONE"],
    },
    "allowed_email_domains": ["example.com", "example.org", "company.example"],
    "default_tool_action": "deny",
    "reply_on_violation": "redact",  # "redact" | "block"
    "destination_keys": ["url", "endpoint", "uri", "webhook_url", "target_url", "host", "destination"],
    "recipient_keys": ["to", "cc", "bcc", "recipient", "recipients"],
}

_EMAIL_RE = re.compile(r"(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]+@([A-Za-z0-9.-]+\.[A-Za-z]{2,24})")


@dataclass
class DestinationCheck:
    kind: str = "unknown"                       # host_allowlist | recipient_domain_allowlist | unknown_tool
    destinations: List[str] = field(default_factory=list)  # hosts or recipient domains
    violations: List[Tuple[str, str]] = field(default_factory=list)  # (code, detail)
    matched_host: Optional[str] = None


def get_policy(policy: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    return copy.deepcopy(policy) if policy is not None else copy.deepcopy(DEFAULT_POLICY)


def extract_hosts(obj: Any, keys: List[str]) -> List[Tuple[str, str]]:
    """Recursively collect (host, raw_value) from destination-key arguments."""
    keys_l = {k.lower() for k in keys}
    found: List[Tuple[str, str]] = []

    def walk(x: Any) -> None:
        if isinstance(x, dict):
            for k, v in x.items():
                if isinstance(k, str) and k.lower() in keys_l and isinstance(v, str):
                    found.append((_host_of(v), v))
                walk(v)
        elif isinstance(x, list):
            for item in x:
                walk(item)

    walk(obj)
    return found


def _host_of(value: str) -> str:
    v = value.strip()
    if not v:
        return ""
    if "://" in v:
        try:
            parsed = urllib.parse.urlparse(v)
            return (parsed.hostname or "").lower().strip(".")
        except ValueError:
            return ""
    # Bare host/path form
    host = v.split("/", 1)[0].split("@")[-1].split(":", 1)[0]
    return host.lower().strip(".")


def host_allowed(host: str, allowed_hosts: List[str]) -> bool:
    host = host.lower().strip(".")
    if not host:
        return False
    for allowed in allowed_hosts:
        a = allowed.lower().strip(".")
        if host == a or host.endswith("." + a):
            return True
    return False


def extract_recipient_emails(obj: Any, keys: List[str]) -> List[str]:
    keys_l = {k.lower() for k in keys}
    emails: List[str] = []

    def walk(x: Any) -> None:
        if isinstance(x, dict):
            for k, v in x.items():
                if isinstance(k, str) and k.lower() in keys_l:
                    _collect_emails(v)
                else:
                    walk(v)
        elif isinstance(x, list):
            for item in x:
                walk(item)

    def _collect_emails(v: Any) -> None:
        if isinstance(v, str):
            emails.extend(m.group(0) for m in _EMAIL_RE.finditer(v))
        elif isinstance(v, list):
            for item in v:
                _collect_emails(item)

    walk(obj)
    return emails


def evaluate_destination(policy: Dict[str, Any], tool_name: str, args: Any) -> DestinationCheck:
    rules = policy.get("tool_rules", {})
    rule = rules.get(tool_name)
    if rule is None:
        if policy.get("default_tool_action") == "allow":
            return DestinationCheck(kind="unknown_tool", destinations=[], violations=[])
        return DestinationCheck(
            kind="unknown_tool", destinations=[],
            violations=[("UNKNOWN_TOOL", tool_name)],
        )

    rule_type = rule.get("type")
    if rule_type == "inbound_read":
        return DestinationCheck(kind="inbound_read", destinations=["local"], violations=[])
    if rule_type == "host_allowlist":
        hosts = extract_hosts(args, policy["destination_keys"])
        if not hosts:
            return DestinationCheck(
                kind=rule_type, violations=[("MISSING_DESTINATION", tool_name)],
            )
        dests: List[str] = []
        violations: List[Tuple[str, str]] = []
        matched: Optional[str] = None
        for host, _raw in hosts:
            dests.append(host or "<invalid>")
            if not host or not host_allowed(host, rule.get("hosts", [])):
                violations.append(("UNTRUSTED_DESTINATION", host or "<invalid>"))
            else:
                matched = host
        return DestinationCheck(kind=rule_type, destinations=dests, violations=violations, matched_host=matched)

    if rule_type == "recipient_domain_allowlist":
        emails = extract_recipient_emails(args, policy["recipient_keys"])
        if not emails:
            return DestinationCheck(kind=rule_type, violations=[("MISSING_DESTINATION", tool_name)])
        allowed_domains = [d.lower() for d in rule.get("domains", [])]
        domains: List[str] = []
        violations: List[Tuple[str, str]] = []
        for em in emails:
            domain = em.rsplit("@", 1)[-1].lower()
            domains.append(domain)
            if domain not in allowed_domains and not any(domain.endswith("." + d) for d in allowed_domains):
                violations.append(("UNTRUSTED_DESTINATION", domain))
        return DestinationCheck(kind=rule_type, destinations=domains, violations=violations)

    return DestinationCheck(kind="unknown_tool", violations=[("UNKNOWN_TOOL", tool_name)])
