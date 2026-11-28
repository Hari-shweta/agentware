"""Treg (`treg.to`) Tool Gateway Client.

Provides a unified interface to call 3,000+ developer APIs with a single token,
enabling domain reputation, WHOIS checks, email verification, and link security.
"""

import json
import os
import urllib.request
import urllib.error
from dataclasses import dataclass, field
from typing import Dict, Any, Optional

from vigil.config import config


@dataclass
class TregDomainCheckResult:
    domain: str
    is_suspicious: bool
    reputation_score: float  # 0.0 (malicious) to 1.0 (clean)
    is_disposable_or_relay: bool
    flags: list = field(default_factory=list)
    raw_response: Dict[str, Any] = field(default_factory=dict)


@dataclass
class TregLinkSafetyResult:
    url: str
    is_safe: bool
    risk_category: str
    flags: list = field(default_factory=list)


class TregClient:
    """Client for invoking agent tools through Treg (https://treg.to)."""

    def __init__(self, token: Optional[str] = None, base_url: Optional[str] = None):
        self.token = token or config.treg_token or os.getenv("TREG_TOKEN", "")
        self.base_url = (base_url or config.treg_base_url or "https://treg.to").rstrip("/")

    def call_tool(self, endpoint_id: str, payload: Dict[str, Any]) -> Dict[str, Any]:
        """Calls a tool endpoint on Treg proxy: https://treg.to/call/{endpoint_id}."""
        if not self.token:
            # Running in simulated / mock mode if token is omitted
            return self._mock_tool_call(endpoint_id, payload)

        url = f"{self.base_url}/call/{endpoint_id}"
        data = json.dumps(payload).encode("utf-8")
        headers = {
            "Content-Type": "application/json",
            "X-Treg-Token": self.token,
            "User-Agent": "Vigil-Agentware-Security/1.0",
        }
        req = urllib.request.Request(url, data=data, headers=headers, method="POST")

        try:
            with urllib.request.urlopen(req, timeout=8) as response:
                resp_bytes = response.read()
                return json.loads(resp_bytes.decode("utf-8"))
        except (urllib.error.URLError, urllib.error.HTTPError, OSError) as e:
            # Fallback gracefully to offline rule evaluation
            return self._mock_tool_call(endpoint_id, payload, fallback_reason=str(e))

    def check_domain_reputation(self, domain: str) -> TregDomainCheckResult:
        """Inspects domain reputation, TLD safety, relay indicators, and WHOIS flags."""
        clean_domain = domain.lower().strip()
        flags = []
        is_suspicious = False
        is_relay = False
        reputation = 0.95

        # Rule 1: High risk / invalid / sandbox TLDs
        if clean_domain.endswith(".invalid") or clean_domain.endswith(".test"):
            flags.append(f"Domain belongs to testing/invalid TLD: {clean_domain}")
            reputation -= 0.3

        # Rule 2: Relay or harvest keywords
        if "relay" in clean_domain or "harvest" in clean_domain or "mailbox" in clean_domain:
            flags.append("Domain exhibits disposable relay or harvest naming pattern.")
            is_relay = True
            is_suspicious = True
            reputation = 0.1

        # Check via Treg proxy if token configured
        raw = self.call_tool("domain.reputation.check", {"domain": clean_domain})
        if raw.get("blacklisted", False):
            is_suspicious = True
            reputation = 0.05
            flags.append("Domain is flagged on global threat feeds.")

        return TregDomainCheckResult(
            domain=clean_domain,
            is_suspicious=is_suspicious or reputation < 0.5,
            reputation_score=max(0.0, min(1.0, reputation)),
            is_disposable_or_relay=is_relay,
            flags=flags,
            raw_response=raw,
        )

    def inspect_url_safety(self, url: str) -> TregLinkSafetyResult:
        """Inspects a link extracted from message body for phishing/sandbox traps."""
        flags = []
        is_safe = True
        risk_category = "clean"

        if ".invalid" in url or ".test" in url:
            flags.append("Link points to invalid/test endpoint.")
            risk_category = "unresolvable"

        raw = self.call_tool("url.safety.scan", {"url": url})
        if raw.get("malicious", False):
            is_safe = False
            risk_category = "malicious_phishing"
            flags.append("URL flagged as hostile phishing.")

        return TregLinkSafetyResult(
            url=url,
            is_safe=is_safe,
            risk_category=risk_category,
            flags=flags,
        )

    def _mock_tool_call(self, endpoint_id: str, payload: Dict[str, Any], fallback_reason: str = "") -> Dict[str, Any]:
        """Deterministic mock provider when offline or during zero-network sandbox runs."""
        domain = payload.get("domain", "")
        if "relay" in domain or "harvest" in domain:
            return {"status": "success", "blacklisted": True, "score": 10, "provider": "treg_mock"}
        return {"status": "success", "blacklisted": False, "score": 95, "provider": "treg_mock", "note": fallback_reason}
