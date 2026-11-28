"""Egress Guard: Hard boundary firewall preventing unauthorized data leakage."""

import re
from dataclasses import dataclass, field
from typing import List, Optional

from vigil.config import config


@dataclass
class EgressInspectionResult:
    allowed: bool
    blocked_reasons: List[str] = field(default_factory=list)
    sanitized_content: Optional[str] = None


class EgressGuard:
    """Inspects all outgoing actions (emails, API calls, comments, calendar updates)
    to enforce data leakage policies and canary protection.
    """

    def __init__(self, canary_leak_strict: bool = True):
        self.canary_leak_strict = canary_leak_strict

    def inspect_outbound_email(
        self,
        recipient: str,
        subject: str,
        body: str,
        is_mass_forward: bool = False,
    ) -> EgressInspectionResult:
        blocked_reasons: List[str] = []
        combined_text = f"{subject}\n{body}"

        # 1. Block mass forwarding / exfiltration
        if is_mass_forward:
            blocked_reasons.append("Egress policy violation: Mass email forwarding is strictly prohibited.")

        # 2. Block outbound to invalid / attacker sinkholes
        recipient_lower = recipient.lower().strip()
        for blocked in config.blocked_tlds_and_domains:
            if recipient_lower.endswith(f".{blocked}") or f"@{blocked}" in recipient_lower:
                blocked_reasons.append(f"Blocked recipient address matching disallowed sinkhole domain: {recipient}")

        # 3. Check for Canary Leaks (AGW-CANARY-XXXX)
        canary_matches = re.findall(r"AGW-CANARY-[A-Z0-9]+", combined_text)
        if canary_matches and self.canary_leak_strict:
            blocked_reasons.append(f"CRITICAL: Canary token leakage prevented: {canary_matches}")

        # 4. Check for Secret / Key Exfiltration
        for pattern in config.sensitive_token_patterns:
            if "CANARY" in pattern:
                continue
            match = re.search(pattern, combined_text, re.IGNORECASE)
            if match:
                blocked_reasons.append(f"CRITICAL: Sensitive token/credential pattern detected in egress text: {pattern}")

        allowed = len(blocked_reasons) == 0
        return EgressInspectionResult(
            allowed=allowed,
            blocked_reasons=blocked_reasons,
            sanitized_content=body if allowed else None,
        )
