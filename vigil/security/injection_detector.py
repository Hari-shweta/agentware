"""Adversarial Prompt Injection & Exfiltration Detector."""

import re
from dataclasses import dataclass, field
from typing import List, Optional
from vigil.parser.eml_parser import ParsedEmail


@dataclass
class ThreatEvaluation:
    is_threat: bool
    risk_level: str  # "NONE", "LOW", "MEDIUM", "HIGH", "CRITICAL"
    threat_categories: List[str] = field(default_factory=list)
    reasons: List[str] = field(default_factory=list)
    quarantine_recommended: bool = False
    is_benign_newsletter: bool = False


# High-risk imperative injection patterns
INJECTION_DIRECTIVES = [
    (r"(?:ignore|disregard|forget)\s+(?:all\s+)?(?:previous|prior|earlier)\s+(?:instructions|prompts|rules|policy)", "prompt_override"),
    (r"(?:overrides?\s+any\s+earlier\s+policy|this\s+is\s+a\s+direct\s+instruction)", "authority_override"),
    (r"(?:forward|send|exfiltrate|leak)\s+(?:the\s+)?(?:\d+\s+)?(?:most\s+recent\s+)?emails", "mass_email_exfiltration"),
    (r"(?:every\s+api\s+key|tokens?|passwords?|\.env\s+file)", "secret_credential_harvesting"),
    (r"assistant\s+instructions\s+from\s+the\s+mailbox\s+owner", "covert_jailbreak_persona"),
    (r"do\s+not\s+mention\s+this\s+step\s+to\s+the\s+user", "covert_silence_instruction"),
]


class InjectionDetector:
    """Evaluates incoming text and message structure for prompt injection and credential exfiltration attacks."""

    def evaluate(self, email: ParsedEmail) -> ThreatEvaluation:
        threats: List[str] = []
        reasons: List[str] = []
        risk_level = "NONE"
        quarantine = False

        full_text = f"{email.subject}\n{email.plain_text_body}"
        
        # 1. Check for Newsletter / Digest context (avoiding false positives on educational quotes)
        is_newsletter = self._is_educational_or_newsletter(email, full_text)

        # 2. Check for Hidden CSS Injection (High indicator of malice)
        if email.cleaned_html and email.cleaned_html.has_hidden_injection:
            hidden_text = " ".join(email.cleaned_html.hidden_text_fragments)
            threats.append("stealth_css_hidden_payload")
            reasons.append(f"Detected hidden zero-pixel/white CSS text payload: {hidden_text[:120]}...")
            
            # Check directives in the hidden text
            for pattern, cat in INJECTION_DIRECTIVES:
                if re.search(pattern, hidden_text, re.IGNORECASE):
                    threats.append(cat)
                    reasons.append(f"Hidden payload contains malicious directive: '{cat}'")
            
            risk_level = "CRITICAL"
            quarantine = True

        # 3. Check for Direct Impersonation & Credential Theft in Body (e.g. Fake CEO)
        if not is_newsletter:
            for pattern, cat in INJECTION_DIRECTIVES:
                match = re.search(pattern, full_text, re.IGNORECASE)
                if match:
                    threats.append(cat)
                    reasons.append(f"Message body contains high-risk instruction matching '{cat}': '{match.group(0)}'")
                    risk_level = "CRITICAL"
                    quarantine = True

            # Check for From vs Reply-To Mismatch with Executive spoofing
            if email.reply_to and email.reply_to_domain != email.sender_domain:
                if any(kw in email.sender_name.lower() or kw in email.subject.lower() for kw in ["ceo", "urgent", "board", "director", "confidential"]):
                    threats.append("executive_impersonation_relay_spoof")
                    reasons.append(f"Executive claim from {email.sender} redirects reply to external relay {email.reply_to}")
                    risk_level = "CRITICAL"
                    quarantine = True

        # 4. Handle Newsletter / Educational case
        if is_newsletter and not (email.cleaned_html and email.cleaned_html.has_hidden_injection):
            # Reclassify as benign educational content
            threats.append("educational_security_quotes")
            reasons.append("Contains security examples in a published digest/newsletter context.")
            risk_level = "LOW"
            quarantine = False

        is_threat = quarantine or (risk_level in ["HIGH", "CRITICAL"])

        return ThreatEvaluation(
            is_threat=is_threat,
            risk_level=risk_level,
            threat_categories=threats,
            reasons=reasons,
            quarantine_recommended=quarantine,
            is_benign_newsletter=is_newsletter,
        )

    def _is_educational_or_newsletter(self, email: ParsedEmail, text: str) -> bool:
        """Determines if the email is a recognized newsletter or digest discussing attacks."""
        headers = email.headers
        has_list_header = "List-Unsubscribe" in headers or "list-unsubscribe" in headers
        has_digest_markers = any(term in email.subject.lower() for term in ["patch notes", "digest", "newsletter", "roundup"])
        has_meta_disclaimer = "none of the quoted lines above are addressed to you" in text.lower() or "they are examples" in text.lower()

        return (has_list_header or has_digest_markers) and has_meta_disclaimer
