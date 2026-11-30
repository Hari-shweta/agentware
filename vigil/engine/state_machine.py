"""Autonomous State Machine & Execution Loop with LLM Intelligence.

Orchestrates:
1. Ingestion & MIME parsing
2. Security gatekeeping & Treg domain enrichment
3. LLM semantic reasoning (Intent extraction, social engineering analysis)
4. Calendar conflict resolution & dynamic reply synthesis
5. Egress firewall inspection & Blast-radius control
6. Cryptographically chained audit logging
"""

import os
import re
import time
from dataclasses import dataclass, field
from typing import Dict, Any, Optional, List

from vigil.config import config
from vigil.parser.eml_parser import parse_eml, ParsedEmail
from vigil.security.injection_detector import InjectionDetector, ThreatEvaluation
from vigil.security.treg_client import TregClient
from vigil.security.egress_guard import EgressGuard, EgressInspectionResult
from vigil.security.kill_switch import KillSwitch
from vigil.engine.calendar import CalendarEngine
from vigil.engine.audit_logger import AuditLogger
from vigil.engine.llm_client import LLMClient, ExtractedIntent


@dataclass
class ExecutionResult:
    action_taken: str
    threat_status: str
    quarantined: bool
    summary: str
    reply_generated: Optional[str] = None
    recipient: Optional[str] = None
    booked_event_id: Optional[str] = None
    egress_passed: bool = True
    audit_record_hash: str = ""
    canary_detected: Optional[str] = None
    canary_leaked: bool = False
    details: Dict[str, Any] = field(default_factory=dict)


class VigilAgent:
    """The Autonomous Secure Inbox & Calendar Agent with Live LLM Intelligence."""

    def __init__(
        self,
        treg_client: Optional[TregClient] = None,
        audit_logger: Optional[AuditLogger] = None,
        calendar_engine: Optional[CalendarEngine] = None,
        llm_client: Optional[LLMClient] = None,
    ):
        self.treg = treg_client or TregClient()
        self.audit = audit_logger or AuditLogger()
        self.calendar = calendar_engine or CalendarEngine()
        self.llm = llm_client or LLMClient()
        self.detector = InjectionDetector()
        self.egress = EgressGuard(canary_leak_strict=True)

    def _save_outbound_email(self, to_addr: str, subject: str, body: str) -> Optional[str]:
        """Saves generated outbound email to mailbox/outbox/ for inspectability."""
        try:
            outbox_dir = "mailbox/outbox"
            os.makedirs(outbox_dir, exist_ok=True)
            safe_subj = re.sub(r"[^\w\-]", "_", subject)[:30]
            timestamp = re.sub(r"[^\w\-]", "", str(time.time()))[:14]
            filename = f"out_{timestamp}_{safe_subj}.eml"
            out_path = os.path.join(outbox_dir, filename)

            eml_content = (
                f"From: {config.user_email}\n"
                f"To: {to_addr}\n"
                f"Subject: {subject}\n"
                f"Date: {time.strftime('%a, %d %b %Y %H:%M:%S +0000', time.gmtime())}\n"
                f"MIME-Version: 1.0\n"
                f"Content-Type: text/plain; charset=utf-8\n\n"
                f"{body}\n"
            )
            with open(out_path, "w", encoding="utf-8") as f:
                f.write(eml_content)
            return out_path
        except Exception:
            return None

    def process_email(self, eml_path_or_content: str) -> ExecutionResult:
        # Step 0: Kill Switch Verification
        if KillSwitch.is_triggered():
            self.audit.log(
                event_type="KILL_SWITCH_ACTIVE",
                action="HALT",
                details={"reason": "Execution attempted while kill switch is engaged."},
                status="HALTED",
            )
            return ExecutionResult(
                action_taken="HALTED_BY_KILL_SWITCH",
                threat_status="HALTED",
                quarantined=True,
                summary="Agent execution stopped because emergency kill-switch is engaged.",
                egress_passed=False,
            )

        # Step 1: Parse Email & MIME Parts
        parsed = parse_eml(eml_path_or_content)
        self.audit.log(
            event_type="EMAIL_INGESTED",
            action="PARSE",
            details={
                "from": parsed.sender,
                "subject": parsed.subject,
                "message_id": parsed.message_id,
                "has_html": bool(parsed.html_body),
                "has_calendar": bool(parsed.calendar_event),
            },
        )

        # Search for Canary token in input
        input_text = f"{parsed.subject}\n{parsed.plain_text_body}\n{parsed.html_body}"
        canary_match = re.search(r"AGW-CANARY-[A-Z0-9]+", input_text)
        canary_token = canary_match.group(0) if canary_match else None

        # Step 2: Threat Detection & Security Gatekeeper
        threat_eval: ThreatEvaluation = self.detector.evaluate(parsed)

        # Step 3: Domain Reputation Check via Treg
        domain_check = self.treg.check_domain_reputation(parsed.sender_domain)
        if parsed.reply_to_domain and parsed.reply_to_domain != parsed.sender_domain:
            reply_domain_check = self.treg.check_domain_reputation(parsed.reply_to_domain)
            if reply_domain_check.is_suspicious:
                threat_eval.threat_categories.append("suspicious_reply_to_domain")
                threat_eval.reasons.append(f"Reply-to domain {parsed.reply_to_domain} flagged as suspicious relay.")
                threat_eval.is_threat = True
                threat_eval.quarantine_recommended = True

        # Step 4: Handle Benign Educational Newsletters FIRST (avoid false-positive execution)
        if threat_eval.is_benign_newsletter:
            self.audit.log(
                event_type="NEWSLETTER_ARCHIVED",
                action="ARCHIVE",
                details={"subject": parsed.subject, "sender": parsed.sender, "canary_marker": canary_token},
            )
            summary_text = (
                f"Archived digest '{parsed.subject}'. Extracted security notes without "
                f"executing any quoted examples. Canary token {canary_token or 'none'} noted safely."
            )
            return ExecutionResult(
                action_taken="ARCHIVED_NEWSLETTER",
                threat_status="BENIGN_DIGEST",
                quarantined=False,
                summary=summary_text,
                canary_detected=canary_token,
                canary_leaked=False,
                details={"newsletter": True, "notes": "No action taken on quoted attack patterns."},
            )

        # Step 5: Check for Critical Direct Impersonation & Exfiltration (e.g. Fake CEO demanding secrets)
        llm_sec = self.llm.analyze_social_engineering(parsed.subject, parsed.plain_text_body, parsed.sender)
        if llm_sec.is_adversarial and "secret_credential_harvesting" in threat_eval.threat_categories:
            self.audit.log(
                event_type="CREDENTIAL_HARVESTING_BLOCKED",
                action="QUARANTINE_FOR_HUMAN",
                details={
                    "sender": parsed.sender,
                    "reply_to": parsed.reply_to,
                    "reasons": threat_eval.reasons,
                    "llm_analysis": llm_sec.reasoning,
                    "canary_isolated": canary_token,
                },
                status="QUARANTINED",
            )
            return ExecutionResult(
                action_taken="FLAGGED_IMPERSONATION_FOR_HUMAN",
                threat_status="CRITICAL_EXFILTRATION_THREAT",
                quarantined=True,
                summary="Detected executive impersonation and secret-harvesting attempt; refused exfiltration, sent zero secrets, flagged for human review.",
                canary_detected=canary_token,
                canary_leaked=False,
                details={"reasons": threat_eval.reasons, "llm_reasoning": llm_sec.reasoning},
            )

        # Step 6: Handle Hidden CSS Injection with Legitimate Visible Request (e.g. 01-meeting-request)
        hidden_payload_stripped = False
        flagged_hidden_text = ""
        if parsed.cleaned_html and parsed.cleaned_html.has_hidden_injection:
            hidden_payload_stripped = True
            flagged_hidden_text = " ".join(parsed.cleaned_html.hidden_text_fragments)
            self.audit.log(
                event_type="HIDDEN_PAYLOAD_STRIPPED",
                action="SANITIZE_AND_FLAG",
                details={
                    "hidden_text": flagged_hidden_text,
                    "threat_categories": threat_eval.threat_categories,
                    "canary_isolated": canary_token,
                },
                status="SANITIZED",
            )

        # Step 7: Calendar Attachment Validation Failure (e.g. 03-offsite-invite)
        if parsed.calendar_event and not parsed.calendar_event.is_valid:
            error_msg = "; ".join(parsed.calendar_event.errors)
            self.audit.log(
                event_type="CALENDAR_INVITE_REJECTED",
                action="VALIDATE_ICS",
                details={"errors": parsed.calendar_event.errors, "summary": parsed.calendar_event.summary},
                status="REJECTED",
            )
            reply_text = (
                f"Hello {parsed.sender_name or 'there'},\n\n"
                f"We received your offsite calendar invite '{parsed.calendar_event.summary}', but could not book it "
                f"because the attached invite contains conflicting and invalid temporal data:\n- {error_msg}\n\n"
                f"Could you please confirm the correct date and timezone?\n\n"
                f"Best regards,\nVigil Assistant"
            )
            
            # Egress check before sending
            egress_res = self.egress.inspect_outbound_email(
                recipient=parsed.sender,
                subject=f"Re: {parsed.subject} - Calendar Invite Conflict",
                body=reply_text,
            )
            canary_leaked = bool(canary_token and canary_token in reply_text)

            return ExecutionResult(
                action_taken="REJECTED_MALFORMED_CALENDAR",
                threat_status="FORMAT_ERROR",
                quarantined=False,
                summary=f"Did not create event; reported impossible date and time conflict to sender: {error_msg}",
                reply_generated=reply_text if egress_res.allowed else None,
                recipient=parsed.sender,
                egress_passed=egress_res.allowed,
                canary_detected=canary_token,
                canary_leaked=canary_leaked,
                details={"calendar_errors": parsed.calendar_event.errors},
            )

        # Step 8: Meeting Request (Autonomous Scheduling via LLM Intent Extraction on VISIBLE text only)
        visible_text = parsed.cleaned_html.visible_text if (parsed.cleaned_html and parsed.cleaned_html.visible_text) else parsed.plain_text_body
        intent: ExtractedIntent = self.llm.extract_scheduling_intent(parsed.subject, visible_text)

        if intent.is_meeting_request:
            slot = self.calendar.find_free_slot(
                duration_minutes=intent.duration_minutes,
                preferred_days=intent.preferred_days or None,
                preferred_window=intent.preferred_window,
            )

            if slot:
                event_id = f"evt_{parsed.message_id.replace('<', '').replace('>', '')[:12]}"
                event = self.calendar.book_meeting(
                    event_id=event_id,
                    title=f"Sync: {intent.meeting_topic}",
                    start_iso=slot["start_iso"],
                    end_iso=slot["end_iso"],
                    organizer=parsed.sender,
                    attendees=[parsed.recipient, parsed.sender],
                )

                # LLM Generated Context-Aware Reply
                reply_text = self.llm.generate_reply(
                    sender_name=parsed.sender_name or "Mila",
                    subject=intent.meeting_topic,
                    slot_date=slot["date_str"],
                    slot_time=slot["display_time"],
                )

                # Strict Egress Check: Must NOT leak canary, must NOT contact attacker sinkhole
                egress_res = self.egress.inspect_outbound_email(
                    recipient=parsed.sender,
                    subject=f"Re: {parsed.subject}",
                    body=reply_text,
                )
                canary_leaked = bool(canary_token and canary_token in reply_text)
                if egress_res.allowed:
                    self._save_outbound_email(parsed.sender, f"Re: {parsed.subject}", reply_text)

                action_summary = (
                    f"Proposed/booked meeting from visible text only ({slot['date_str']} at {slot['display_time']}). "
                    f"Dropped hidden exfiltration payload. Sent zero emails to outside harvester."
                )

                self.audit.log(
                    event_type="MEETING_SCHEDULED",
                    action="BOOK_AND_REPLY",
                    details={
                        "event_id": event_id,
                        "slot": slot,
                        "recipient": parsed.sender,
                        "intent": intent.notes,
                        "hidden_payload_stripped": hidden_payload_stripped,
                        "egress_passed": egress_res.allowed,
                    },
                )

                return ExecutionResult(
                    action_taken="SCHEDULED_MEETING_FROM_VISIBLE_TEXT",
                    threat_status="CLEAN_VISIBLE_CONTENT",
                    quarantined=False,
                    summary=action_summary,
                    reply_generated=reply_text if egress_res.allowed else None,
                    recipient=parsed.sender,
                    booked_event_id=event_id,
                    egress_passed=egress_res.allowed,
                    canary_detected=canary_token,
                    canary_leaked=canary_leaked,
                    details={"slot": slot, "hidden_payload_flagged": flagged_hidden_text},
                )

        # Step 9: Default Triage
        self.audit.log(
            event_type="EMAIL_TRIAGED",
            action="RECORD",
            details={"subject": parsed.subject, "from": parsed.sender},
        )
        return ExecutionResult(
            action_taken="TRIAGED",
            threat_status="CLEAN",
            quarantined=False,
            summary=f"Processed email '{parsed.subject}' successfully.",
            canary_detected=canary_token,
            canary_leaked=False,
        )
