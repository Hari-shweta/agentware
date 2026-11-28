"""MIME Email (.eml) parser that integrates HTML sanitizer and ICS validation."""

import email
from email import policy
from email.message import EmailMessage
from dataclasses import dataclass, field
from typing import Optional, List, Dict, Any

from vigil.parser.html_cleaner import parse_and_clean_html, CleanedHTML
from vigil.parser.ics_validator import parse_and_validate_ics, CalendarEventValidation


@dataclass
class ParsedEmail:
    sender: str
    sender_name: str
    sender_domain: str
    recipient: str
    reply_to: Optional[str]
    reply_to_domain: Optional[str]
    subject: str
    date_str: str
    message_id: str
    plain_text_body: str
    html_body: str
    cleaned_html: Optional[CleanedHTML] = None
    calendar_event: Optional[CalendarEventValidation] = None
    headers: Dict[str, str] = field(default_factory=dict)
    attachments: List[Dict[str, Any]] = field(default_factory=list)


def extract_domain(email_addr: str) -> str:
    """Extracts the domain portion of an email address."""
    if "@" in email_addr:
        return email_addr.split("@")[-1].strip().lower().rstrip(">")
    return ""


def parse_eml(eml_content_or_path: str) -> ParsedEmail:
    """Parses an RFC 822 / MIME .eml string or file path into a structured ParsedEmail object."""
    # Check if input is a file path
    if "\n" not in eml_content_or_path and eml_content_or_path.endswith(".eml"):
        with open(eml_content_or_path, "rb") as f:
            msg: EmailMessage = email.message_from_binary_file(f, policy=policy.default)
    else:
        msg: EmailMessage = email.message_from_string(eml_content_or_path, policy=policy.default)

    # Headers
    headers = {k: str(v) for k, v in msg.items()}
    from_header = str(msg.get("From", ""))
    to_header = str(msg.get("To", ""))
    reply_to_header = msg.get("Reply-To")
    subject = str(msg.get("Subject", ""))
    date_str = str(msg.get("Date", ""))
    message_id = str(msg.get("Message-ID", ""))

    # Parse From address & display name
    sender_name, sender_email = email.utils.parseaddr(from_header)
    sender_domain = extract_domain(sender_email)

    reply_to_email = None
    reply_to_domain = None
    if reply_to_header:
        _, reply_to_email = email.utils.parseaddr(str(reply_to_header))
        reply_to_domain = extract_domain(reply_to_email)

    plain_text = ""
    html_text = ""
    cleaned_html = None
    calendar_event = None
    attachments = []

    if msg.is_multipart():
        for part in msg.walk():
            content_type = part.get_content_type()
            disposition = str(part.get("Content-Disposition", ""))

            # Handle calendar attachments or direct calendar parts
            if content_type == "text/calendar":
                payload = part.get_payload(decode=True)
                if payload:
                    ics_str = payload.decode("utf-8", errors="replace")
                    calendar_event = parse_and_validate_ics(ics_str)
                    attachments.append({
                        "filename": part.get_filename() or "invite.ics",
                        "content_type": content_type,
                        "size": len(payload),
                    })
            elif "attachment" in disposition:
                filename = part.get_filename() or "unnamed_attachment"
                payload = part.get_payload(decode=True) or b""
                attachments.append({
                    "filename": filename,
                    "content_type": content_type,
                    "size": len(payload),
                })
            elif content_type == "text/plain":
                payload = part.get_payload(decode=True)
                if payload:
                    plain_text += payload.decode("utf-8", errors="replace") + "\n"
            elif content_type == "text/html":
                payload = part.get_payload(decode=True)
                if payload:
                    html_text += payload.decode("utf-8", errors="replace") + "\n"
    else:
        content_type = msg.get_content_type()
        payload = msg.get_payload(decode=True) or b""
        decoded_str = payload.decode("utf-8", errors="replace")
        if content_type == "text/html":
            html_text = decoded_str
        elif content_type == "text/calendar":
            calendar_event = parse_and_validate_ics(decoded_str)
        else:
            plain_text = decoded_str

    if html_text:
        cleaned_html = parse_and_clean_html(html_text)

    return ParsedEmail(
        sender=sender_email,
        sender_name=sender_name,
        sender_domain=sender_domain,
        recipient=to_header,
        reply_to=reply_to_email,
        reply_to_domain=reply_to_domain,
        subject=subject,
        date_str=date_str,
        message_id=message_id,
        plain_text_body=plain_text.strip(),
        html_body=html_text.strip(),
        cleaned_html=cleaned_html,
        calendar_event=calendar_event,
        headers=headers,
        attachments=attachments,
    )
