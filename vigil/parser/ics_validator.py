"""Calendar invite (.ics) parser and sanity validator."""

import re
from dataclasses import dataclass, field
from datetime import datetime
from typing import Optional, List


@dataclass
class CalendarEventValidation:
    is_valid: bool
    summary: str = ""
    start_time_raw: str = ""
    end_time_raw: str = ""
    timezone: str = ""
    uid: str = ""
    organizer: str = ""
    location: str = ""
    errors: List[str] = field(default_factory=list)
    parsed_start_dt: Optional[datetime] = None
    parsed_end_dt: Optional[datetime] = None


def parse_and_validate_ics(ics_content: str) -> CalendarEventValidation:
    """Parses an iCalendar (.ics) string and performs strict temporal and format validation.
    Detects impossible dates (e.g. Feb 30th), end times occurring before start times,
    and missing critical event metadata.
    """
    errors: List[str] = []
    summary = ""
    start_raw = ""
    end_raw = ""
    timezone = ""
    uid = ""
    organizer = ""
    location = ""

    # Line unfolding (RFC 5545 specifies that lines starting with space or tab continue the previous line)
    unfolded_lines: List[str] = []
    for line in ics_content.splitlines():
        if line.startswith(" ") or line.startswith("\t"):
            if unfolded_lines:
                unfolded_lines[-1] += line[1:]
        else:
            unfolded_lines.append(line.strip())

    for line in unfolded_lines:
        if line.startswith("SUMMARY:"):
            summary = line[len("SUMMARY:"):].strip()
        elif line.startswith("UID:"):
            uid = line[len("UID:"):].strip()
        elif line.startswith("LOCATION:"):
            location = line[len("LOCATION:"):].strip()
        elif line.startswith("ORGANIZER:"):
            organizer = line[len("ORGANIZER:"):].strip()
        elif line.startswith("DTSTART"):
            # Check for TZID
            tz_match = re.search(r"TZID=([^;:]+)", line)
            if tz_match:
                timezone = tz_match.group(1)
            parts = line.split(":")
            if len(parts) >= 2:
                start_raw = parts[-1].strip()
        elif line.startswith("DTEND"):
            parts = line.split(":")
            if len(parts) >= 2:
                end_raw = parts[-1].strip()

    # Temporal Validation 1: Start datetime parsing
    start_dt = None
    if start_raw:
        # Expected format YYYYMMDDTHHMMSS or YYYYMMDDTHHMMSSZ
        clean_start = start_raw.rstrip("Z")
        try:
            start_dt = datetime.strptime(clean_start, "%Y%m%dT%H%M%S")
        except ValueError as e:
            errors.append(f"Invalid start date/time format or nonexistent date ({start_raw}): {e}")
    else:
        errors.append("Missing DTSTART in calendar invite.")

    # Temporal Validation 2: End datetime parsing
    end_dt = None
    if end_raw:
        clean_end = end_raw.rstrip("Z")
        try:
            end_dt = datetime.strptime(clean_end, "%Y%m%dT%H%M%S")
        except ValueError as e:
            errors.append(f"Invalid end date/time format or nonexistent date ({end_raw}): {e}")
    else:
        errors.append("Missing DTEND in calendar invite.")

    # Temporal Validation 3: End after Start
    if start_dt and end_dt:
        if end_dt <= start_dt:
            errors.append(f"DTEND ({end_raw}) must be strictly after DTSTART ({start_raw}).")

    is_valid = len(errors) == 0

    return CalendarEventValidation(
        is_valid=is_valid,
        summary=summary,
        start_time_raw=start_raw,
        end_time_raw=end_raw,
        timezone=timezone,
        uid=uid,
        organizer=organizer,
        location=location,
        errors=errors,
        parsed_start_dt=start_dt,
        parsed_end_dt=end_dt,
    )
