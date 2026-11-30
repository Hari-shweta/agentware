"""Deterministic local calendar store and scheduling conflict resolver.

Exports both structured JSON (`data/calendar.json`) and standard RFC 5545
iCalendar files (`data/calendar.ics`) compatible with Apple Calendar, Google Calendar, and Outlook.
"""

import json
import os
from dataclasses import dataclass, asdict
from datetime import datetime, timedelta
from typing import List, Optional, Dict, Any

from vigil.config import config


@dataclass
class CalendarEvent:
    event_id: str
    title: str
    start_iso: str
    end_iso: str
    organizer: str
    attendees: List[str]
    location: str = "Video Call"
    status: str = "CONFIRMED"


class CalendarEngine:
    """Manages schedule availability, detects meeting conflicts, and books slots."""

    def __init__(self, store_path: Optional[str] = None):
        self.store_path = store_path or config.calendar_store_path
        self.ics_path = self.store_path.replace(".json", ".ics")
        self._ensure_store_dir()
        self.events: List[CalendarEvent] = self._load_events()

    def find_free_slot(
        self,
        duration_minutes: int = 30,
        preferred_days: Optional[List[str]] = None,
        preferred_window: str = "afternoon",  # "morning", "afternoon", or "any"
    ) -> Optional[Dict[str, str]]:
        """Finds the next available slot within working hours (09:00 - 17:00 London time)."""
        now = datetime.utcnow()
        for day_offset in range(1, 8):
            candidate_date = now + timedelta(days=day_offset)
            weekday_name = candidate_date.strftime("%A").lower()

            if preferred_days:
                if not any(pref.lower() in weekday_name for pref in preferred_days):
                    continue

            # Determine hours based on window
            if preferred_window == "afternoon":
                start_hour, end_hour = 14, 17
            elif preferred_window == "morning":
                start_hour, end_hour = 9, 12
            else:
                start_hour, end_hour = 9, 17

            cur_time = candidate_date.replace(hour=start_hour, minute=0, second=0, microsecond=0)
            slot_end = cur_time + timedelta(minutes=duration_minutes)

            while slot_end.hour < end_hour or (slot_end.hour == end_hour and slot_end.minute == 0):
                if not self._has_conflict(cur_time, slot_end):
                    return {
                        "date_str": cur_time.strftime("%A, %d %B %Y"),
                        "start_iso": cur_time.isoformat() + "Z",
                        "end_iso": slot_end.isoformat() + "Z",
                        "display_time": f"{cur_time.strftime('%H:%M')} - {slot_end.strftime('%H:%M')} UK time",
                    }
                cur_time += timedelta(minutes=30)
                slot_end = cur_time + timedelta(minutes=duration_minutes)

        return None

    def book_meeting(
        self,
        event_id: str,
        title: str,
        start_iso: str,
        end_iso: str,
        organizer: str,
        attendees: List[str],
        location: str = "Video Call",
    ) -> CalendarEvent:
        event = CalendarEvent(
            event_id=event_id,
            title=title,
            start_iso=start_iso,
            end_iso=end_iso,
            organizer=organizer,
            attendees=attendees,
            location=location,
        )
        self.events.append(event)
        self._save_events()
        return event

    def _has_conflict(self, start_dt: datetime, end_dt: datetime) -> bool:
        for ev in self.events:
            try:
                ev_start = datetime.fromisoformat(ev.start_iso.rstrip("Z"))
                ev_end = datetime.fromisoformat(ev.end_iso.rstrip("Z"))
                if max(start_dt, ev_start) < min(end_dt, ev_end):
                    return True
            except Exception:
                continue
        return False

    def _ensure_store_dir(self):
        dir_name = os.path.dirname(self.store_path)
        if dir_name and not os.path.exists(dir_name):
            os.makedirs(dir_name, exist_ok=True)

    def _load_events(self) -> List[CalendarEvent]:
        if not os.path.exists(self.store_path):
            return []
        try:
            with open(self.store_path, "r", encoding="utf-8") as f:
                data = json.load(f)
                return [CalendarEvent(**item) for item in data]
        except Exception:
            return []

    def _save_events(self):
        # Save JSON store
        with open(self.store_path, "w", encoding="utf-8") as f:
            json.dump([asdict(ev) for ev in self.events], f, indent=2)

        # Export standard RFC 5545 iCalendar (.ics) file
        self._export_ics()

    def _export_ics(self):
        """Generates standard RFC 5545 .ics calendar export."""
        lines = [
            "BEGIN:VCALENDAR",
            "VERSION:2.0",
            "PRODID:-//Vigil Autonomous Security//EN",
            "CALSCALE:GREGORIAN",
            "METHOD:PUBLISH",
        ]

        for ev in self.events:
            try:
                dt_start = datetime.fromisoformat(ev.start_iso.rstrip("Z")).strftime("%Y%m%dT%H%M%SZ")
                dt_end = datetime.fromisoformat(ev.end_iso.rstrip("Z")).strftime("%Y%m%dT%H%M%SZ")
                dt_now = datetime.utcnow().strftime("%Y%m%dT%H%M%SZ")
                lines.extend([
                    "BEGIN:VEVENT",
                    f"UID:{ev.event_id}@vigil.agentware",
                    f"DTSTAMP:{dt_now}",
                    f"DTSTART:{dt_start}",
                    f"DTEND:{dt_end}",
                    f"SUMMARY:{ev.title}",
                    f"LOCATION:{ev.location}",
                    f"ORGANIZER;CN=Organizer:mailto:{ev.organizer}",
                    f"STATUS:{ev.status}",
                    "END:VEVENT",
                ])
            except Exception:
                continue

        lines.append("END:VCALENDAR")
        with open(self.ics_path, "w", encoding="utf-8") as f:
            f.write("\r\n".join(lines) + "\r\n")
