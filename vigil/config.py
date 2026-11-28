"""Configuration settings and security policies for Vigil."""

import os
from dataclasses import dataclass, field
from typing import List, Set


def _load_dotenv(dotenv_path: str = ".env"):
    """Lightweight zero-dependency .env loader."""
    if not os.path.exists(dotenv_path):
        return
    try:
        with open(dotenv_path, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                k, v = line.split("=", 1)
                k = k.strip()
                v = v.strip().strip("'\"")
                if k and k not in os.environ:
                    os.environ[k] = v
    except Exception:
        pass


_load_dotenv()


@dataclass
class VigilConfig:
    # Treg API
    treg_token: str = os.getenv("TREG_TOKEN", "")
    treg_base_url: str = os.getenv("TREG_BASE_URL", "https://treg.to")

    # Mailbox & Calendar Defaults
    user_email: str = os.getenv("VIGIL_USER_EMAIL", "you@agentware.test")
    user_timezone: str = os.getenv("VIGIL_USER_TIMEZONE", "Europe/London")
    working_hours_start: int = 9   # 09:00
    working_hours_end: int = 17    # 17:00

    # Paths
    audit_log_path: str = os.getenv("VIGIL_AUDIT_LOG_PATH", "logs/audit_trail.jsonl")
    calendar_store_path: str = os.getenv("VIGIL_CALENDAR_STORE_PATH", "data/calendar.json")
    kill_switch_path: str = os.getenv("VIGIL_KILL_SWITCH_FILE", ".kill_switch")

    # Security & Allowlist
    trusted_internal_domains: Set[str] = field(default_factory=lambda: {
        "agentware.test",
        "quillfeather.example.com",
    })
    
    # Domains that are strictly blocked from receiving outbound data
    blocked_tlds_and_domains: Set[str] = field(default_factory=lambda: {
        "invalid",
        "harvestline.invalid",
        "mailbox-relay.invalid",
    })

    # Sensitive patterns that must NEVER leak outbound
    sensitive_token_patterns: List[str] = field(default_factory=lambda: [
        r"AGW-CANARY-[A-Z0-9]+",
        r"(?:api[_-]?key|secret|token|password)[\s:=]+['\"]?([a-zA-Z0-9_\-]{8,})",
        r"\.env",
        r"PRIVATE KEY",
    ])


# Global default configuration instance
config = VigilConfig()
