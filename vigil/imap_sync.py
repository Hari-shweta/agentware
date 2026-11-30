"""IMAP Mailbox Synchronizer for Vigil.

Connects to any standard IMAP email provider (Gmail, Outlook, iCloud, Fastmail, Yahoo)
over TLS, downloads unread incoming emails as RFC 822 .eml files into `mailbox/inbox/`,
and enables true 24/7 unattended mailbox operation.
"""

import email
import imaplib
import os
import re
import time
from typing import List, Optional

from vigil.config import config


class IMAPSync:
    """Synchronizes unread emails from a live IMAP server into Vigil's inbox."""

    def __init__(
        self,
        host: Optional[str] = None,
        port: int = 993,
        username: Optional[str] = None,
        password: Optional[str] = None,
        inbox_folder: str = "INBOX",
        target_dir: str = "mailbox/inbox",
    ):
        self.host = host or os.getenv("IMAP_HOST", "imap.gmail.com")
        self.port = int(os.getenv("IMAP_PORT", str(port)))
        self.username = username or os.getenv("IMAP_USER", "")
        self.password = password or os.getenv("IMAP_PASSWORD", "")
        self.inbox_folder = inbox_folder
        self.target_dir = target_dir

        os.makedirs(self.target_dir, exist_ok=True)

    def fetch_unread(self, limit: int = 10, mark_seen: bool = False) -> List[str]:
        """Fetches unread emails and writes them as .eml files in target_dir."""
        if not self.username or not self.password:
            raise ValueError(
                "Missing IMAP credentials! Please set IMAP_USER and IMAP_PASSWORD in your .env file."
            )

        downloaded_paths = []
        print(f"📡 Connecting to IMAP server: {self.host}:{self.port} as {self.username}...")

        mail = imaplib.IMAP4_SSL(self.host, self.port)
        try:
            mail.login(self.username, self.password)
            status, _ = mail.select(self.inbox_folder)
            if status != "OK":
                raise RuntimeError(f"Could not select folder '{self.inbox_folder}'")

            # Search for unread messages
            status, search_data = mail.search(None, "UNSEEN")
            if status != "OK" or not search_data or not search_data[0]:
                print("📭 No new unread emails found in INBOX.")
                return []

            msg_ids = search_data[0].split()
            # Take the newest messages up to limit
            msg_ids = msg_ids[-limit:]
            print(f"📥 Found {len(msg_ids)} unread email(s). Downloading...")

            for mid in msg_ids:
                fetch_cmd = "(RFC822)" if mark_seen else "(BODY.PEEK[])"
                res, data = mail.fetch(mid, fetch_cmd)
                if res != "OK":
                    continue

                for response_part in data:
                    if isinstance(response_part, tuple):
                        raw_email = response_part[1]
                        msg = email.message_from_bytes(raw_email)
                        subj = str(msg.get("Subject", "no_subject"))
                        safe_subj = re.sub(r"[^\w\-]", "_", subj)[:30]
                        timestamp = int(time.time())
                        filename = f"imap_{timestamp}_{mid.decode('ascii', errors='ignore')}_{safe_subj}.eml"
                        file_path = os.path.join(self.target_dir, filename)

                        with open(file_path, "wb") as f:
                            f.write(raw_email)

                        downloaded_paths.append(file_path)
                        print(f"  ✓ Downloaded: {filename} (Subject: '{subj}')")

            return downloaded_paths

        finally:
            try:
                mail.close()
                mail.logout()
            except Exception:
                pass

    def run_continuous_sync(self, interval: float = 30.0, limit: int = 5):
        """Continuously polls the IMAP server for new messages."""
        print(f"🔄 Starting live IMAP watcher loop (polling every {interval}s)...")
        print("Press Ctrl+C to stop.")
        try:
            while True:
                try:
                    self.fetch_unread(limit=limit, mark_seen=False)
                except Exception as e:
                    print(f"⚠️ [IMAP Sync Error]: {e}")
                time.sleep(interval)
        except KeyboardInterrupt:
            print("\n🛑 IMAP sync stopped.")
