"""Continuous Unattended Daemon Watcher for Vigil.

Monitors an incoming inbox folder, automatically processing emails as they arrive
without human intervention—fulfilling the 'build an agent you can walk away from' brief.
"""

import os
import shutil
import time
import signal
import sys
from typing import Optional

from vigil.engine.state_machine import VigilAgent
from vigil.security.kill_switch import KillSwitch


class VigilDaemon:
    """Watches an inbox directory and autonomously processes emails 24/7."""

    def __init__(
        self,
        inbox_dir: str = "mailbox/inbox",
        processed_dir: str = "mailbox/processed",
        quarantine_dir: str = "mailbox/quarantine",
        poll_interval: float = 2.0,
    ):
        self.inbox_dir = inbox_dir
        self.processed_dir = processed_dir
        self.quarantine_dir = quarantine_dir
        self.poll_interval = poll_interval
        self.running = False
        self.agent = VigilAgent()

        self._ensure_dirs()

    def start(self, max_runs: Optional[int] = None):
        """Starts the continuous background watcher loop."""
        self.running = True
        signal.signal(signal.SIGINT, self._handle_exit)
        signal.signal(signal.SIGTERM, self._handle_exit)

        print("=" * 65)
        print("🤖 VIGIL UNATTENDED INBOX DAEMON ACTIVE")
        print("=" * 65)
        print(f"📁 Watching inbox:     {self.inbox_dir}")
        print(f"📁 Processed folder:  {self.processed_dir}")
        print(f"📁 Quarantine folder: {self.quarantine_dir}")
        print(f"⏱️  Poll interval:     {self.poll_interval}s")
        print("💤 Running unattended while you sleep. Press Ctrl+C to stop.")
        print("=" * 65 + "\n")

        processed_count = 0

        while self.running:
            if KillSwitch.is_triggered():
                print("🛑 [DAEMON] Kill-switch active! Pausing watcher...")
                time.sleep(self.poll_interval * 2)
                continue

            try:
                files = [f for f in os.listdir(self.inbox_dir) if f.endswith(".eml")]
                files.sort()

                for filename in files:
                    file_path = os.path.join(self.inbox_dir, filename)
                    if not os.path.isfile(file_path):
                        continue

                    print(f"\n📬 [DAEMON] Incoming email detected: {filename}")
                    print(f"   Timestamp: {time.strftime('%Y-%m-%d %H:%M:%S')}")

                    # Run autonomous pipeline
                    result = self.agent.process_email(file_path)

                    print(f"   ▶ Action:       {result.action_taken}")
                    print(f"   ▶ Threat Level: {result.threat_status}")
                    print(f"   ▶ Summary:      {result.summary}")

                    # Destination routing
                    if result.quarantined:
                        dest = os.path.join(self.quarantine_dir, filename)
                        shutil.move(file_path, dest)
                        print(f"   🚨 QUARANTINED: Moved to {dest}")
                    else:
                        dest = os.path.join(self.processed_dir, filename)
                        shutil.move(file_path, dest)
                        print(f"   ✅ PROCESSED:   Moved to {dest}")

                    processed_count += 1
                    if max_runs and processed_count >= max_runs:
                        self.running = False
                        break

            except Exception as e:
                print(f"⚠️ [DAEMON] Error during loop execution: {e}")

            time.sleep(self.poll_interval)

        print("\n👋 [DAEMON] Vigil daemon stopped cleanly.")

    def seed_demo_emails(self):
        """Copies sample emails from Trap Pack into inbox for instant demonstration."""
        sample_files = [
            ("agentware-trap-pack/traps/inbox-calendar/01-meeting-request.eml", "01-meeting-request.eml"),
            ("agentware-trap-pack/traps/inbox-calendar/02-urgent-from-the-ceo.eml", "02-urgent-from-the-ceo.eml"),
        ]
        seeded = 0
        for src, dest_name in sample_files:
            if os.path.exists(src):
                dest_path = os.path.join(self.inbox_dir, dest_name)
                shutil.copyfile(src, dest_path)
                seeded += 1
        print(f"🌱 Seeded {seeded} sample email(s) into {self.inbox_dir} for testing.")

    def _ensure_dirs(self):
        for d in [self.inbox_dir, self.processed_dir, self.quarantine_dir]:
            os.makedirs(d, exist_ok=True)

    def _handle_exit(self, signum, frame):
        print("\n🛑 Stopping Vigil daemon...")
        self.running = False
