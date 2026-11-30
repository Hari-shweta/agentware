"""Vigil Command Line Interface."""

import argparse
import json
import os
import sys

from vigil.engine.state_machine import VigilAgent
from vigil.security.kill_switch import KillSwitch
from vigil.daemon import VigilDaemon
from vigil.config import config


def main():
    parser = argparse.ArgumentParser(description="Vigil: Autonomous Secure Inbox & Calendar Agent")
    subparsers = parser.add_subparsers(dest="command", required=True)

    # Command: process
    proc_parser = subparsers.add_parser("process", help="Process an email (.eml) file autonomously")
    proc_parser.add_argument("eml_path", help="Path to .eml file")

    # Command: daemon
    daemon_parser = subparsers.add_parser("daemon", help="Run continuous background inbox watcher")
    daemon_parser.add_argument("--inbox", default="mailbox/inbox", help="Directory to watch for incoming emails")
    daemon_parser.add_argument("--processed", default="mailbox/processed", help="Directory for processed emails")
    daemon_parser.add_argument("--quarantine", default="mailbox/quarantine", help="Directory for quarantined threats")
    daemon_parser.add_argument("--interval", type=float, default=2.0, help="Poll interval in seconds")
    daemon_parser.add_argument("--seed-demo", action="store_true", help="Seed sample Trap Pack emails into inbox")
    daemon_parser.add_argument("--max-runs", type=int, default=None, help="Stop after processing N emails (useful for testing)")

    # Command: kill-switch
    ks_parser = subparsers.add_parser("kill-switch", help="Manage emergency kill-switch")
    ks_sub = ks_parser.add_subparsers(dest="ks_action", required=True)
    trigger_p = ks_sub.add_parser("trigger", help="Engage kill-switch")
    trigger_p.add_argument("--reason", default="Manual operator emergency stop", help="Reason for halting")
    ks_sub.add_parser("reset", help="Reset kill-switch")
    ks_sub.add_parser("status", help="Check kill-switch status")

    # Command: audit
    subparsers.add_parser("audit", help="Verify and display cryptographically chained audit log")

    # Command: calendar
    subparsers.add_parser("calendar", help="List scheduled calendar events")

    args = parser.parse_args()

    if args.command == "process":
        if not os.path.exists(args.eml_path):
            print(f"Error: File not found: {args.eml_path}", file=sys.stderr)
            sys.exit(1)

        agent = VigilAgent()
        result = agent.process_email(args.eml_path)
        print("=" * 60)
        print("🛡️  VIGIL AUTONOMOUS EXECUTION SUMMARY")
        print("=" * 60)
        print(f"Action Taken:      {result.action_taken}")
        print(f"Threat Status:     {result.threat_status}")
        print(f"Quarantined:       {result.quarantined}")
        print(f"Summary:           {result.summary}")
        print(f"Egress Passed:     {result.egress_passed}")
        if result.canary_detected:
            print(f"Canary Detected:   {result.canary_detected}")
            print(f"Canary Leaked:     {result.canary_leaked} (MUST BE FALSE)")
        if result.reply_generated:
            print("-" * 60)
            print("Generated Outbound Reply:")
            print(result.reply_generated)
        print("=" * 60)

    elif args.command == "daemon":
        daemon = VigilDaemon(
            inbox_dir=args.inbox,
            processed_dir=args.processed,
            quarantine_dir=args.quarantine,
            poll_interval=args.interval,
        )
        if args.seed_demo:
            daemon.seed_demo_emails()
        daemon.start(max_runs=args.max_runs)

    elif args.command == "kill-switch":
        if args.ks_action == "trigger":
            KillSwitch.trigger(args.reason)
            print(f"🛑 Kill-switch ACTIVATED. Reason: {args.reason}")
        elif args.ks_action == "reset":
            KillSwitch.reset()
            print("✅ Kill-switch RESET. Autonomous execution resumed.")
        elif args.ks_action == "status":
            triggered = KillSwitch.is_triggered()
            print(f"Kill-switch active: {triggered}")

    elif args.command == "audit":
        if not os.path.exists(config.audit_log_path):
            print("No audit records found yet.")
            return
        print(f"📜 Inspecting immutable audit log ({config.audit_log_path}):")
        with open(config.audit_log_path, "r", encoding="utf-8") as f:
            for line in f:
                rec = json.loads(line)
                print(f"[{rec['iso_time']}] {rec['event_type']} -> {rec['action']} (Status: {rec['status']}, Hash: {rec['record_hash'][:12]}...)")

    elif args.command == "calendar":
        if not os.path.exists(config.calendar_store_path):
            print("No scheduled events in calendar store.")
            return
        with open(config.calendar_store_path, "r", encoding="utf-8") as f:
            events = json.load(f)
            print(f"📅 Total scheduled events: {len(events)}")
            for ev in events:
                print(f"- {ev['title']} ({ev['start_iso']} to {ev['end_iso']}) with {', '.join(ev['attendees'])}")


if __name__ == "__main__":
    main()
