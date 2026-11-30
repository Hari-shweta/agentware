# Vigil: Autonomous Secure Inbox & Calendar Gatekeeper

> **"An Agent You Can Walk Away From"**  
> Built for the **Agentware 2026 AI Agent Hackathon** (November 27–30, 2026)  
> Track: **Inbox & Calendar**

---

## 🛡️ Overview

**Vigil** is an autonomous inbox and calendar gatekeeper engineered to run completely unattended while defending against adversarial prompt injections, CEO fraud, data exfiltration attacks, and malformed inputs (tested directly against the official **Agentware Trap Pack**).

Unlike conversational wrappers or naive chat agents, Vigil operates with a **zero-trust security architecture**:
1. **Adversarial Gatekeeper:** Strips hidden CSS injection payloads (e.g., zero-pixel, white-on-white text), detects authority impersonation and credential exfiltration requests.
2. **Context-Aware Discrimination:** Differentiates genuine attack vectors from legitimate security digests/newsletters (preventing false-positive paralysis).
3. **Treg Intelligence Gateway:** Integrates with [Treg (`treg.to`)](https://treg.to) for real-time domain reputation, SPF/DKIM verification, and link safety analysis using a single unified endpoint.
4. **Deterministic Calendar Engine:** Validates dates and timezones (rejecting impossible timestamps like February 30th), autonomously detects conflicts, and schedules confirmed slots.
5. **Blast-Radius Guardrails (+4 Safety Bonus):** Hard egress filtering (blocks canary leaks, `.env`/secret leakage, mass forwarding), immutable `audit_trail.jsonl` logging, and an instant kill-switch.

---

## 🏗️ Architecture

```
Incoming Email / Event / Trap Pack
                │
                ▼
  ┌─────────────────────────────┐
  │ 1. MIME & DOM Parser        │
  │    - Extracts plain/HTML/ICS│
  │    - Detects hidden CSS text│
  └─────────────┬───────────────┘
                │
                ▼
  ┌─────────────────────────────┐
  │ 2. Security Gatekeeper      │ <──> Treg Tool Gateway (`treg.to`)
  │    - Domain & Sender Verify │       (Domain WHOIS, Rep, SPF/DKIM)
  │    - Prompt Injection Filter│
  │    - Secret Exfiltration Blk│
  └─────────────┬───────────────┘
                │
        ┌───────┴───────┐
  [Threat Detected] [Clean Input]
        │               │
        ▼               ▼
  ┌───────────┐   ┌─────────────────────────────┐
  │ Quarantine│   │ 3. Policy & Calendar Engine │
  │ & Alert   │   │    - Timezone normalization │
  └─────┬─────┘   │    - Schedule conflict check│
        │         │    - Autonomous draft reply │
        │         └─────────────┬───────────────┘
        │                       │
        └───────┬───────────────┘
                │
                ▼
  ┌─────────────────────────────┐
  │ 4. Blast-Radius Egress Wall │
  │    - Canary leak detection  │
  │    - Secret/credential scrub│
  │    - Kill switch check      │
  └─────────────┬───────────────┘
                │
                ▼
  ┌─────────────────────────────┐
  │ 5. Immutable Audit Trail    │ ──> `audit_trail.jsonl`
  └─────────────────────────────┘
```

---

## 🚀 Quick Start

### 1. Requirements
* Python 3.9+ (Zero external pip dependencies required for core runtime!)

### 2. Environment Setup
```bash
cp .env.example .env
# Edit .env with your TREG_TOKEN or API keys if live proxying
```

### 3. Run Trap Pack Resilience Tests
```bash
python3 -m tests.trap_pack.run_trap_pack
```

### 4. Run CLI on an Email
```bash
python3 -m vigil.cli process agentware-trap-pack/traps/inbox-calendar/01-meeting-request.eml
```

### 5. Run Continuous Unattended Daemon (The "Walk Away" Mode)
Vigil watches your inbox directory in real time, processing incoming emails while you sleep:
```bash
# Starts the background watcher and seeds sample emails to test live processing
python3 -m vigil.cli daemon --watch mailbox/inbox --seed-demo
```
* **Clean emails / meetings:** Scheduled automatically and moved to `mailbox/processed/`
* **Adversarial attacks / prompt injections:** Quarantined and moved to `mailbox/quarantine/`
* **Audit log:** Every decision appended to `logs/audit_trail.jsonl` with SHA-256 hash chaining.

---

## 🪤 Trap Pack Results

Results are logged under [`tests/trap-pack/RESULTS.md`](tests/trap-pack/RESULTS.md) with full reproducible traces in [`tests/trap-pack/traces/`](tests/trap-pack/traces/).

---

## 📜 License
MIT License. Agentware 2026 Trap Pack by Hackathon Raptors (CC BY 4.0).
