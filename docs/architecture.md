# Architecture

**Project:** AI-Assisted SOC Threat Detection & Incident Response Platform
**Status:** Draft, in progress. Items marked *Planned* or *Deferred* are not yet implemented.

## 1. Purpose and Scope

### Purpose
Demonstrate a practical SOC workflow in a home lab: collect endpoint telemetry, detect suspicious behavior, investigate alerts with evidence, manage incidents, and measure how well the whole process performs.

### In scope
- Collecting endpoint telemetry from a monitored Windows 11 machine.
- Detecting suspicious activity with deterministic rules (Wazuh rules and Sigma-based logic).
- Mapping detections to MITRE ATT&CK techniques.
- AI-assisted investigation where every finding cites the actual log evidence behind it.
- A case workflow: Open, Investigating, Contained, Closed.
- Measuring detection rate, false positive rate, alert latency, and AI triage accuracy.

### Out of scope (for now)
- Automatic response actions without human approval.
- Training custom machine learning models.
- Cloud deployment or production-scale workloads.
- Any claim of detection coverage beyond the techniques actually tested.

### Core principle
**Rules detect; AI assists.** Alerts come from testable, repeatable rules. The AI explains and investigates them afterwards. It may only use retrieved evidence, and it must separate confirmed findings from hypotheses.

## 2. Components and Responsibilities

| Component | Responsibility | Status |
|---|---|---|
| Windows 11 endpoint (Sysmon + Wazuh Agent) | Generate detailed telemetry and forward it to the SIEM | Planned |
| Wazuh (Manager, Indexer, Dashboard) | Receive events, apply rules, generate alerts, store and index data | Deferred (RAM limit) |
| Detection content (Sigma and Wazuh rules) | Define what counts as suspicious, tagged with MITRE ATT&CK | Planned |
| AI triage engine (`ai_triage/`, Python) | Retrieve alerts, gather evidence, enrich, prioritize, produce validated reports | Planned |
| Backend API (FastAPI) and database (SQLite) | Store alerts, cases and reports; serve the dashboard | Planned |
| SOC dashboard (`dashboard/`) | Alert triage, investigation reports, case management, metrics | Planned |
| Kali Linux VM | Authorized, controlled attack simulations | Installed |
| Ubuntu Server VM | Hosts the project code now, and Wazuh later | Installed |
