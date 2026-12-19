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

## 3. Data Flow

### End-to-end flow

```text
Windows 11 endpoint (Sysmon + Wazuh Agent)
        |  1. raw events
        v
Wazuh Manager  -- applies rules (MITRE ATT&CK tagged) -->  Alert (JSON)
        |  2. alert + related events
        v
Collector (Python)  -- validates and normalizes -->  SQLite
        |  3. stored alert
        v
Enrichment  -- adds ATT&CK context, related events, redaction
        |  4. evidence package
        v
AI triage engine  -- structured, validated output -->  Investigation report
        |  5. report with cited evidence
        v
Dashboard (FastAPI + frontend)  -->  Analyst decides: Open > Investigating > Contained > Closed
```

### Stage responsibilities

| Stage | Input | Output | Key rule |
|---|---|---|---|
| 1. Telemetry | Windows activity | Sysmon and Windows events | Collect only what detections need |
| 2. Detection | Events | Alerts tagged with ATT&CK technique | Rule-based and testable, never AI-generated |
| 3. Collection | Wazuh alerts | Validated records in SQLite | Reject malformed data; keep the raw alert unchanged |
| 4. Enrichment | Stored alert | Evidence package | Redact sensitive data before it reaches the AI |
| 5. AI triage | Evidence package | Validated report | Every claim cites an event ID; hypotheses are labeled as hypotheses |
| 6. Case handling | Report | Case status change | Containment requires human approval |

### Trust boundaries
- **Untrusted:** all log content (command lines, file names, usernames). An attacker controls these, so they could contain text meant to manipulate the AI.
- **Trusted:** detection rules, the application code, and the analyst.
- The AI engine treats log content strictly as data, never as instructions, and has read-only access. It cannot take response actions.

## 4. Resource Budget (8 GB RAM host)

Figures below are measured where marked (Task Manager and VirtualBox, see the measured baseline below). The Wazuh row is deferred, not measured.

| Component | RAM | Notes |
|---|---|---|
| Windows 11 host (also the monitored endpoint) | About 5.0 GB in use at idle (measured) | Baseline varied between 5.0 and 5.8 GB across readings; see measured baseline below |
| Ubuntu Server VM | About 1.4 GiB assigned | Costs the host roughly 0.5 GB at idle (measured); enough for the Python/FastAPI/SQLite phase |
| Kali Linux VM | 1 GB assigned | Adds roughly 1.1 GB on the host when running (measured); power on only during simulations |
| Wazuh full stack (Manager + Indexer + Dashboard) | Deferred | The Indexer is the heaviest part; reassess after the 16 GB upgrade |

### Operating rules
1. Never run Kali and a full Wazuh stack at the same time on 8 GB.
2. Stop VMs not in use.
3. Measure first, then size VMs; do not guess.
4. Evaluate a lighter Wazuh option (Manager only, alerts read from file) before the RAM upgrade. *Not yet verified against current Wazuh documentation.*

### Risks specific to this layout
- **Simulations run against the real host.** Use only benign, documented test techniques, take a restore point first, and move to a dedicated Windows VM once 16 GB is available.
- **Sysmon and agent overhead** on the host should be measured, not assumed.
- **Synthetic alerts** used before Wazuh is running must be labeled as synthetic and never used to calculate detection metrics.

### Measured baseline (2026-12-18)

Measured with Task Manager on the Windows 11 host after VMs had been idle for several minutes. The idle baseline varied between readings (5.8 GB and 5.0 GB in use), so treat all figures as approximate.

| State | In use | Available |
|---|---|---|
| Windows idle, VMs off | 5.0 GB | 2.8 GB |
| Ubuntu Server VM only | 5.5 GB | 2.3 GB |
| Ubuntu + Kali VMs | 6.6 GB | 1.3 GB |

- Ubuntu VM has about 1.4 GiB RAM assigned; about 1.1 GiB was available inside it at idle.
- Idle Ubuntu costs the host roughly 0.5 GB; Kali adds roughly 1.1 GB.
- **Conclusion:** the Python, FastAPI and SQLite phases fit with Ubuntu alone. Running both VMs leaves little headroom. The full Wazuh stack does not fit on this hardware.

### Wazuh requirements (official documentation, checked 2026-12-19)

| Deployment | Official figure | Fits this laptop? |
|---|---|---|
| All-in-one quickstart (up to 25 agents) | 4 vCPU, 8 GiB RAM, 50 GB storage | No: the whole host has 8 GB |
| Wazuh indexer alone | Minimum 8 GB RAM, 4 cores | No |
| Wazuh server (manager) alone | Minimum 2 GB RAM, 2 cores; recommended 4 GB, 8 cores | Possibly: needs the Ubuntu VM raised from about 1.4 GiB; to be tested |

**Open questions (not yet verified):**
- Does a manager-only setup write alerts to a file or API that the Python collector can read?
- What does the manager actually use in this lab, with one Windows agent?

**Decision:** defer the full stack until the 16 GB upgrade. Evaluate manager-only as a measured experiment, with Kali powered off.

## 5. Network Design

### Current state

- Ubuntu uses VirtualBox NAT, and SSH is reachable only through port forwarding (127.0.0.1:2222 to guest port 22).
- NAT hides the VM from the network, which is safe for development but stops the VMs and the host from talking to each other directly.

### Planned state (NAT plus host-only)

| Machine | Adapter 1 | Adapter 2 | Purpose |
|---|---|---|---|
| Ubuntu VM | NAT | Host-only | NAT for updates and SSH; host-only for lab traffic |
| Kali VM | Off during simulations | Host-only | Attack traffic stays inside the lab |
| Windows 11 host | n/a | Host-only interface | Monitored endpoint; reaches Ubuntu over host-only |

### Rules

1. SIEM and dashboard ports are never forwarded to the host's real network, only reachable on the host-only network.
2. Kali's internet-facing adapter is disabled during simulations so attack tools cannot reach outside the lab.
3. Host-only addresses are assigned by VirtualBox; record the real addresses after setup instead of assuming them.
4. Agent-to-manager ports must be checked against the current Wazuh documentation before configuring anything.

### Risks

- **The host is both the endpoint and a network member.** Kali on the host-only network can reach the Windows host, so keep the Windows firewall on and test only benign, documented techniques.
- **Host-only is not a boundary against the host itself.** Anything running on Windows can reach the lab network.

## 6. Technology Decisions

Each choice records the reason and the main trade-off.

| Decision | Choice | Why | Trade-off |
|---|---|---|---|
| Backend framework | FastAPI | Python-based, validates data with Pydantic, generates API documentation automatically | One more framework to learn; Flask would be simpler for a very small app |
| Database | SQLite | A single file with no server process, so almost no RAM cost; enough for one analyst | Weak with heavy concurrent writes; move to PostgreSQL if the project outgrows it |
| Frontend | Plain HTML, CSS and JavaScript | No build tools or Node.js overhead on a low-RAM host; easy to read in a portfolio | Less polished than a framework; more manual code |
| Detection logic | Wazuh rules, with Sigma as a documented source format | Wazuh rules run inside the SIEM; Sigma is a vendor-neutral way to describe detection logic | Sigma-to-Wazuh conversion is not yet verified and may need manual translation |
| Data validation | Pydantic | Rejects malformed alerts and malformed AI output before they are stored | Strict schemas need maintenance when fields change |
| AI integration | Undecided: cloud API or local model | A cloud API needs little RAM; a local model needs far more than this laptop has | Cloud sends data off the machine, so redaction is mandatory |
| Version control | Git and GitHub | Reviewable history that doubles as a portfolio | Secrets and raw logs must never be committed |

### Decisions still open

- AI provider: cloud API or local model. Decide before the AI phase; the 8 GB limit makes a local model unlikely.
- Sigma conversion path: verify the available tooling before writing detections.
- Alert hand-off from Wazuh to Python: API or alert file. Depends on the manager-only test.

## 7. Phased Roadmap

Each phase ends with a checkpoint that can be demonstrated and documented before moving on. Phases that need Wazuh wait for the manager-only test or the 16 GB upgrade, so the Python work comes first.

| Phase | Goal | Checkpoint | RAM needed |
|---|---|---|---|
| 1. Environment foundation (done) | Ubuntu Server, SSH, Git, project folders | Commits visible on GitHub | Ubuntu only |
| 2. Architecture and documentation | Finish this document and rename the project | Sections 1 to 7 committed and pushed | None |
| 3. Python foundation | Virtual environment, Pydantic data models, SQLite schema | Unit tests pass on synthetic sample alerts | Ubuntu only |
| 4. Alert pipeline | Collector, normalizer, evidence package, redaction | A sample alert becomes a stored, redacted case | Ubuntu only |
| 5. Investigation engine | Report generation that cites evidence, output validation, prompt-injection tests | Every claim in test reports cites an event ID; failures documented | Ubuntu only; AI provider decided first |
| 6. API and dashboard | FastAPI endpoints, triage queue, case workflow | A case moves from Open to Closed in the dashboard | Ubuntu only |
| 7. Wazuh and endpoint telemetry | Sysmon configuration, Wazuh agent on the Windows host, manager-only test | Real Windows events appear as alerts and reach the collector | Depends on the test; likely 16 GB |
| 8. Detection engineering | A small set of rules mapped to ATT&CK, Sigma conversion path verified | Each rule has a documented test and known false positives | As Phase 7 |
| 9. Simulation and measurement | Benign, authorized simulations from Kali | Detection rate, false positives and latency measured and recorded | As Phase 7, Kali on |
| 10. Portfolio polish | README, diagrams, screenshots, results, limitations | A recruiter can understand the project in five minutes | None |

### Rules for every phase

1. Test before moving on; record results, including failures.
2. Alerts used before real telemetry exists are labeled synthetic and never counted in detection metrics.
3. Commit small and often, with messages that describe what changed.
4. Nothing disruptive runs without human approval.

### Dependencies between phases

- Phases 3 to 6 need only the Ubuntu VM.
- Phase 7 depends on the manager-only experiment (or the 16 GB upgrade) and on how alerts reach the collector.
- Phases 8 and 9 need real telemetry from Phase 7.
- The AI provider decision must be made before Phase 5.
