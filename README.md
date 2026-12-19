# AlertWright: AI-Assisted SOC Threat Detection & Incident Response Platform

## Overview

An AI-assisted Security Operations Center (SOC) platform designed to support security alert investigation, threat detection, incident analysis, and evidence-based response.

The project combines SIEM capabilities, endpoint telemetry, detection engineering, and AI-assisted investigation to demonstrate practical SOC Analyst workflows.

## Project Objectives

- Collect and analyze endpoint security events.
- Detect suspicious activities using security detection rules.
- Map detected behaviors to MITRE ATT&CK.
- Assist analysts with evidence-based alert investigation.
- Generate structured incident investigation reports.
- Provide a centralized SOC dashboard.
- Evaluate detection accuracy and AI investigation quality.

## Planned Technology Stack

| Component | Technology |
|---|---|
| SIEM | Wazuh |
| Operating System | Ubuntu Server |
| Endpoint Monitoring | Wazuh Agent, Sysmon |
| Detection Engineering | Sigma, Wazuh Rules |
| Threat Framework | MITRE ATT&CK |
| AI Investigation | Python |
| Backend | FastAPI |
| Database | SQLite |
| Frontend | HTML, CSS, JavaScript |
| Version Control | Git |

## Project Architecture

The platform is planned around five major components:

1. Endpoint Telemetry Collection
2. SIEM-Based Threat Detection
3. AI-Assisted Alert Investigation
4. Incident Management and SOC Dashboard
5. Testing and Evaluation

## Project Structure

```text
alertwright/
├── docs/
├── infrastructure/
│   └── wazuh/
├── telemetry/
│   └── sysmon/
├── detections/
│   └── sigma-rules/
├── simulations/
├── ai_triage/
├── dashboard/
└── testing/
```

## Development Status

**Current Phase:** Environment Setup and Project Foundation

- [x] Ubuntu Server installation
- [x] SSH remote access
- [x] System updates
- [x] Essential development tools
- [x] Project directory structure
- [x] Git initialization
- [ ] SIEM deployment
- [ ] Endpoint telemetry integration
- [ ] Detection engineering
- [ ] AI investigation engine
- [ ] SOC dashboard
- [ ] Testing and evaluation

## Security Principles

- Evidence-based investigation.
- Human approval for response actions.
- Protection of sensitive telemetry.
- Controlled and authorized lab simulations.
- Transparent AI-generated findings.

## Disclaimer

This project is intended for educational purposes, cybersecurity research, and authorized laboratory environments.
