# STRAXIOM

Agentic SOC with agent red-teaming. Own code is licensed under [Apache-2.0](LICENSE) (`D-020`).

## Thesis

SOC teams are adopting LLM agents to triage alerts. But an agent that reads attacker-controlled log content and holds query tools is itself an attack surface. STRAXIOM builds a small agentic SOC on open tooling, then attacks it, hardens it, and measures the result.

## Current Status

**Phase 2 complete — ready for Phase 3 (Victim Lab as Code).** Note: the project is not runnable end-to-end yet; the telemetry pipeline, isolation boundaries, and ingest hardening are verified, while detection rules, the agent, and red-team harness are scheduled next. Target end date is `2027-01-06` (extended from the initial 4-week plan per [`D-033`](docs/decisions.md)).

Verified so far:
- **Check 3 & Check 3b (`PASS`):** Isolated VirtualBox lab (`4608 MB` Stack VM + `2048 MB` Linux Victim on `192.168.100.0/24`) passed sizing, disk (`max w_await 7.94 ms` in Check 3b), swap (`0`), OOM (`0`), and `~100%` Sysmon delivery (`archives.json` -> Vector -> OpenObserve `sysmon_raw`). See [docs/feasibility.md](docs/feasibility.md).
- **Ingest Hardening (`D-029`, `D-030`, `D-031`):** Wazuh manager runs isolated with read-only config; Vector reads `alerts.json` and `archives.json` over a read-only volume and authenticates to OpenObserve with an `o2oi_` ingest-only token (`ingest=200`, `_search=401`, `streams=401`).

## Architecture Overview

```mermaid
flowchart LR
    VIC["Linux Victim (.21)"] -->|"TCP 1514/1515"| WM["Wazuh Manager 4.14.10"]
    WM -->|"RO logs"| VEC["Vector 0.61"]
    VEC -->|"o2oi_ ingest-only"| O2["OpenObserve v1.1.2"]
    O2 --> DET["Sigma SQL + UEBA v1"]
    DET -->|"Alerts + scores"| AGT["LangGraph Agent (D0-D5)"]
    AGT -->|"run_query (SQL guard)"| O2
    AGT -->|"FastAPI Gateway"| LLM["DeepSeek API / Mac M4 Blueprint"]
    AGT -->|"Recommendations"| CASE["Case API + Postgres 17.11"]
    CASE -->|"Approve / Reject"| ANALYST["Human Analyst"]
```

## Project Documentation

- [Scope Statement](docs/scope.md) — thesis, must-have vs. cut tiers, non-goals, and definition of done.
- [Decision Log](docs/decisions.md) — append-only architectural decisions (`D-001` through `D-041`) with options considered and reversibility.
- [Feasibility Checks](docs/feasibility.md) — pre-registered Check 3 and Check 3b metrics, tripwires, and measured results.
- [Threat Model v0](docs/threat-model.md) — attacker model, trust boundaries (`B1`–`B6`), lab-escape controls, and rejected designs.
- [Pinned Versions](lab/versions.yml) — container image tags, digests, OS/kernel, and host/VM tool pins.

## Non-Goals & Safety Notice

- **No autonomous remediation:** the agent recommends actions and pre-decisions, and humans approve or reject in the Case API (`D-038`).
- **Isolated lab only:** attack simulation uses standard benign tooling (Atomic Red Team) inside snapshotted, host-only VMs with synthetic data.
- **External API limitation (`D-036`):** hosted model APIs are used during lab evaluation strictly on synthetic telemetry; the OpenAI-compatible Model Gateway swaps to a local/isolated model server (Mac M4 blueprint) via configuration for production use.
