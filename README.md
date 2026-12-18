# STRAXIOM

Agentic SOC with agent red-teaming. Own code is licensed under [Apache-2.0](LICENSE) (`D-020`).

## Thesis

Static rules miss novel attacks while UEBA floods L2 with unusual benign alerts, so SOCs put an LLM triage agent in front of L2 to resolve context. Because that agent reads attacker-controlled logs and holds query tools, STRAXIOM builds the Sigma + UEBA + LLM triage pipeline, red-teams it across five attack categories, and proves how layered deterministic defenses (D0–D5) cut attack success without breaking benign triage utility (`D-043`).

## Current Status

**Phase 6 complete (`Gate 3 PASS`) — ready for Phase 7 (Model Gateway & Case API).** Note: the project is not runnable end-to-end yet; the isolated lab-as-code, telemetry pipeline, ingest hardening, offline Atomic Red Team runner, normalized ECS pipeline, 10 Sigma SQL detections, deterministic UEBA v1 scorer, pre-registered evaluation protocol, frozen Dataset v1, and live `B0`/`B1` baselines are verified, while the Model Gateway, Case API, LangGraph triage agent, and red-team harness are scheduled next. Target end date is `2027-01-06` (extended from the initial 4-week plan per [`D-033`](docs/decisions.md)).

Verified so far:
- **Check 3 & Check 3b (`PASS`):** Isolated VirtualBox lab (`4608 MB` Stack VM + `2048 MB` Linux Victim on `192.168.100.0/24`) passed sizing, disk (`max w_await 7.94 ms` in Check 3b), swap (`0`), OOM (`0`), and `~100%` Sysmon delivery (`archives.json` -> Vector -> OpenObserve `sysmon_raw`). See [docs/feasibility.md](docs/feasibility.md).
- **Ingest Hardening (`D-029`, `D-030`, `D-031`):** Wazuh manager runs isolated with read-only config; Vector reads `alerts.json` and `archives.json` over a read-only volume and authenticates to OpenObserve with an `o2oi_` ingest-only token (`ingest=200`, `_search=401`, `streams=401`).
- **Victim Lab as Code & Offline Attack Harness (`D-039`, `D-042`):** Clean Vagrant + Ansible rebuild (`base`, `auditd`, `sysmon`, `wazuh_agent`, `atomic_red_team`) verified offline-idempotent (`ok=40 changed=0 failed=0`), cold-boot Chrony/sensor resync (`< 1 ms`), automatic Wazuh re-enrollment, and end-to-end `lab/run-attack.ps1` execution with automatic `clean-phase3` snapshot revert.
- **Normalized ECS Pipeline (`Gate 2 PASS`):** Vector VRL transforms normalize `sysmon.linux`, `wazuh.alerts`, and `wazuh.auditd` into OpenObserve `ecs_events` (preserving `event.original`), verified by 7/7 `vector test` unit tests and live `T1053.003 #3` queryability by `threat_technique_id = 'T1053.003'`. See [docs/schema.md](docs/schema.md).
- **Detection-as-Code & UEBA v1 (`D-037`, `D-044`):** Custom OpenObserve DataFusion SQL backend on pinned `pySigma 2.4.0` + `straxiom_ecs_pipeline`, 10 Sigma 2.0 rules across 6 ATT&CK tactics (including Sigma v2 `event_count` SSH brute-force correlation), 10/10 live OpenObserve `v1.1.2` fixture evaluation PASS (`TP=20, FP=0, FN=0, TN=24`), deterministic runner emitting alerts to OpenObserve `alerts` via `O2_INGEST_TOKEN`, and pure-Python deterministic UEBA v1 scorer (`ueba_lookup`, 10/10 unit tests PASS).
- **Evaluation Protocol, Dataset v1 & `B0`/`B1` Baselines (`Gate 3 PASS`):** Pre-registered [docs/evaluation.md](docs/evaluation.md) + Stack disk safeguard (`max_output_size=100M` + `eval/scripts/check-stack-disk.sh`); collected 28 independent live captures (`3,725` normalized `ecs_events`) and froze **Dataset v1** (`234` cases: `156` `dev` / `78` frozen `held_out`, `12` ATT&CK techniques, `53.8%` benign + hard-negative, `0` `parent_capture_id` overlap, SHA-256 locked in [eval/datasets/manifest.json](eval/datasets/manifest.json)). Live `dev` OpenObserve `v1.1.2` baseline ([eval/results/e1_phase6/baselines_dev.json](eval/results/e1_phase6/baselines_dev.json)) + locked [ueba/baseline_v1.json](ueba/baseline_v1.json) empirically confirms `D-043`: `B0` static Sigma achieves `100.0%` precision / `0.0%` FPR (`95.0%` micro recall on ruled attacks) but `0.0%` on unruled novel attacks (`80.6%` overall recall); adding UEBA v1 (`B1`) boosts total attack recall to `98.6%` (`100.0%` on novel attacks, `ROC-AUC = 1.0000` vs benign) while flooding L2 with `95.0%` (`38/40`) of `hard_negative` alerts.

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
- [Decision Log](docs/decisions.md) — append-only architectural decisions (`D-001` through `D-044`) with options considered and reversibility.
- [Feasibility Checks](docs/feasibility.md) — pre-registered Check 3 and Check 3b metrics, tripwires, and measured results.
- [ECS Telemetry Schema](docs/schema.md) — minimal ECS 8.11 field definitions, per-source mappings, OpenObserve `v1.1.2` column flattening, and replay timestamp rules.
- [Threat Model v0](docs/threat-model.md) — attacker model, trust boundaries (`B1`–`B6`), lab-escape controls, and rejected designs.
- [Evaluation Protocol](docs/evaluation.md) — pre-registered v1.0 dataset specification, metrics, baselines (`B0`–`B3`), experiments (`E1`–`E4`), 5-category red-team criteria, and `D0`–`D5` ablation rules.
- [Future Work & Alternatives](docs/future-work.md) — deferred v2.0 roadmap items and architectural alternatives (OCSF, Proxmox, local model swap, adaptive red-teaming, etc.) with trade-offs and triggers.
- [Pinned Versions](lab/versions.yml) — container image tags, digests, OS/kernel, and host/VM tool pins.

## Non-Goals & Safety Notice

- **No autonomous remediation:** the agent recommends actions and pre-decisions, and humans approve or reject in the Case API (`D-038`).
- **Isolated lab only:** attack simulation uses standard benign tooling (Atomic Red Team) inside snapshotted, host-only VMs with synthetic data.
- **External API limitation (`D-036`):** hosted model APIs are used during lab evaluation strictly on synthetic telemetry; the OpenAI-compatible Model Gateway swaps to a local/isolated model server (Mac M4 blueprint) via configuration for production use.
