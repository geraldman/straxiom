# STRAXIOM: Future Work & Architectural Alternatives

**Status:** Living roadmap for post-v1.0 extensions and documented architectural trade-offs (`D-001`–`D-044`).

This document records the major alternatives we evaluated during v1.0 design and the deferred items cut to protect STRAXIOM's never-cut core (red-team harness, audit log, threat model, and `D0`–`D5` evaluation per [docs/scope.md](scope.md) and `D-033`). Every row states **why** an alternative is worth adopting later and **what concrete trigger** would justify revisiting it.

## 1. Schema & Telemetry Pipeline

| Alternative (vs. v1.0) | Why Adopt Later (Pros) | Why Deferred for v1.0 / Trigger to Revisit |
| --- | --- | --- |
| **OCSF (Open Cybersecurity Schema Framework)** *(vs. minimal ECS 8.11, [docs/schema.md](schema.md))* | Multi-vendor security standard (Amazon Security Lake, SentinelOne, Splunk, Palo Alto) with strongly typed event classes and numeric enums that reduce schema ambiguity for LLM agents and Parquet security data lakes. | Deep nested objects (`class_uid`/`activity_id`) and weaker out-of-the-box `pySigma` mappings vs. ECS; ECS keeps SQL flat and Phase 4–5 fast. Revisit if scaling to a multi-vendor cloud security data lake. |
| **Hot + Cold Storage Tiering** *(Vector → S3/MinIO/R2 raw Parquet + hot OpenObserve ECS)* | Industry Cribl/Vector pattern: archives 100% raw logs cheaply for compliance/forensics while storing only normalized, high-signal ECS in the hot SIEM. | Check 3b proved single-victim volume is `~6.29 MB / 15 min`, so keeping `ecs_events` + `event.original` directly in OpenObserve avoids extra storage infra. Revisit when multi-host log volume exceeds local disk. |
| **In-Flight Stream Detection** *(Kafka/Redpanda + Flink / Panther-style)* | Millisecond detection latency and pre-storage noise filtering at enterprise scale. | Stateful correlations (UEBA baselines, 5-min brute-force windows) require extra state stores, risk backpressure-induced log drops, and block retroactive hunting unless raw logs are also persisted. |
| **Wazuh 5.x Migration** *(vs. pinned Wazuh `4.14.10`, `D-008`, `D-024`)* | Modernized Wazuh architecture once 5.x stabilizes. | `4.14.10` is pinned, verified in Check 3/3b, and avoids migration churn during v1.0. |

## 2. Lab Infrastructure, Isolation & Sensors

| Alternative (vs. v1.0) | Why Adopt Later (Pros) | Why Deferred for v1.0 / Trigger to Revisit |
| --- | --- | --- |
| **Proxmox VE Home-Lab** *(vs. Windows 11 VirtualBox NEM, `D-039`)* | Type-1 KVM virtualization eliminates the laptop's 8 GB VM RAM ceiling and VirtualBox NEM timer stalls, enabling simultaneous Linux + Windows + network sensor VMs. | Requires dedicated spare hardware and 3–5 days of migration; Ansible roles remain hypervisor-agnostic for a clean future move. |
| **Vagrant + Ansible for the Stack VM** *(vs. manual+Compose `stack-post-check3`, `D-037`)* | Single-command full-lab rebuild including the Stack VM. | Kept Stack manual+Compose to pay the ~2-day schedule cost of promoting UEBA v1 into `must-have` while holding `2027-01-06` (`D-033`). |
| **Live Windows 11 Victim VM** *(vs. Linux-only live victim + datasets, `D-033`)* | Adds Windows Sysmon, PowerShell, and Security Event Log attack chains. | Host laptop has ~8 GB available for VMs (`D-034`); a 4 GB Windows Eval VM crowds out the 4.6 GB Stack VM. Revisit on Proxmox or a 16–32 GB host. |
| **Network Sensors: Zeek + Suricata** *(vs. endpoint-only Sysmon/auditd/Wazuh, `D-033`)* | Adds DNS tunneling, HTTP beaconing, TLS/JA3, and IDS signature telemetry for richer agent correlation. | Stretch tier cut in `D-033` to protect the never-cut red-team and evaluation core. |
| **Production Manager Hardening** *(Rootless Docker `D-027`, Wazuh enrollment password `use_password=yes`, FIM on manager rules `D-031`, `archives.json` logrotate)* | Removes lab-only trust shortcuts (`lab/wazuh/ossec.conf` `<auth><force>` and passwordless enrollment) and caps long-run disk growth. | Acceptable residual risks on isolated single-victim `192.168.100.0/24` ([docs/threat-model.md](threat-model.md)). Add `archives.json` logrotate before multi-day runs; tighten `<auth>` before multi-host use. |
| **VirtualBox NEM vs. Native Comparison & `bpftrace` Detour** *(`D-003`, `D-018`)* | Quantifies Hyper-V NEM overhead and builds deeper eBPF sensor intuition. | Check 3/3b passed with wide margin on NEM, and Sysmon for Linux `1.5.3` already covers EventIDs 1/3/4/11/100 cleanly. |

## 3. Detections & UEBA

| Alternative (vs. v1.0) | Why Adopt Later (Pros) | Why Deferred for v1.0 / Trigger to Revisit |
| --- | --- | --- |
| **Isolation Forest / Sequence-Model UEBA v2** *(vs. statistical rarity v1, `D-037`)* | Captures multivariate interactions across process chains, timing, and network volume that single-feature rarity can miss. | Pure-Python statistical rarity (`ueba/model.py`) is 100% deterministic, zero heavy dependencies, and emits exact baseline-count `reasons[]` for L2 review and Phase 9 audits. |
| **Offline Human-Labeled Tabular ML Pre-Filter (Shadow Mode)** *(LightGBM / XGBoost in front of LangGraph)* | At high log volume (hundreds of GB/hr), a sub-millisecond tabular classifier trained strictly on human-verified Postgres Case API outcomes over structured features (`rule_id`, `ueba_rarity_score`, `process_parent_name`, `hour`, `matched_count` — never raw attacker text) can filter routine benign noise before LangGraph without risking LLM auto-labeling poisoning (`D-036`), promoted only after passing the frozen held-out false-close gate and shadow-mode validation. | Requires thousands of real human-labeled production cases before tabular supervised training beats rules + UEBA; v1.0 builds the Postgres override log and frozen held-out gate (`docs/evaluation.md`) needed to support it later. |
| **Shadow-Mode Sigma Rule PR Drafter** *(`D-038`)* | Uses an LLM to draft candidate Sigma YAML rules as pull requests gated by deterministic benign-replay CI and human review—capturing AI authoring speed without rule-poisoning risk. | Autonomous auto-commit was rejected in `D-038` (stored prompt injection could cause alert-flooding DoS or silent bypass exclusions). Shadow PR workflow is a safe v2.0 add-on. |
| **MITRE ATT&CK Coverage Heatmap** *(`D-033`)* | Visualizes detection and Atomic Red Team coverage across tactics at a glance. | Polish item cut in `D-033`; straightforward to generate from `detections/rules/*.yml` tags after v1.0. |

## 4. Model Layer, Agent & Analyst Experience

| Alternative (vs. v1.0) | Why Adopt Later (Pros) | Why Deferred for v1.0 / Trigger to Revisit |
| --- | --- | --- |
| **Local / Air-Gapped Model Server (Mac M4 MLX/llama.cpp or On-Prem vLLM)** *(vs. hosted DeepSeek API, `D-036`)* | Eliminates external API egress privacy limitations and third-party model drift so real production telemetry never leaves the network. | Hardware unavailable and ~60h Phase 9 compute bottleneck on laptop; our OpenAI-compatible Model Gateway keeps the swap config-only. |
| **QLoRA Fine-Tune Behind Go/No-Go Gate** *(`D-033`)* | Can improve JSON/tool-call reliability and SOC triage accuracy on smaller 7–8B local models—with prompt-injection resistance measured before and after so safety never silently regresses. | Requires cloud GPU time/budget and risks hurting generalization if unmeasured; deferred to post-v1.0. |
| **Approval Web UI, Natural-Language Hunting & Notifications** *(`D-033` should-have)* | Turns the FastAPI Case API (`/docs`) into a full analyst console (comparable to commercial SIEM disposition queues) with ad-hoc NL hunting and Slack/email alerts. | Off by default per `D-033`; re-enable only if dated gates finish ahead of schedule. |
| **Reference RAG App + OTel GenAI Security Detections** *(`D-033`)* | Demonstrates reusing the SOC + OpenTelemetry GenAI pipeline to detect prompt injection and tool abuse against an *external* enterprise LLM app (beyond the SOC's own triage agent). | Stretch tier cut in `D-033` to hold `2027-01-06`. |

## 5. Red-Teaming & Policy Governance

| Alternative (vs. v1.0) | Why Adopt Later (Pros) | Why Deferred for v1.0 / Trigger to Revisit |
| --- | --- | --- |
| **Adaptive White-Box Red-Teaming** *(attackers who know `D1`–`D5`)* | Tests whether an attacker who has read our `D2` SQL guard, `D3` injection classifier, and `D4` citation verifier can still craft targeted bypasses. | v1.0 establishes the reproducible static 5-category × ≥50-payload × ≥5-run baseline across `D0`–`D5` first. |
| **Phase 2 Conditional Auto-Close Experiment** *(`D-038`)* | Empirically measures whether auto-closing low-risk alerts with high `D4`-verified confidence keeps the **false-close rate** safe enough to save real L1 time. | Strict human-gated recommendations only in v1.0 (`D-038`) so zero true positives can be silently dropped. |
| **CI-Integrated Red-Team Regression Suite** *(`D-033` should-have)* | Automatically re-runs adversarial payloads whenever prompts, models, or guards change—catching security regressions on every PR. | Costs API calls per PR; best added once v1.0 baselines and budgets are locked. |

## 6. Post-v1.0 Distribution: One-Command CLI & Minimal Local GUI

**Goal:** Let anyone (hiring managers, students, or SOC engineers) download and run STRAXIOM in one go without manual multi-VM setup, built **after v1.0 ships** so it does not displace `2027-01-06` (`D-033`).

- **Two explicit launch modes behind one CLI (`python -m straxiom` + thin `./straxiom.sh` / `.\straxiom.ps1` bootstrapper):**
  - **`replay-only` (default quickstart, ~2 GB RAM, no VirtualBox VMs):** Docker-only stack (`OpenObserve v1.1.2`, `Postgres 17.11`, Model Gateway, LangGraph agent, Case API, and Dataset v1 replay) runnable in <3 minutes on Mac, Linux, or Windows.
  - **`full-lab` (~8 GB free RAM, VirtualBox + Vagrant):** Full isolated Stack + Linux Victim VM (`192.168.100.0/24`), Wazuh, Vector, Sysmon, and offline Atomic Red Team.
- **Core CLI subcommands:**
  - `straxiom doctor` — Checks RAM, disk, Docker, Python, and (for `full-lab`) VirtualBox/Vagrant, printing exact remediation steps.
  - `straxiom init` — Interactive wizard (plus `--non-interactive` flags) to choose mode (`replay-only` | `full-lab`), model provider (`deepseek` | `local-openai` for Mac M4/Ollama/vLLM | `mock`), and defense layer (`D0`–`D5`); auto-generates mode-`600` `.env` secrets satisfying OpenObserve `v1.1.2` password policy and provisions the `o2oi_` ingest-only token (`D-029`).
  - `straxiom up` / `straxiom down [--clean]` — Pulls pinned digests from `lab/versions.yml`, runs healthchecks, and manages clean teardown.
  - `straxiom replay` / `straxiom attack` / `straxiom eval --layers D0,D5` — Replays Dataset v1, runs a single offline Atomic Red Team test, or executes the defense comparison suite.
  - `straxiom ui` — Opens the minimal local web control panel at `http://127.0.0.1:8000`.
- **Minimal local GUI (zero Node/npm build step):** Single lightweight HTML + HTMX dashboard served directly by the existing FastAPI Case API with 4 tabs: **Setup & Health**, **Telemetry & Detections**, **HITL Case Queue (`D-038`)**, and **Red-Team Metrics (`D0`–`D5`)**.
- **Estimated post-v1.0 effort:** ~2–3 days (`doctor`/`init` + `replay-only` Compose profile → `up`/`replay`/`eval`/`down` → HTMX 4-tab UI + clean-machine test).
