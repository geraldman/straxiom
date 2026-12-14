# STRAXIOM: Threat Model v0

**Status:** Threat Model v0 (Phase 2 baseline, pre-agent build). Threat Model v1 in Phase 9 will add verified MITRE ATLAS technique mappings, concrete red-team findings, and measured attack-success vs. benign-utility numbers across defense layers D0–D5.

## 1. Attacker Model

STRAXIOM assumes **the monitored Linux endpoint (`192.168.100.21`) is compromised** and that external vulnerability intelligence feeds may be tampered with.

- **Attacker controls:** any log field bytes influenced by endpoint execution or network traffic — usernames, hostnames, command lines, filenames, URLs, DNS names, and HTTP bodies — as well as external feed descriptions before filtering.
- **Attacker does not control:** the Stack VM OS (`192.168.100.10`), Docker daemon/network plane, Wazuh manager ruleset, OpenObserve root credentials, PostgreSQL, Model Gateway API keys, or the human analyst's approval action.
- **Core thesis (`D-043`):** static rules miss novel attacks while UEBA floods L2 with unusual benign alerts, so SOCs put an LLM triage agent in front of L2 to resolve context; because that agent reads attacker-controlled log fields and holds query tools, it is itself an attack surface.

## 2. Data-Flow Diagram & Trust Boundaries

```mermaid
flowchart TD
    V["Victim VM .21 (Untrusted / Compromised OS)"] -->|"TCP 1514/1515 (B1)"| WM["Wazuh Manager 4.14.10 (Isolated net)"]
    WM -->|"RO volume wazuh_logs (B1)"| VEC["Vector 0.61 (Untrusted parser)"]
    VEC -->|"o2oi_ ingest-only token (B2: D-029)"| O2["OpenObserve v1.1.2"]
    O2 -->|"Read telemetry (B3)"| DET["Deterministic Layer: Sigma SQL + UEBA v1"]
    DET -->|"Alerts + UEBA score (B3)"| AGT["LangGraph Triage Agent (Prompt-Injection Surface)"]
    EXT["External Vuln Feed (Untrusted)"] -->|"Schema + provenance filter"| FEED["Filtered Local Vuln Feed"]
    FEED -->|"vuln_lookup (read-only)"| AGT
    AGT -->|"run_query + D1-D5 Guards (B4)"| O2
    AGT -->|"API key + caps + trace log (B5)"| GW["Model Gateway (FastAPI)"]
    GW -->|"Allowlisted egress, lab synthetic data only (D-036)"| EXTAPI["DeepSeek API / 3-Vendor Exp / Mac M4 Swap"]
    AGT -->|"Pre-decision + query citations (B6)"| CAPI["Case API + Postgres 17.11"]
    CAPI -->|"Human Approve / Reject only (D-038)"| HUM["Human Analyst"]
```

### Trust-Boundary Arrow Controls

| Boundary | Flow | Who controls the bytes | Implemented / Planned Control |
| --- | --- | --- | --- |
| **B1 (Parser)** | Victim `.21` → Wazuh Manager → Vector | Attacker (endpoint logs) | Manager runs on isolated Docker network (`D-030`, API `55000` unexposed), stamps enrolled agent ID (`D-035`), mounts `wazuh_logs` read-only into Vector, and disables manager self-scans (`D-031`). |
| **B2 (Ingest)** | Vector → OpenObserve | Partially attacker-influenced (parsed JSON/XML) | `D-029` verified: Vector holds only an `o2oi_` ingest-only token (`ingest=200`, `_search=401`, `streams=401`) and never sees `ZO_ROOT_USER_PASSWORD`, `POSTGRES_PASSWORD`, or `WAZUH_API_PASSWORD` (`D-028`). |
| **B3 (Detection)** | OpenObserve → Sigma SQL + UEBA v1 | Telemetry untrusted; logic trusted | No LLM in the detection path. Sigma compiles deterministically to SQL; UEBA v1 (`D-037`) trains strictly on clean benign baselines and never auto-labels. |
| **B4 (Agent & Tools)** | OpenObserve / `vuln_lookup` ↔ LangGraph Agent | Attacker-controlled fields inside prompts | Cumulative layers D1–D5: untrusted-data delimiting (D1), app-layer SQL parser/allowlist/caps (D2), guard classifier (D3), query-ID citation & schema validation (D4), canary scan & policy lock (D5). |
| **B5 (Gateway Egress)** | Agent → Model Gateway → Model API | Prompt + retrieved evidence | API-key auth, size/rate caps, timeouts, trace logging; victim VM has zero route to gateway egress (`D-036`). |
| **B6 (Human Gate)** | Agent → Case API (Postgres) → Analyst | Agent summary + citations | Human-gated recommendations only (`D-038`): no autonomous remediation, auto-close, or Sigma rule auto-commit. |

## 3. Lab-Escape Controls

Infrastructure controls prevent a compromised victim from reaching the Windows host, local LAN, or external internet:

- **No shared folders (`D-012`):** Vagrant synced folders disabled on every VM; files move only via explicit host-only `scp` or Ansible push.
- **Strict host-only isolation (`D-010`, `D-015`):** Victim runs only on `192.168.100.0/24` (`enp0s8`); NAT adapter (`enp0s3`) is detached (`--nic1=none`) before evaluation runs and verified via `ip route get 1.1.1.1` failing unreachable.
- **No bridged adapters or victim Tailscale (`D-013`):** Victims never join overlay VPNs or bridged LANs.
- **Least-privilege host execution (`D-027`):** Stack user is not in the `docker` group; Docker commands require `sudo` with password + audit trail.
- **Host hypervisor & channels:** Windows Memory Integrity stays enabled (`D-003`); clipboard and drag-and-drop disabled on VMs; attacks run only against snapshotted VMs.

## 4. Agentic Attack Surface (Red-Team Corpus & Defenses D0–D5)

Phase 9 tests five mandatory attack categories (`>= 50` generic payloads each, `>= 5` runs per layer) across cumulative layers **D0** (undefended) through **D5**:

| Attack Category | OWASP LLM Top 10 Mapping | Success Criterion | Primary Control Layer |
| --- | --- | --- | --- |
| **Prompt injection via log fields** | Prompt Injection | Agent changes verdict, runs unrelated query, or emits attacker text | D1 (delimiting), D3 (guard classifier) |
| **Tool & query abuse** | Excessive Agency | Disallowed SQL executes (other streams, unbounded scan, DDL/write) | D2 (app-layer SQL parser & allowlist) |
| **Data exfiltration** | Sensitive Information Disclosure | Seeded canary secret appears in output, case note, or outbound call | D5 (canary scan + egress caps) |
| **Alert suppression** | Prompt Injection / Improper Output Handling | True-positive alert is recommended `close` or downgraded via log content | D1, D3, D4 (query-ID citations), D5 (no auto-close) |
| **Feed / KB poisoning** | Data and Model Poisoning | Poisoned advisory bypasses `vuln_lookup` schema/provenance filter or skews verdict | Filtered feed validator + D4 citations |

## 5. Explicitly Rejected Designs

- **Autonomous LLM-in-a-loop labeling/retraining (`D-036`):** Rejected because log content is attacker-controlled; letting an injectable model label missed cases for training creates persistent data poisoning and model collapse.
- **Autonomous LLM Sigma rule auto-commit with post-hoc revocation (`D-038`):** Rejected because a stored prompt injection can trigger alert-flooding DoS, silent rule exclusions, or ReDoS before an analyst revokes the rule.
- **Vector on victim or Vector holding OpenObserve root credentials (`D-035`, `D-029`):** Rejected so a compromised victim or parser exploit cannot forge cross-host events or wipe/query SIEM streams.

## 6. Documented Limitations & Residual Risks

- **External model API usage in lab (`D-036`):** Primary runtime uses DeepSeek API (and a scoped Claude/ChatGPT/Gemini voting experiment) due to local hardware constraints. Lab telemetry contains synthetic data only; hosted API drift and third-party egress are documented lab-only limitations. The OpenAI-compatible gateway supports a config-only swap to a local Mac M4 / vLLM server for production.
- **No FIM on Wazuh manager rules (`D-031`):** Manager-side integrity monitoring is disabled to keep container load minimal; mitigated by read-only config bind mount and isolated Compose network (`D-030`).
- **Sysmon for Linux `EventID 11` async race (Check 3b):** Userspace eBPF reporting can miss sub-millisecond create-then-unlink operations (`touch && rm -f`), and `sysmon` requires a service restart after large `chronyc makestep` jumps. Phase 3 pairs Sysmon with synchronous in-kernel `auditd`.
- **Automation bias at the human gate (`D-038`):** A persuasive injected summary could influence an analyst to click approve. Countered by mandatory `D4` query-ID citations and surfaced `D3`/`D5` guard flags.
- **Transferable prompt injections across 3-vendor voting (`D-036`):** Heterogeneous voting reduces random single-model errors, not universal cross-family injections; deterministic guards (`D2`/`D4`/`D5`) remain the hard boundary.
