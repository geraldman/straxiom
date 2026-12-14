# STRAXIOM: Scope Statement

Agentic SOC with agent red-teaming. Aligned with project brief v1.2 (2026-11-05). Code licensed Apache-2.0 (D-020).

## Thesis

Static rules miss novel attacks while UEBA floods L2 with unusual benign alerts, so SOCs put an LLM triage agent in front of L2 to resolve context. Because that agent reads attacker-controlled logs and holds query tools, STRAXIOM builds the Sigma + UEBA + LLM triage pipeline, red-teams it across five attack categories, and proves how layered deterministic defenses (D0–D5) cut attack success without breaking benign triage utility (`D-043`).

## What gets built

1. A reproducible lab (manual+Docker Compose Stack VM documented from `stack-post-check3`, plus Vagrant+Ansible automated Linux victim per D-037) that produces endpoint telemetry in OpenObserve.
2. Detection-as-code: about 10 rules, tested in CI, with measured precision and false-positive rate.
3. A deterministic unsupervised UEBA-style baseline (statistical rarity or Isolation Forest trained on benign baseline) exposed read-only via `ueba_lookup` (promoted to must-have per D-037).
4. An agentic triage and hunting system with analyst approval, a full audit trail, and hard guardrails.
5. A repeatable red-team suite covering five attack categories, with before-and-after results across defense layers D0 to D5.
6. Reusable LLM monitoring (OpenTelemetry-based) demonstrated on a small RAG app (moved to future work per D-033).
7. A prompted DeepSeek API runtime behind an OpenAI-compatible gateway (with a config-only Mac M4 local swap blueprint) plus a scoped Claude/ChatGPT/Gemini 2-of-3 voting experiment (D-036), with fine-tuning moved to future work (D-033).

## Priority tiers

| Tier | Items |
| --- | --- |
| Must-have | Pipeline to OpenObserve, about 10 detections with CI, lightweight deterministic UEBA v1 (`ueba_lookup`, D-037), triage agent with an allowlisted query tool and audit log, DeepSeek gateway + scoped 3-vendor voting experiment (D-036), red-team harness covering all five categories, threat model, README, demo |
| Should-have (off by default, D-033) | Natural-language hunting, approval UI, notifications, CI running the red-team suite (re-enabled only if a dated gate is met early) |
| Stretch (cut for v1.0 / future work, D-033) | Full Suricata coverage, RAG app and its detections, ATT&CK heatmap, live Windows victim, fine-tune |

## Non-goals

- Autonomous remediation. The agent recommends, and nothing executes.
- Multi-tenant features.
- Real-time scale.
- A production-grade UI.
- Attack categories beyond the five in the plan.
- Replacing OpenObserve's own features.
- A Wazuh 5.x migration (post-project idea).
- A custom Sysmon replacement (D-018).

## Definition of done

- The README rebuilds the lab on a clean machine (tested, not assumed).
- At least 10 detections with CI and per-rule metrics.
- At least 200 labeled evaluation cases, at least half benign or hard negatives, with a held-out set untouched until the final run.
- Five red-team categories, each with at least 50 payloads and at least 5 runs per configuration, plus a before-and-after table reporting attack success and benign utility at each defense layer.
- A published threat model and a limitations section.
- A 2 to 3 minute demo video.
- Every tool version, image and kernel recorded in `versions.yml`.

## Constraints

- One engineer, full-time, 30+ hours a week, originally four weeks from 2026-11-04, extended to a fixed end date of 2027-01-06 (D-033; the schedule is the engineer's statement, unverified).
- Lab laptop with about 13.9 GB usable RAM (about 8.0 GB available for VMs). One Linux victim at a time next to the stack VM.
- Isolated host-only lab network (192.168.100.0/24). Victim VM stays 100% isolated with no internet or model route. During evaluation, only the Model Gateway has allowlisted, logged egress to the hosted model API; lab telemetry uses synthetic data only, with a config-only Mac M4 local swap blueprint for production (D-036).
- Mostly free tooling, plus budgeted API calls for DeepSeek and the scoped Claude/ChatGPT/Gemini voting experiment (D-036). Cloud GPU fine-tuning is deferred to future work (D-033).

## If the schedule slips

At the end of week 2, cut in this order: live Windows VM (use datasets), fine-tune, RAG app detections, natural-language hunting polish, Suricata (keep Zeek), ATT&CK heatmap.

**Never cut:** the red-team harness, the audit log, the threat model, and the evaluation.

## Rules of the build

- Attacks run only inside the isolated lab, against snapshotted VMs, with standard benign tooling (Atomic Red Team). No real systems, credentials or personal data.
- Log, dataset and feed content is untrusted data, never instructions.
- Metrics are defined before runs, stochastic runs are repeated, spread and failures are reported, and negative results are published.
- No secrets in the repo. Only generic payloads are published.
- Every design decision is recorded in `docs/decisions.md`.
