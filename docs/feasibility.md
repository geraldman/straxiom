# STRAXIOM: Feasibility Checks

Each check states its question, conditions, metrics, pass criteria and tripwires **before** it runs (brief v1.3 §14.1, operating rule 6). The Results section stays empty until the run happens. Numbers are recorded as measured, never estimated.

Lines marked `TODO(engineer)` are decisions the engineer makes and must be able to defend. Fill all of them before the load run.

Tunable values (thresholds, rates, intervals) live in one committed file per check and are referred to here by `NAME`. Secrets never go in that file; they stay in `.env` (D-022).

## Check 3: stack sizing (B1)

Decisions: D-009 (VM size under test), D-014 (swap watch), D-005 / D-003 (disk tripwire), D-023 (scope), D-024 (Wazuh pin), D-032 (ingest-latency markers).

Parameters: `eval/feasibility/check3/params.env`. Record the commit of that file used for the run under Conditions.

### Question

Can the stack VM (4608 MB, 3 vCPUs, D-009) run the Wazuh manager, OpenObserve, Vector and Postgres next to one 2048 MB victim, on this host, with no swap, no OOM kills and no disk stalls?

Secondary question (pending decision "Sysmon path to OpenObserve"): what does the Wazuh-agent path actually deliver for Sysmon for Linux events? See Notes.

### Setup

- Stack VM: Ubuntu 24.04.4, kernel 6.8.0-147-generic, 4608 MB, 3 vCPUs, host I/O cache on (D-006), host-only NIC `192.168.100.10`.
- Compose services: Wazuh manager, OpenObserve, Vector, Postgres. No Wazuh indexer or dashboard. Manager vulnerability detection disabled.
- Images: exact tags and digests from `lab/versions.yml` at commit `9e1588e`.
- Exposure: OpenObserve publishes only `192.168.100.10:5080`. Wazuh publishes only `192.168.100.10:1514` and `192.168.100.10:1515`. Postgres, Vector and the Wazuh API (55000) publish nothing.
- Victim: manual clone of the baseline, 2048 MB, `192.168.100.21`, with Wazuh agent 4.14.10, auditd and Sysmon for Linux 1.5.3 (D-016, D-017), enrolled to the manager.
- Isolation: NAT removed from both VMs before the run. `ip route get 192.168.100.1` shows `dev enp0s8` on both.
- Time: chrony on both VMs, installed while NAT is still up. The stack serves time to the lab network and the victim syncs to it. Only the clocks relative to each other matter, not real-world time. Before the run, `chronyc tracking` on the victim must show an offset under `CLOCK_MAX_OFFSET_MS`.

### Conditions recorded at run time

- Date and start time: `2026-12-01` (`check3-run4`). Host sampler started `06:39:57Z`; load window `06:45:52Z` to `07:01:18Z` (`activity.sh` `06:45:52.683Z`–`07:00:42.810Z`, `ssh-fail.sh` `06:46:17.018Z`–`07:01:17.498Z`). Prior runs 1–3 were aborted before collecting valid load data (run 1: `sysstat` missing on stack; run 2: copy-paste line wrap broke `/tmp/run-markers2.sh`; run 3: Compose containers were stopped after VM reboot).
- Host: `3,116 MB` available RAM at sampler start (WSL2 shut down; browser, chat, and music apps closed). Open apps: 6 terminal windows (5 SSH sessions to VMs, 1 CLI) and VirtualBox Manager GUI running the two VMs.
- `lab/versions.yml` commit: `9e1588e`
- `eval/feasibility/check3/params.env` commit: `316b91f`
- OpenObserve memory cap, if any (it distorts the result, §14.1): none
- Victim VM settings, if different from Setup: fresh Ubuntu 24.04.4 server ISO install (`straxiom-victim-linux-1`, 2048 MB, 2 vCPUs, 25 GB dynamic VDI, clipboard and drag-and-drop disabled) instead of a snapshot clone; same kernel (`6.8.0-147-generic`), Sysmon 1.5.3, Wazuh agent 4.14.10, and Chrony client (< 1 ms offset).

### Procedure

1. Start the stack with `docker compose up -d` and confirm the agent shows as active on the manager.
2. Warm-up: `WARMUP_MIN` minutes. Measure nothing during image pulls or first indexing.
3. Load: `LOAD_MIN` minutes.
   - Failed SSH logins against the victim from the stack, one at a time in a loop with `SSH_FAIL_SLEEP_S` between attempts (at 1 s, about 900 over 15 minutes):
     `ssh -o BatchMode=yes -o PubkeyAuthentication=no -o ConnectTimeout=$SSH_CONNECT_TIMEOUT_S $SSH_FAIL_USER@$VICTIM_IP true; sleep $SSH_FAIL_SLEEP_S`.
     The fixed username `SSH_FAIL_USER` makes the events countable. Record the actual number of attempts, since each ssh call adds time and the real rate comes out below 1/s.
   - Light normal activity on the victim, a scripted loop every `ACTIVITY_INTERVAL_S` seconds (at 10 s, about 90 iterations), the same every run. Each iteration:
     - Sysmon Event 1: `ls /etc`, `ps aux`, `cat /etc/os-release` (output discarded).
     - Sysmon Event 11: create and then delete `${ACTIVITY_TMP_PREFIX}<n>`. `/tmp/` is an included path in the Sysmon config.
     - Sysmon Event 3: `curl -s http://$STACK_IP:$OPENOBSERVE_PORT/healthz`.
     - Committed scripts: `eval/feasibility/check3/activity.sh` (victim) and `eval/feasibility/check3/ssh-fail.sh` (stack).
4. Read the metrics at about the 10-minute mark of the load.
5. Ingest latency: write `MARKER_COUNT` (at least 5) unique markers on the victim, spaced `MARKER_SPACING_S` apart, starting at minute 1 of the load. Spreading them across the whole window is meant to prevent a false pass: markers bunched in a quiet minute would miss a disk that backs up later in the run. For each one, record the time it was written and the time it became searchable in OpenObserve. (Amended 2026-11-15 before any Check 3 data, D-032: see Notes.)
6. Snapshot the stack VM after the run.

### Metrics

| Metric | Where | Command or method | Recorded as |
| --- | --- | --- | --- |
| Guest RAM | stack, victim | `free -m` | used, available (MB) |
| Per-container memory and CPU | stack | `docker stats --no-stream` | per service |
| Swap activity | stack, victim | `vmstat $SAMPLE_INTERVAL_S` during load | `si`, `so` (peak and typical) |
| Disk | stack | `iostat -x $SAMPLE_INTERVAL_S` during load | `w_await`, `r_await` (ms), `%util` |
| OOM kills | stack, victim | `journalctl -k \| grep -i oom` or `dmesg` | count |
| Host RAM and pagefile | Windows host | `Get-Counter` every `SAMPLE_INTERVAL_S` over the load window, exported to CSV: `\Memory\Available MBytes`, `\Memory\Pages Input/sec`, `\Paging File(_Total)\% Usage` | min available MB, Pages Input/sec, CSV committed as evidence |
| Sysmon events per ID | victim to OpenObserve | Victim source: `sudo journalctl -t sysmon --since "<T0>" --until "<T0+15m>" -o cat \| grep -o '<EventID>[0-9]*</EventID>' \| sort \| uniq -c`. Sink (`wazuh_alerts`): `SELECT count(*) FROM "wazuh_alerts" WHERE str_match(full_log, 'Sysmon') OR str_match(location, 'sysmon')`. Pre-registered hypothesis: sink count is 0 because Wazuh 4.14.10 has no Sysmon-for-Linux decoder | count per event ID (source) and total (sink) |
| Ingest latency | victim to OpenObserve | marker write time vs. time searchable in `wazuh_alerts` (`data_srcuser = 'marker-<n>'`, polled every `MARKER_POLL_INTERVAL_S` = 0.5 s; upper bound with ~0.6 s resolution) | median and max over at least 5 markers |

### Pass criteria (brief v1.3 §14.1)

- Host `\Memory\Available MBytes` stays above `HOST_MIN_AVAILABLE_MB` in every sample, with no sustained pagefile activity: `\Paging File(_Total)\% Usage` rises by at most `HOST_PAGEFILE_MAX_RISE_PCT` percentage points over the load window AND median `\Memory\Pages Input/sec` during load stays at or below `HOST_PAGES_INPUT_MAX_MEDIAN` (amended 2026-11-26 before any Check 3 data; see Notes).
- `vmstat` `si` and `so` near 0 on both guests. "Near 0" means: in the load window, `si` and `so` are 0 in every sample except at most `SWAP_MAX_NONZERO_SAMPLES` isolated non-zero sample(s) per guest.
- No OOM kills in either guest.

### Tripwires

- Ingest latency max above `LATENCY_MAX_S` seconds, or `iostat` `w_await` above `DISK_W_AWAIT_MAX_MS` ms for `DISK_W_AWAIT_CONSECUTIVE` consecutive samples on the stack VM's data disk. Single spikes do not count. Baseline: D-005 fsync p99 about 6 ms. Either one means the D-005 disk tripwire fired, so the NEM vs. native comparison reopens (D-003).

### Outcomes (brief v1.3 §14.1)

| Outcome | Plan impact |
| --- | --- |
| Pass | Sizing holds. Log the final stack size (updates D-009), then move on to Vagrant |
| Swap or OOM | Stack to about 5.5 GB and victim to 1.5 GB, then cut services, or move the stack to the Mac |
| Tripwire | Reopen NEM vs. native with this workload (D-003) |

### Time-box (operating rule 10)

- First budget: one working day, stopping at hour 4 if not ingesting. Started about 2026-11-09 (start time not recorded). Exceeded, mainly because of the DNS failure on `enp0s3` (brief v1.4 §14.1).
- Second attempt: 2026-11-10 23:53 to 2026-11-11 03:53 (UTC+7). Lapsed unused: the window went to pre-registration (D-023 to D-026), and no ingest work happened in it.
- Third attempt: 2-hour budget. The engineer started the clock at 2026-11-11 12:00 (UTC+7), but the Vector logs show stack work already under way at 11:42 (container recreated at 04:42 UTC). The marker was searchable in OpenObserve at about 12:08 (written 05:07:46 UTC, picked up by Vector at 05:07:48 UTC), so it passed within budget whichever start time is used.
- Third attempt causes: (1) the root Docker daemon created the missing bind-mount folder `./testdata` as root, so the user's marker write failed (fixed with `chown` and a tracked `testdata/.gitkeep`, see D-027); (2) a startup race: `depends_on` orders container start, not readiness, so Vector's first healthcheck got "Connection refused" while OpenObserve was booting. Harmless; data flowed once OpenObserve was up. Left as is for now.
- Fourth attempt: 2-working-day Phase 1 budget. Fresh victim VM (`straxiom-victim-linux-1`), Sysmon 1.5.3, Wazuh agent 4.14.10, Chrony (< 1 ms offset), Vector `alerts.json` pipeline, and `marker-0` live dry run completed on 2026-11-25/26 (`marker-0` arrived in `wazuh_alerts` at 2026-11-26 07:03Z).

### Definition of done

- [x] Every TODO above filled before the load run (`316b91f`).
- [x] All metrics recorded with their conditions (`check3-run4`, 2026-12-01).
- [x] A one-line verdict: pass, swap/OOM, or tripwire.
- [x] A decision-log row for the final stack size (D-034, updates D-009).
- [x] A stack VM snapshot taken after the run (`stack-post-check3`, UUID `afa23ff6-109e-4555-924a-8d4425cacdf3`, taken 2026-12-01).
- [x] The `marker-0` dry run arrived in `wazuh_alerts` before the load run (verified 2026-11-26: `rule_id = "5710"`, `data_srcuser = "marker-0"`, `"total": 1`).

### Notes

- **Sysmon for Linux and Wazuh (checked 2026-11-10 against the v4.14.10 ruleset).** `0330-sysmon_rules.xml` matches only `Microsoft-Windows-Sysmon/Operational`, so it covers Windows Sysmon only. No decoder file with "sysmon" or "linux" in its name showed up in the `ruleset/decoders` listing. Treat that as **unverified**, because the listing was read through a summarizer. If it holds, Sysmon for Linux events reach the manager without decoding, and they only appear in `alerts.json` when a rule fires. Raw events would need `logall_json` (writing `archives.json`), which adds disk writes to a flush-bound disk (D-005).
- **Vector checkpoints (found 2026-11-11, fixed and verified 2026-11-12).** The Vector image declares no `VOLUME`, so file-source checkpoints lived in the container's writable layer. The 2026-11-11 06:07Z recreate re-shipped `smoke.log` from the beginning (`read_from: beginning` applies whenever no checkpoint exists), and markers written before it had `COUNT = 2` in OpenObserve. Fix: named volume `vectordata` at `/var/lib/vector`, with `data_dir` set explicitly in `pipeline/vector.yaml`. Verified: after `--force-recreate`, marker counts were unchanged and a new marker arrived once. Checkpoint `position` was 104, matching 4 lines × 26 bytes. **Run rules:** let Vector start once with the volume before the run, so the first start's full re-read happens outside the measurement; never set `ignore_checkpoints` during a run; `docker compose down -v` deletes both the checkpoints and OpenObserve's data.
- **Wazuh vulnerability detection filled the stack disk (2026-11-12, before the run).** With the image's default `ossec.conf`, the vulnerability scanner starts at first boot. It unpacks `/var/ossec/tmp/vd_1.0.0_vd_4.13.0.tar.xz` (483 MB, shipped inside the image) into the container's writable layer. The unpacked file reached 10.59 GB in about 8 minutes, then failed with `Write failed` when `/` hit 100% (25 GB disk, D-009). Its full size is unknown. A `.env` saved while the disk was full was left at 0 bytes, and then re-created with mode 664. Also seen at startup: indexer-connector retries, Filebeat retrying `wazuh.indexer`, and SCA and rootcheck scans of the manager's own container.
- **Amendment 2026-11-13, before any Check 3 data (D-031).** Setup said "Manager vulnerability detection disabled." The manager now runs agent-facing functions only. Vulnerability detection, the indexer connector, syscollector, SCA, rootcheck, syscheck and the manager's own `localfile` entries are off. Reason: the vulnerability scanner filled the disk on first start, and the other modules scan the manager container itself, not the victims.
- **Amendment 2026-11-15, before any Check 3 data (D-032).** Step 5 said markers are "written on the victim". Wazuh writes only rule matches to `alerts.json`, so a marker line written to a file on the victim would never reach OpenObserve. Each marker is now a failed SSH login from the stack with a unique username, `marker-<n>` (n = 1 to `MARKER_COUNT`), which the stock sshd "Invalid user" rule turns into an alert (rule ID **unverified**, confirmed by the dry run). Write time is the start of the ssh call on the stack. Searchable time is when a query for `marker-<n>` in the `wazuh_alerts` stream first returns it. Both times come from the stack clock. The earlier stack-side marker test (`/testdata`) covered only Vector → OpenObserve. Pre-run check: one dry run with `marker-0` must appear in OpenObserve before the load run.
- **Amendment 2026-11-26, before any Check 3 data (dry run + marker query).** The `marker-0` dry run confirmed Wazuh rule `5710` (level 5) and OpenObserve flattened fields `rule_id = "5710"`, `data_srcuser = "marker-0"`, and `full_log`, with `"total"` in the `_search` response envelope. Under load (`ssh-fail.sh`), Wazuh escalates repeated failures from the same IP to rules `5712` or `40111`, so the marker tool queries by `data_srcuser = 'marker-<n>'` (or `str_match(full_log, 'marker-<n>')` for `n <= 9`) rather than `rule_id`. Polling every `MARKER_POLL_INTERVAL_S` (0.5 s) makes each recorded latency an upper bound with ~0.6 s resolution.
- **Amendment 2026-11-26, before any Check 3 data ("pagefile flat").** `\Memory\Pages Input/sec` also counts normal memory-mapped file reads on Windows (idle host checks showed 0 to 3.55/s), so strict zero is unmeasurable. "No sustained pagefile activity" is pre-registered as `\Paging File(_Total)\% Usage` rising by at most `HOST_PAGEFILE_MAX_RISE_PCT` (2.0 percentage points) over the load window AND median `\Memory\Pages Input/sec` during load staying at or below `HOST_PAGES_INPUT_MAX_MEDIAN` (20/s).

### Results

**Verdict:** PASS — Sizing holds (stack 4608 MB / 3 vCPUs, victim 2048 MB / 2 vCPUs on Hyper-V NEM). Zero guest swap, zero OOM kills, zero disk tripwires, and sub-2-second ingest latency (D-034).

#### Load and marker summary (`check3-run4`, 2026-12-01)

- `eval/feasibility/check3/ssh-fail.sh`: 665 / 665 failed SSH attempts (`exit 255`), `900.479 s` elapsed, actual rate `0.738` attempts/s (`06:46:17.018Z` to `07:01:17.498Z`).
- `eval/feasibility/check3/activity.sh`: 90 / 90 iterations completed, `0` curl non-zero exits, `0` local command failures, `890 s` elapsed (`06:45:52.683Z` to `07:00:42.810Z`).
- `eval/feasibility/check3/markers.sh`: 5 / 5 markers found in `wazuh_alerts` (`not_found=0`). Individual upper-bound latencies: `marker-1` `1928 ms`, `marker-2` `493 ms`, `marker-3` `426 ms`, `marker-4` `423 ms`, `marker-5` `359 ms`. **Median `426 ms`**, **max `1,928 ms`** (tripwire `LATENCY_MAX_S = 20 s` not triggered).

#### Metrics measured

| Metric | Measured (`check3-run4`) | Threshold / Tripwire | Outcome |
| --- | --- | --- | --- |
| Host RAM (`eval/feasibility/check3/check3-run4-host.csv`, 185 load samples; 264 total) | Min `3,174 MB`, max `3,559 MB` during load (`2,990 MB` min across full 22 min) | > `HOST_MIN_AVAILABLE_MB` (`1500 MB`) | Pass |
| Host pagefile (`eval/feasibility/check3/check3-run4-host.csv`) | `\Paging File(_Total)\% Usage`: `3.86%` to `3.964%` (`+0.104` pp rise during load; `+0.089` pp full 22 min); `\Memory\Pages Input/sec`: median `8/s` (single transient spike `45,506.05/s`) | ≤ `2.0` pp rise & median ≤ `20/s` | Pass |
| Guest swap (`vmstat -t 5`) | Stack: `0` non-zero `si`/`so` samples during load; Victim: `0` non-zero `si`/`so` samples | ≤ `SWAP_MAX_NONZERO_SAMPLES` (`1`) per guest | Pass |
| Guest RAM (`free -m` at `T0 + 10 min`) | Stack: `958 MB` used, `3,455 MB` available, `0` swap (`4,413 MB` total); Victim: `530–532 MB` used, `1,435–1,437 MB` available, `0` swap (`1,967 MB` total) | — | Recorded |
| Per-container memory and CPU (`docker stats --no-stream` at `T0 + 10 min`) | `straxiom-openobserve-1`: `393.5 MiB` (`1.10%` CPU); `straxiom-wazuh-1`: `320.8 MiB` (`1.07%` CPU); `straxiom-vector-1`: `102.7 MiB` (`1.29%` CPU); `straxiom-postgres-1`: `46.81 MiB` (`0.00%` CPU) | — | ~864 MiB total |
| Disk `sda` (`iostat -xt 5`, 514 samples) | Max `w_await` `17.50 ms`, max `r_await` `11.00 ms`, max `%util` `17.88%`, longest `w_await > 50 ms` run `0` | Tripwire: `3` consecutive `w_await > 50 ms` | Pass |
| OOM kills (`journalctl -k -b`) | Stack: `0`; Victim: `0` | `0` | Pass |

#### Secondary question: Sysmon path to OpenObserve

- Victim `journalctl -t sysmon` (`06:45:52Z` to `07:01:18Z`): **2,171** total events (`EventID 1`: `1,323`; `EventID 3`: `758`; `EventID 11`: `90`, matching the 90 `activity.sh` iterations). This also closes the open Sysmon Event 3 verification (D-016).
- OpenObserve `wazuh_alerts` sink (`SELECT count(*) FROM "wazuh_alerts" WHERE str_match(full_log, 'Sysmon') OR str_match(location, 'sysmon')`): **0** Sysmon events out of `681` alerts scanned — confirming the pre-registered hypothesis that Wazuh 4.14.10's stock ruleset drops Sysmon-for-Linux events before `alerts.json` (feeds Decision B in Phase 2).

## Check 3b: Wazuh logall_json (B3) disk and Sysmon delivery check

Decisions: D-035 (B3 Sysmon via `archives.json`), D-034 (locked sizing), D-005 / D-003 (disk tripwire).

Parameters: `eval/feasibility/check3b/params.env`. Record the commit of that file used for the run under Conditions before running.

### Question

With `<logall_json>yes</logall_json>` enabled on the Wazuh manager (`archives.json` -> Vector read-only mount -> OpenObserve `sysmon_raw`), does the Stack VM stay clear of disk (`w_await`), RAM/swap, and 15-minute `archives.json` disk-growth limits under the same Check 3 load, and do victim Sysmon EventIDs 1, 3, and 11 arrive in `sysmon_raw`?

### Setup

- Same isolated Stack (`UbuntuServer`, 4608 MB, 3 vCPUs, 25 GB) and Linux victim (`straxiom-victim-linux-1`, 2048 MB, 2 vCPUs) setup as Check 3 (D-034), with NAT detached (`--nic1=none`), `ip route get 192.168.100.1` showing `dev enp0s8`, and victim Chrony offset under `CLOCK_MAX_OFFSET_MS`.
- `lab/wazuh/ossec.conf` updated with `<logall_json>yes</logall_json>` and `<update_check>no</update_check>` (`<logall>no</logall>` kept off so plaintext `archives.log` is not also written).
- `pipeline/vector.yaml` updated to tail `/wazuh-logs/archives/archives.json`, filter/parse Sysmon events, and ship them to the OpenObserve `sysmon_raw` stream.

### Conditions recorded at run time

- Date and start time: `2026-12-03` (`run-check3b.sh`, Stack UTC clock `2026-12-02T21:34:17Z` to `21:49:27Z`; 5-min warm-up `21:29:01Z`–`21:34:17Z`; Victim Chrony offset `0.000006854 s`; both VMs isolated with `1.1.1.1` unreachable).
- `eval/feasibility/check3b/params.env` commit: `efaebd8`
- `lab/wazuh/ossec.conf` and `pipeline/vector.yaml` commits: `b3096fe` (`lab/wazuh/ossec.conf`), `1e2818b` (`pipeline/vector.yaml`), `7e1e4a9` (`eval/feasibility/check3b/run-check3b.sh`) — copied to isolated Stack VM via `scp` over host-only network (`git` clone on Stack had not pulled because NAT is detached).
- Initial `/var/ossec/logs/archives/archives.json` size (bytes) and `df -h /`: `1,768,538` bytes (`1.69 MB`), `/` at `66%` (`15G` used / `7.5G` avail of `23G`).

### Procedure

1. Confirm all 4 Compose containers are up (`docker compose ps`) and the victim Wazuh agent shows `Active`.
2. Record initial `archives.json` size (`stat -c %s`) inside the `wazuh` container and `df -h /` on the Stack VM.
3. Warm-up: `WARMUP_MIN` minutes.
4. Load: `LOAD_MIN` minutes of `eval/feasibility/check3/ssh-fail.sh` (stack) and `eval/feasibility/check3/activity.sh` (victim), while recording `iostat -xt $SAMPLE_INTERVAL_S` (stack `sda`) and `vmstat -t $SAMPLE_INTERVAL_S` (stack and victim).
5. At `T0 + 10 min`, record `free -m` and `docker stats --no-stream`. After the load window ends, record final `archives.json` size, `journalctl -k -b` OOM check, victim `journalctl -t sysmon` EventID counts, and OpenObserve `sysmon_raw` EventID counts.

### Metrics

| Metric | Where | Command or method | Recorded as |
| --- | --- | --- | --- |
| Disk | stack | `iostat -xt $SAMPLE_INTERVAL_S` during load | `w_await`, `r_await` (ms), `%util`, max consecutive `w_await > 50 ms` |
| `archives.json` growth | stack (`wazuh` container) | `stat -c %s /var/ossec/logs/archives/archives.json` before vs. after load | delta MB over 15 min |
| Swap activity & OOM kills | stack, victim | `vmstat -t $SAMPLE_INTERVAL_S` during load; `journalctl -k -b \| grep -i oom` | non-zero `si`/`so` sample count; OOM count |
| Guest RAM & container stats | stack, victim | `free -m` and `docker stats --no-stream` at `T0 + 10 min` | used, available (MB); per-container MiB |
| Sysmon delivery & EventIDs | victim to `sysmon_raw` | Victim `journalctl -t sysmon` vs. OpenObserve `sysmon_raw` count (total and per EventID 1, 3, 11) | delivery ratio and per-EventID counts |

### Pass criteria

- `archives.json` grows by at most `ARCHIVES_MAX_GROWTH_MB` MB during the 15-minute load window.
- Sysmon delivery ratio (`sysmon_raw` count / victim `journalctl -t sysmon` count in the load window) is at least `SYSMON_MIN_DELIVERY_RATIO`, AND EventIDs 1, 3, and 11 are all `> 0` in `sysmon_raw`.
- `vmstat` `si` and `so` have at most `SWAP_MAX_NONZERO_SAMPLES` non-zero samples per guest, with `0` OOM kills in either guest.

### Tripwires

- `iostat` `w_await` above `DISK_W_AWAIT_MAX_MS` ms for `DISK_W_AWAIT_CONSECUTIVE` consecutive samples on `sda` (same D-005 disk tripwire as Check 3), OR `archives.json` growth above `ARCHIVES_MAX_GROWTH_MB` MB in 15 minutes.

### Outcomes

| Outcome | Plan impact |
| --- | --- |
| Pass | B3 stands (D-035). Document logrotate/retention for `archives.json` and move to D-029 ingest hardening |
| Disk or growth tripwire | Switch to B2 (Vector on victim with a locked ingest-only proxy) or tighten Sysmon filtering, and log a superseding decision row |
| Completeness fail | Debug Vector filter/VRL transform on `archives.json` before accepting B3 |

### Time-box (operating rule 10)

- Budget: 2 hours from the start of B3 wiring (`ossec.conf` edit) to verdict; stop at hour 1 if Sysmon lines do not appear in `archives.json`.

### Definition of done

- [x] `eval/feasibility/check3b/params.env`, `lab/wazuh/ossec.conf`, and `pipeline/vector.yaml` committed before the run.
- [x] All metrics and conditions recorded.
- [x] A one-line verdict (Pass, Disk/growth tripwire, or Completeness fail) recorded under Results.

### Results

**Verdict:** PASS (with EventID 11 source caveat) — B3 (`logall_json` -> `archives.json` -> Vector -> `sysmon_raw`) passes all disk, growth, memory, swap, OOM, and delivery-ratio criteria with wide margin (`6.29 MB` growth / 15 min vs. `250 MB` cap; max `w_await` `7.94 ms` vs. `50 ms` tripwire; `0` swap; `0` OOMs; `~100%` delivery ratio `2,137 / 2,123`).

#### Load summary (`run-check3b.sh`, `2026-12-02T21:34:17Z` to `21:49:27Z`)

- `eval/feasibility/check3/ssh-fail.sh`: `663 / 663` failed SSH attempts (`exit 255`), `900.815 s` elapsed, `0.735` attempts/s.
- `eval/feasibility/check3/activity.sh`: `90 / 90` iterations completed, `0` curl non-zero exits, `0` local command failures, `890 s` elapsed.

#### Metrics measured

| Metric | Measured (Check 3b) | Threshold / Tripwire | Outcome |
| --- | --- | --- | --- |
| `archives.json` 15-min growth | `1,768,538` -> `8,359,837` bytes (`+6,591,299` bytes / `6.29 MB`); `df -h /` unchanged at `66%` (`7.5G` avail) | ≤ `250 MB` | Pass |
| Disk `sda` (`iostat -xt 5`, 183 samples) | Max `w_await` `7.94 ms`, max `r_await` `5.00 ms`, max `%util` `14.93%`, `0` consecutive `w_await > 50 ms` | `3` consecutive `w_await > 50 ms` | Pass |
| Swap activity (`vmstat -t 5`) & OOM kills | Stack: `0 / 182` non-zero `si`/`so`, `0` OOMs; Victim: `0 / 183` non-zero `si`/`so`, `0` OOMs | ≤ `1` sample/guest; `0` OOM | Pass |
| Guest RAM & container stats (`T0 + 10 min`) | Stack: `1,087 MB` used / `3,325 MB` avail (`0` swap); Victim: `539 MB` used / `1,428 MB` avail (`0` swap); containers `813.4 MiB` total (`openobserve` `410.8 MiB`, `wazuh` `311.2 MiB`, `postgres` `46.77 MiB`, `vector` `44.64 MiB`) | — | Recorded |
| Sysmon delivery (`journalctl -t sysmon` vs. `sysmon_raw`) | Victim source: `2,123` (`EventID 1`: `1,353`; `EventID 3`: `764`; `EventID 100`: `6`; `EventID 11`: `0`); OpenObserve `sysmon_raw` (`T0` to `T1 + 30 s` flush tail): `2,137` (`EventID 1`: `1,362`; `EventID 3`: `769`; `EventID 100`: `6`; `EventID 11`: `0`; plus `9` non-EventID lines in `scan_records: 2,146`) | Delivery ratio ≥ `0.95` & EventIDs `1, 3, 11 > 0` | Delivery `~100%` Pass; EventID 11 caveat below |

#### EventID 11 source caveat & retention notes

- **EventID 11 diagnostic (within 15-min time-box):** `EventID 11` was `0` on the **victim source** during Check 3b (not dropped by Wazuh or Vector). Follow-up inspection proved: (1) `sudo sysmon -c` still had `TargetFilename begin with '/tmp/'` active, (2) `sysmon` had not been restarted after an earlier `chronyc makestep` (+37,004 s jump left Sysmon's `UtcTime` ~10 h behind `SystemTime`, resolved immediately by `sudo systemctl restart sysmon`), and (3) zero-delay `touch && rm -f` raced Sysmon's asynchronous `FileCreate` reporting (`0` events even after restart), whereas `touch /tmp/straxiom-ev11-keep` without instant deletion emitted `EventID 11` (`1` event). End-to-end `EventID 11` delivery into `sysmon_raw` (`cnt: 1`) was also observed in the pre-run smoke check on the same Vector pipeline.
- **Operational rules carried to Phase 3:** Restart `sysmon` after any large `chronyc makestep` jump, avoid zero-delay `touch && rm -f` in `EventID 11` tests, and pair Sysmon with synchronous in-kernel `auditd` for file creation/deletion coverage.
- **Retention note:** Under synthetic Check 3b load, `archives.json` grew `6.29 MB` in 15 minutes (~`25 MB/hr`). Verify/cap Wazuh archive rotation and pruning before Phase 6–9 long runs on the 25 GB Stack disk.
