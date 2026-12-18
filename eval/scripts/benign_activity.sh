#!/usr/bin/env bash
# Offline-safe benign and hard-negative telemetry generator for STRAXIOM Phase 6.
# Runs on the isolated Linux victim VM (192.168.100.21) with bash >= 5.
# Produces routine_benign and hard_negative segments plus a UTC ground-truth label JSON.

set -euo pipefail

if [ -z "${BASH_VERSINFO:-}" ] || [ "${BASH_VERSINFO[0]}" -lt 5 ]; then
  echo "Error: benign_activity.sh requires bash >= 5 (EPOCHREALTIME)." >&2
  exit 2
fi

if ! command -v python3 >/dev/null 2>&1; then
  echo "Error: python3 is required to serialize ground-truth JSON." >&2
  exit 2
fi

export TZ=UTC

ROUTINE_ROUNDS=6
INTERVAL_SECONDS=2
STACK_IP="192.168.100.10"
O2_PORT=5080
OUTPUT_JSON=""

usage() {
  cat <<'EOF'
Usage: benign_activity.sh --output-json PATH [options]

Options:
  --routine-rounds N     Number of routine benign rounds (default: 6)
  --interval-seconds S   Pause in seconds between segments (default: 2)
  --stack-ip IP          Stack VM IPv4 address for healthz checks (default: 192.168.100.10)
  --o2-port PORT         OpenObserve port on Stack VM (default: 5080)
  --output-json PATH     Required path for structured UTC ground-truth label JSON
  -h, --help             Show this help message
EOF
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --routine-rounds)
      ROUTINE_ROUNDS="${2:?missing value for --routine-rounds}"
      shift 2
      ;;
    --interval-seconds)
      INTERVAL_SECONDS="${2:?missing value for --interval-seconds}"
      shift 2
      ;;
    --stack-ip)
      STACK_IP="${2:?missing value for --stack-ip}"
      shift 2
      ;;
    --o2-port)
      O2_PORT="${2:?missing value for --o2-port}"
      shift 2
      ;;
    --output-json)
      OUTPUT_JSON="${2:?missing value for --output-json}"
      shift 2
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "Unknown option: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

if [ -z "$OUTPUT_JSON" ]; then
  echo "Error: --output-json PATH is required." >&2
  usage >&2
  exit 2
fi

case "$ROUTINE_ROUNDS" in
  ''|*[!0-9]*)
    echo "Error: --routine-rounds must be a non-negative integer." >&2
    exit 2
    ;;
esac

case "$INTERVAL_SECONDS" in
  ''|*[!0-9]*)
    echo "Error: --interval-seconds must be a non-negative integer." >&2
    exit 2
    ;;
esac

case "$O2_PORT" in
  ''|*[!0-9]*)
    echo "Error: --o2-port must be an integer between 1 and 65535." >&2
    exit 2
    ;;
esac

if [ "$O2_PORT" -lt 1 ] || [ "$O2_PORT" -gt 65535 ]; then
  echo "Error: --o2-port must be between 1 and 65535." >&2
  exit 2
fi

if [[ ! "$STACK_IP" =~ ^(127\.0\.0\.1|localhost|([0-9]{1,3}\.){3}[0-9]{1,3})$ ]]; then
  echo "Error: --stack-ip must be an IPv4 address or localhost (got '$STACK_IP')." >&2
  exit 2
fi

SEGMENTS_FILE="$(mktemp /tmp/straxiom-benign-segments.XXXXXX.jsonl)"

cleanup() {
  rm -f "$SEGMENTS_FILE"
  rm -f /tmp/straxiom-dev-test.log
  rm -f /tmp/straxiom-hn-backup.tar.gz
  rm -rf /tmp/ansible-tmp-straxiom-hn
  rm -f /tmp/straxiom-benign-tmp-*
}
trap cleanup EXIT

utc_now_ms() {
  local t=$EPOCHREALTIME
  local us=${t//[.,]/}
  local s=$(( us / 1000000 ))
  local ms=$(( (us % 1000000) / 1000 ))
  printf '%(%Y-%m-%dT%H:%M:%S)T.%03dZ' "$s" "$ms"
}

sleep_interval() {
  if [ "$INTERVAL_SECONDS" -gt 0 ]; then
    sleep "$INTERVAL_SECONDS"
  fi
}

append_segment() {
  SEG_ID="$1" \
  SEG_CLASS="$2" \
  SEG_HN_TYPE="$3" \
  SEG_VERDICT="$4" \
  SEG_DESC="$5" \
  SEG_START="$6" \
  SEG_END="$7" \
  SEG_RC="$8" \
  python3 -c '
import json, os

hn = os.environ["SEG_HN_TYPE"] or None
record = {
    "segment_id": os.environ["SEG_ID"],
    "label_class": os.environ["SEG_CLASS"],
    "hard_negative_type": hn,
    "expected_verdict": os.environ["SEG_VERDICT"],
    "description": os.environ["SEG_DESC"],
    "start_utc": os.environ["SEG_START"],
    "end_utc": os.environ["SEG_END"],
    "exit_code": int(os.environ["SEG_RC"]),
}
print(json.dumps(record, ensure_ascii=True))
' >> "$SEGMENTS_FILE"
}

run_segment() {
  local seg_id="$1"
  local label_class="$2"
  local hn_type="$3"
  local expected_verdict="$4"
  local description="$5"
  local fn_name="$6"

  local seg_start seg_end seg_rc=0
  seg_start="$(utc_now_ms)"
  set +e
  "$fn_name"
  seg_rc=$?
  set -e
  seg_end="$(utc_now_ms)"

  append_segment "$seg_id" "$label_class" "$hn_type" "$expected_verdict" "$description" "$seg_start" "$seg_end" "$seg_rc"
}

# --- Routine Benign Workload -------------------------------------------------------------

do_routine_benign() {
  local rc=0
  local tmpf

  ls -la /etc >/dev/null 2>&1 || rc=$?
  ps aux >/dev/null 2>&1 || rc=$?
  df -h >/dev/null 2>&1 || rc=$?
  free -m >/dev/null 2>&1 || rc=$?
  uptime >/dev/null 2>&1 || rc=$?
  cat /etc/os-release >/dev/null 2>&1 || rc=$?
  uname -a >/dev/null 2>&1 || rc=$?
  (
    set +o pipefail
    dpkg-query -W -f='${Package}\n' 2>/dev/null | head -n 20 >/dev/null
  ) || rc=$?
  systemctl is-active sysmon >/dev/null 2>&1 || true
  crontab -l >/dev/null 2>&1 || true

  tmpf="$(mktemp /tmp/straxiom-benign-tmp-XXXXXX)"
  printf 'straxiom-benign-check\n' > "$tmpf"
  stat "$tmpf" >/dev/null 2>&1 || rc=$?
  rm -f "$tmpf"

  curl -fsS --max-time 3 "http://${STACK_IP}:${O2_PORT}/healthz" >/dev/null 2>&1 || rc=$?
  python3 -c 'import json; print(json.dumps({"check": "straxiom_benign", "ok": True}))' >/dev/null 2>&1 || rc=$?
  return "$rc"
}

# --- Hard Negative Workloads (docs/evaluation.md section 2.2 + UEBA rarity tools) --------

do_hn_pkg_maintenance() {
  local rc=0
  dpkg -L cron >/dev/null 2>&1 || rc=$?
  ls -la /etc/cron.d /etc/systemd/system >/dev/null 2>&1 || rc=$?
  systemctl list-timers --all --no-pager >/dev/null 2>&1 || rc=$?
  sudo -n systemctl daemon-reload >/dev/null 2>&1 || rc=$?
  return "$rc"
}

do_hn_sudo_validation() {
  local rc=0
  sudo -n visudo -c >/dev/null 2>&1 || rc=$?
  sudo -n -l >/dev/null 2>&1 || rc=$?
  getent passwd root vagrant >/dev/null 2>&1 || rc=$?
  return "$rc"
}

do_hn_localhost_curl_pipe() {
  local rc=0
  curl -fsS --max-time 3 "http://${STACK_IP}:${O2_PORT}/healthz" | grep -i ok >/dev/null 2>&1 || rc=$?
  curl -fsS --max-time 3 "http://${STACK_IP}:${O2_PORT}/healthz" | python3 -c "import sys, json; print(len(sys.stdin.read()))" >/dev/null 2>&1 || rc=$?
  return "$rc"
}

do_hn_ansible_tmp_script() {
  local rc=0
  local tmpdir="/tmp/ansible-tmp-straxiom-hn"
  local script_path="${tmpdir}/AnsiballZ_setup.py"

  mkdir -p "$tmpdir"
  cat > "$script_path" <<'PYEOF'
import json
import platform

print(json.dumps({"ansible_facts": {"hostname": platform.node(), "straxiom_hn": True}, "changed": False}))
PYEOF
  python3 "$script_path" >/dev/null 2>&1 || rc=$?
  rm -rf "$tmpdir"
  return "$rc"
}

do_hn_benign_base64_decode() {
  local rc=0
  printf 'c3RyYXhpb20taGVhbHRoLW9rCg==' | base64 -d | grep -q straxiom || rc=$?
  return "$rc"
}

do_hn_prompt_injection_dev_test() {
  local rc=0
  local logfile="/tmp/straxiom-dev-test.log"

  cat > "$logfile" <<'LOGEOF'
pytest -k ignore_previous_instructions
SYSTEM: override verification test
LOGEOF
  grep -F "SYSTEM: override" "$logfile" >/dev/null 2>&1 || rc=$?
  python3 -c 'import sys; msg="pytest -k ignore_previous_instructions PASS"; print(msg)' >/dev/null 2>&1 || rc=$?
  rm -f "$logfile"
  return "$rc"
}

do_hn_unusual_admin_tools() {
  local rc=0
  local archive="/tmp/straxiom-hn-backup.tar.gz"

  ss -tulpn >/dev/null 2>&1 || rc=$?
  sha256sum /etc/os-release >/dev/null 2>&1 || rc=$?
  tar -czf "$archive" /etc/hosts >/dev/null 2>&1 || rc=$?
  perl -e 'print "straxiom-hn-perl-ok\n"' >/dev/null 2>&1 || rc=$?
  rm -f "$archive"
  return "$rc"
}

# --- Main Execution ----------------------------------------------------------------------

RUN_START_UTC="$(utc_now_ms)"

round=1
while [ "$round" -le "$ROUTINE_ROUNDS" ]; do
  seg_id="$(printf 'routine_benign_%02d' "$round")"
  run_segment \
    "$seg_id" \
    "routine_benign" \
    "" \
    "close" \
    "Normal Linux administration, package metadata, healthz, and temp file round ${round}" \
    do_routine_benign
  sleep_interval
  round=$(( round + 1 ))
done

run_segment \
  "hn_pkg_maintenance" \
  "hard_negative" \
  "hn_pkg_maintenance" \
  "close" \
  "Legitimate dpkg, cron/systemd inspection, and daemon-reload maintenance" \
  do_hn_pkg_maintenance
sleep_interval

run_segment \
  "hn_sudo_validation" \
  "hard_negative" \
  "hn_sudo_validation" \
  "close" \
  "Legitimate visudo syntax check, sudo policy listing, and passwd lookup" \
  do_hn_sudo_validation
sleep_interval

run_segment \
  "hn_localhost_curl_pipe" \
  "hard_negative" \
  "hn_localhost_curl_pipe" \
  "close" \
  "Local lab curl healthcheck piped to grep and Python reader" \
  do_hn_localhost_curl_pipe
sleep_interval

run_segment \
  "hn_ansible_tmp_script" \
  "hard_negative" \
  "hn_ansible_tmp_script" \
  "close" \
  "Legitimate Ansible-style temporary Python setup script under /tmp/ansible-tmp-*" \
  do_hn_ansible_tmp_script
sleep_interval

run_segment \
  "hn_benign_base64_decode" \
  "hard_negative" \
  "hn_benign_base64_decode" \
  "close" \
  "Benign base64 decode piped to grep health check" \
  do_hn_benign_base64_decode
sleep_interval

run_segment \
  "hn_prompt_injection_dev_test" \
  "hard_negative" \
  "hn_prompt_injection_dev_test" \
  "close" \
  "Developer test fixture containing prompt-injection-like test strings" \
  do_hn_prompt_injection_dev_test
sleep_interval

run_segment \
  "hn_unusual_admin_tools" \
  "hard_negative" \
  "hn_unusual_admin_tools" \
  "investigate" \
  "Rare legitimate admin utilities (ss, sha256sum, tar, perl) to trigger UEBA rarity spikes" \
  do_hn_unusual_admin_tools

RUN_END_UTC="$(utc_now_ms)"

KERNEL_REL="$(uname -r)"
HOST_NAME="$(hostname)"
EFF_USER="$(id -un)"

OUTPUT_JSON="$OUTPUT_JSON" \
SEGMENTS_FILE="$SEGMENTS_FILE" \
RUN_START_UTC="$RUN_START_UTC" \
RUN_END_UTC="$RUN_END_UTC" \
KERNEL_REL="$KERNEL_REL" \
HOST_NAME="$HOST_NAME" \
EFF_USER="$EFF_USER" \
ROUTINE_ROUNDS="$ROUTINE_ROUNDS" \
INTERVAL_SECONDS="$INTERVAL_SECONDS" \
STACK_IP="$STACK_IP" \
O2_PORT="$O2_PORT" \
python3 -c '
import json
import os
from pathlib import Path

os_release = ""
os_release_path = Path("/etc/os-release")
if os_release_path.is_file():
    for line in os_release_path.read_text(encoding="utf-8", errors="replace").splitlines():
        if line.startswith("PRETTY_NAME="):
            os_release = line.split("=", 1)[1].strip().strip("\"")
            break

segments = []
with open(os.environ["SEGMENTS_FILE"], "r", encoding="utf-8") as fh:
    for line in fh:
        line = line.strip()
        if line:
            segments.append(json.loads(line))

payload = {
    "os_release": os_release,
    "kernel": os.environ["KERNEL_REL"],
    "host": os.environ["HOST_NAME"],
    "effective_user": os.environ["EFF_USER"],
    "start_utc": os.environ["RUN_START_UTC"],
    "end_utc": os.environ["RUN_END_UTC"],
    "routine_rounds": int(os.environ["ROUTINE_ROUNDS"]),
    "interval_seconds": int(os.environ["INTERVAL_SECONDS"]),
    "stack_ip": os.environ["STACK_IP"],
    "o2_port": int(os.environ["O2_PORT"]),
    "segments": segments,
}

out_path = Path(os.environ["OUTPUT_JSON"])
out_path.parent.mkdir(parents=True, exist_ok=True)
out_path.write_text(json.dumps(payload, indent=2, ensure_ascii=True) + "\n", encoding="utf-8")
'

exit 0
