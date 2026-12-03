#!/usr/bin/env bash
# run-check3b.sh - single-command Check 3b runner on the Stack VM.
# Throwaway measurement tool (docs/feasibility.md, Check 3b).
#
# Runs from the Stack VM (192.168.100.10): pre-flight checks, chrony sync on
# the Victim (.21), disk/swap monitors, 15-min ssh-fail + activity load, T0+10
# stats, and the post-run OpenObserve vs. journalctl Sysmon completeness report.
#
# Usage (on Stack VM, inside repo root):
#   bash eval/feasibility/check3b/run-check3b.sh [victim_user] [--skip-warmup]

set -u

if [ -z "${BASH_VERSINFO:-}" ] || [ "${BASH_VERSINFO[0]}" -lt 5 ]; then
    echo "run-check3b.sh: needs bash >= 5" >&2
    exit 2
fi

SCRIPT_DIR=$(cd "$(dirname "$0")" && pwd) || exit 2
REPO_ROOT=$(cd "$SCRIPT_DIR/../../.." && pwd) || exit 2
PARAMS_FILE="$SCRIPT_DIR/params.env"
ENV_FILE="$REPO_ROOT/.env"
LAB_DIR="$REPO_ROOT/lab"

VICTIM_USER="${USER:-}"
SKIP_WARMUP=0
for arg in "$@"; do
    case "$arg" in
        --skip-warmup) SKIP_WARMUP=1 ;;
        -h|--help)
            echo "Usage: bash eval/feasibility/check3b/run-check3b.sh [victim_user] [--skip-warmup]"
            exit 0
            ;;
        *)
            VICTIM_USER="$arg"
            ;;
    esac
done

if [ -z "$VICTIM_USER" ]; then
    echo "run-check3b.sh: victim_user not set (pass as arg 1)" >&2
    exit 2
fi

if [ ! -r "$PARAMS_FILE" ]; then
    echo "run-check3b.sh: cannot read $PARAMS_FILE" >&2
    exit 2
fi
# shellcheck source=params.env
. "$PARAMS_FILE"

if [ ! -r "$ENV_FILE" ]; then
    echo "run-check3b.sh: cannot read $ENV_FILE" >&2
    exit 2
fi
set -a
# shellcheck disable=SC1090
. "$ENV_FILE"
set +a

: "${STACK_IP:?missing in params.env}"
: "${VICTIM_IP:?missing in params.env}"
: "${OPENOBSERVE_PORT:?missing in params.env}"
: "${WARMUP_MIN:?missing in params.env}"
: "${LOAD_MIN:?missing in params.env}"
: "${SAMPLE_INTERVAL_S:?missing in params.env}"
: "${CLOCK_MAX_OFFSET_MS:?missing in params.env}"
: "${ARCHIVES_MAX_GROWTH_MB:?missing in params.env}"
: "${SYSMON_MIN_DELIVERY_RATIO:?missing in params.env}"
: "${DISK_W_AWAIT_MAX_MS:?missing in params.env}"
: "${ZO_ROOT_USER_EMAIL:?missing in .env}"
: "${ZO_ROOT_USER_PASSWORD:?missing in .env}"

for cmd in iostat vmstat ssh scp ssh-keygen curl awk grep; do
    if ! command -v "$cmd" >/dev/null 2>&1; then
        echo "run-check3b.sh: missing required command: $cmd" >&2
        exit 2
    fi
done

if ! ssh-keygen -F "$VICTIM_IP" >/dev/null 2>&1; then
    echo "run-check3b.sh: $VICTIM_IP not in ~/.ssh/known_hosts. Seed it first:" >&2
    echo "  ssh-keyscan -H $VICTIM_IP >> ~/.ssh/known_hosts" >&2
    exit 2
fi

export TZ=UTC
STAMP=$(date -u +%Y%m%dT%H%M%SZ)
CTL_PATH="/tmp/check3b-ctl-$$"
VICTIM_TARGET="$VICTIM_USER@$VICTIM_IP"

IOSTAT_LOG="/tmp/check3b-iostat-$STAMP.txt"
STACK_VMSTAT_LOG="/tmp/check3b-vmstat-stack-$STAMP.txt"
VICTIM_VMSTAT_LOG="/tmp/check3b-vmstat-victim-$STAMP.txt"
SSH_FAIL_CSV="/tmp/check3b-ssh-fail-$STAMP.csv"
SSH_FAIL_OUT="/tmp/check3b-ssh-fail-out-$STAMP.txt"
ACTIVITY_CSV="/tmp/check3b-activity-$STAMP.csv"
ACTIVITY_OUT="/tmp/check3b-activity-out-$STAMP.txt"
T10_LOG="/tmp/check3b-t10-$STAMP.txt"
REPORT_FILE="/tmp/check3b-report-$STAMP.txt"

SUDO_KA_PID=""
IO_PID=""
VM_PID=""
T10_PID=""
SSH_FAIL_PID=""
ACTIVITY_PID=""
VICTIM_VM_PID=""

vssh() {
    ssh -S "$CTL_PATH" -o BatchMode=yes "$VICTIM_TARGET" "$@"
}

cleanup() {
    local rc=$?
    for pid in "$IO_PID" "$VM_PID" "$T10_PID" "$SSH_FAIL_PID" "$ACTIVITY_PID" "$SUDO_KA_PID"; do
        if [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null; then
            kill "$pid" 2>/dev/null || true
            wait "$pid" 2>/dev/null || true
        fi
    done
    if [ -n "$VICTIM_VM_PID" ] && [ -S "$CTL_PATH" ]; then
        vssh "kill $VICTIM_VM_PID 2>/dev/null || true" >/dev/null 2>&1 || true
    fi
    if [ -S "$CTL_PATH" ]; then
        ssh -S "$CTL_PATH" -O exit "$VICTIM_TARGET" >/dev/null 2>&1 || true
    fi
    rm -f "$CTL_PATH" 2>/dev/null || true
    exit "$rc"
}
trap cleanup EXIT INT TERM

echo "=== Check 3b Runner ($STAMP) ==="
echo "Stack sudo auth + keepalive..."
sudo -v || exit 1
(
    while true; do
        sleep 60
        sudo -n true 2>/dev/null || exit 0
    done
) &
SUDO_KA_PID=$!

echo "Opening single SSH ControlMaster to $VICTIM_TARGET..."
ssh -M -N -f -S "$CTL_PATH" -o ControlPersist=25m "$VICTIM_TARGET" || {
    echo "Failed to open SSH ControlMaster to $VICTIM_TARGET" >&2
    exit 1
}

echo "--- Pre-flight: Isolation ---"
if ip route get 1.1.1.1 >/dev/null 2>&1; then
    echo "FAIL: Stack has route to 1.1.1.1 (NAT still attached?)" >&2
    exit 1
fi
if vssh "ip route get 1.1.1.1" >/dev/null 2>&1; then
    echo "FAIL: Victim has route to 1.1.1.1 (NAT still attached?)" >&2
    exit 1
fi
echo "Isolation OK (both VMs unreachable to 1.1.1.1)."

echo "--- Pre-flight: Victim Chrony Sync ---"
TRACK=$(vssh "chronyc tracking")
echo "$TRACK" | grep -E 'Reference ID|System time|Last offset' || true
OFFSET_ABS=$(echo "$TRACK" | awk -F':' '/System time/ { gsub(/[^0-9.]/, "", $2); print $2 }')
MAX_OFFSET_S=$(awk -v ms="$CLOCK_MAX_OFFSET_MS" 'BEGIN { printf "%.6f", ms / 1000.0 }')
NEEDS_STEP=$(awk -v off="${OFFSET_ABS:-999}" -v maxs="$MAX_OFFSET_S" 'BEGIN { print (off + 0 > maxs + 0) ? 1 : 0 }')
if [ "$NEEDS_STEP" -eq 1 ]; then
    echo "Victim clock offset (${OFFSET_ABS}s) exceeds ${MAX_OFFSET_S}s; running sudo chronyc makestep..."
    ssh -t -S "$CTL_PATH" "$VICTIM_TARGET" "sudo chronyc makestep"
    sleep 2
    TRACK2=$(vssh "chronyc tracking")
    echo "$TRACK2" | grep -E 'Reference ID|System time|Last offset' || true
    OFFSET_ABS2=$(echo "$TRACK2" | awk -F':' '/System time/ { gsub(/[^0-9.]/, "", $2); print $2 }')
    STILL_BAD=$(awk -v off="${OFFSET_ABS2:-999}" -v maxs="$MAX_OFFSET_S" 'BEGIN { print (off + 0 > maxs + 0) ? 1 : 0 }')
    if [ "$STILL_BAD" -eq 1 ]; then
        echo "FAIL: Victim clock offset still ${OFFSET_ABS2}s after makestep" >&2
        exit 1
    fi
fi

echo "--- Pre-flight: Compose, Agent, Victim Scripts ---"
cd "$LAB_DIR" || exit 1
sudo docker compose ps
sudo docker compose exec -T wazuh /var/ossec/bin/agent_control -l

if ! vssh "test -r ~/check3/activity.sh && test -r ~/check3/params.env"; then
    echo "Copying activity.sh and params.env to $VICTIM_TARGET:~/check3/..."
    vssh "mkdir -p ~/check3"
    scp -o "ControlPath=$CTL_PATH" \
        "$REPO_ROOT/eval/feasibility/check3/activity.sh" \
        "$REPO_ROOT/eval/feasibility/check3/params.env" \
        "$VICTIM_TARGET:~/check3/"
fi

# Warm up sudo check on Victim for journalctl if needed later
VICTIM_NEEDS_SUDO_JCTL=0
if ! vssh "journalctl -t sysmon -n 1 >/dev/null 2>&1"; then
    VICTIM_NEEDS_SUDO_JCTL=1
fi

ARCHIVES_START_BYTES=$(sudo docker compose exec -T wazuh stat -c %s /var/ossec/logs/archives/archives.json)
DF_START=$(df -h /)
echo "Initial archives.json bytes: $ARCHIVES_START_BYTES"

if [ "$SKIP_WARMUP" -eq 0 ] && [ "$WARMUP_MIN" -gt 0 ]; then
    echo "--- Warm-up: sleeping ${WARMUP_MIN}m ---"
    sleep "$(( WARMUP_MIN * 60 ))"
else
    echo "--- Warm-up skipped ---"
fi

echo "--- Starting ${LOAD_MIN}-minute Check 3b Load ---"
T0=$(date -u +%Y-%m-%dT%H:%M:%SZ)
T0_US=$(( $(date +%s) * 1000000 ))
echo "T0=$T0 T0_US=$T0_US"

iostat -xt "$SAMPLE_INTERVAL_S" > "$IOSTAT_LOG" &
IO_PID=$!
vmstat -t "$SAMPLE_INTERVAL_S" > "$STACK_VMSTAT_LOG" &
VM_PID=$!

VICTIM_VM_PID=$(vssh "nohup vmstat -t $SAMPLE_INTERVAL_S > $VICTIM_VMSTAT_LOG 2>&1 </dev/null & echo \$!")

T10_DELAY_S=600
if [ "$LOAD_MIN" -lt 11 ]; then
    T10_DELAY_S=$(( LOAD_MIN * 30 ))
fi
(
    sleep "$T10_DELAY_S"
    {
        echo "=== Mid-run snapshot at T0+${T10_DELAY_S}s ($(date -u +%Y-%m-%dT%H:%M:%SZ)) ==="
        echo "--- Stack free -m ---"
        free -m
        echo "--- Docker stats --no-stream ---"
        sudo docker stats --no-stream
        echo "--- Victim free -m ---"
        vssh "free -m"
    } > "$T10_LOG" 2>&1
) &
T10_PID=$!

(
    cd "$REPO_ROOT" || exit 1
    bash eval/feasibility/check3/ssh-fail.sh "$SSH_FAIL_CSV" > "$SSH_FAIL_OUT" 2>&1
) &
SSH_FAIL_PID=$!

vssh "bash ~/check3/activity.sh $ACTIVITY_CSV" > "$ACTIVITY_OUT" 2>&1 &
ACTIVITY_PID=$!

echo "Load running (ssh-fail PID=$SSH_FAIL_PID, activity PID=$ACTIVITY_PID)..."
wait "$SSH_FAIL_PID" || echo "WARNING: ssh-fail.sh exited non-zero"
SSH_FAIL_PID=""
wait "$ACTIVITY_PID" || echo "WARNING: activity.sh exited non-zero"
ACTIVITY_PID=""

echo "Waiting 10s for final batch flush..."
sleep 10

T1=$(date -u +%Y-%m-%dT%H:%M:%SZ)
T1_US=$(( $(date +%s) * 1000000 ))
echo "T1=$T1 T1_US=$T1_US"

for pid in "$IO_PID" "$VM_PID" "$T10_PID"; do
    if [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null; then
        kill "$pid" 2>/dev/null || true
        wait "$pid" 2>/dev/null || true
    fi
done
IO_PID=""; VM_PID=""; T10_PID=""

if [ -n "$VICTIM_VM_PID" ]; then
    vssh "kill $VICTIM_VM_PID 2>/dev/null || true"
    VICTIM_VM_PID=""
fi

ARCHIVES_END_BYTES=$(sudo docker compose exec -T wazuh stat -c %s /var/ossec/logs/archives/archives.json)
ARCHIVES_DELTA_BYTES=$(( ARCHIVES_END_BYTES - ARCHIVES_START_BYTES ))
ARCHIVES_DELTA_MB=$(awk -v d="$ARCHIVES_DELTA_BYTES" 'BEGIN { printf "%.2f", d / 1048576.0 }')
DF_END=$(df -h /)

STACK_OOM=$(journalctl -k -b | grep -ic oom || true)
VICTIM_OOM=$(vssh "journalctl -k -b | grep -ic oom || true")

IO_SUMMARY=$(awk -v thr="$DISK_W_AWAIT_MAX_MS" '
    $1=="Device" {
        for (i=1; i<=NF; i++) {
            if ($i=="r_await") rc=i
            if ($i=="w_await") wc=i
            if ($i=="%util")   uc=i
        }
        next
    }
    $1=="sda" && wc>0 {
        r=$(rc)+0; w=$(wc)+0; u=$(uc)+0
        if (r>maxr) maxr=r
        if (w>maxw) maxw=w
        if (u>maxu) maxu=u
        if (w>thr) { c++; if (c>mc) mc=c } else c=0
        n++
    }
    END {
        printf "samples=%d max_r_await=%.2f max_w_await=%.2f max_util=%.2f max_consec_gt%s=%d\n",
               n+0, maxr+0, maxw+0, maxu+0, thr, mc+0
    }
' "$IOSTAT_LOG")

STACK_VMSTAT_SUMMARY=$(awk '
    /si/ && /so/ {
        for (i=1; i<=NF; i++) { if ($i=="si") sic=i; if ($i=="so") soc=i }
        next
    }
    sic>0 && $1~/^[0-9]+$/ {
        if ($(sic)+0>0 || $(soc)+0>0) nz++
        n++
    }
    END { printf "stack_vmstat samples=%d nonzero_si_so=%d\n", n+0, nz+0 }
' "$STACK_VMSTAT_LOG")

VICTIM_VMSTAT_SUMMARY=$(vssh "awk '
    /si/ && /so/ {
        for (i=1; i<=NF; i++) { if (\$i==\"si\") sic=i; if (\$i==\"so\") soc=i }
        next
    }
    sic>0 && \$1~/^[0-9]+$/ {
        if (\$(sic)+0>0 || \$(soc)+0>0) nz++
        n++
    }
    END { printf \"victim_vmstat samples=%d nonzero_si_so=%d\\n\", n+0, nz+0 }
' $VICTIM_VMSTAT_LOG")

if [ "$VICTIM_NEEDS_SUDO_JCTL" -eq 1 ]; then
    echo "Victim journalctl needs sudo; prompting once if required..."
    VICTIM_SYSMON_COUNTS=$(ssh -t -S "$CTL_PATH" "$VICTIM_TARGET" \
        "sudo journalctl -t sysmon --since '$T0' --until '$T1' -o cat | grep -o '<EventID>[0-9]*</EventID>' | sort | uniq -c")
else
    VICTIM_SYSMON_COUNTS=$(vssh \
        "journalctl -t sysmon --since '$T0' --until '$T1' -o cat | grep -o '<EventID>[0-9]*</EventID>' | sort | uniq -c")
fi

END_US=$(( T1_US + 30000000 ))
O2_RESPONSE=$(curl -s -u "$ZO_ROOT_USER_EMAIL:$ZO_ROOT_USER_PASSWORD" \
    -H "Content-Type: application/json" \
    -X POST "http://${STACK_IP}:${OPENOBSERVE_PORT}/api/default/_search" \
    -d "{\"query\":{\"sql\":\"SELECT sysmon_event_id, count(*) AS cnt FROM \\\"sysmon_raw\\\" GROUP BY sysmon_event_id\",\"start_time\":$T0_US,\"end_time\":$END_US,\"from\":0,\"size\":20}}")

{
    echo "========================================"
    echo "CHECK 3b REPORT ($STAMP)"
    echo "========================================"
    echo "Window UTC : $T0 -> $T1"
    echo "Window us  : $T0_US -> $END_US"
    echo ""
    echo "--- Git commits (repo on Stack) ---"
    git -C "$REPO_ROOT" log -1 --oneline eval/feasibility/check3b/params.env 2>/dev/null || true
    git -C "$REPO_ROOT" log -1 --oneline lab/wazuh/ossec.conf 2>/dev/null || true
    git -C "$REPO_ROOT" log -1 --oneline pipeline/vector.yaml 2>/dev/null || true
    echo ""
    echo "--- ssh-fail.sh summary ---"
    cat "$SSH_FAIL_OUT"
    echo ""
    echo "--- activity.sh summary ---"
    cat "$ACTIVITY_OUT"
    echo ""
    if [ -r "$T10_LOG" ]; then
        cat "$T10_LOG"
        echo ""
    fi
    echo "--- archives.json & disk ---"
    echo "start_bytes : $ARCHIVES_START_BYTES"
    echo "end_bytes   : $ARCHIVES_END_BYTES"
    echo "delta_bytes : $ARCHIVES_DELTA_BYTES ($ARCHIVES_DELTA_MB MB; max=$ARCHIVES_MAX_GROWTH_MB MB)"
    echo "df -h / (start):"
    echo "$DF_START"
    echo "df -h / (end):"
    echo "$DF_END"
    echo ""
    echo "--- Disk iostat & Guest vmstat & OOM ---"
    echo "$IO_SUMMARY"
    echo "$STACK_VMSTAT_SUMMARY"
    echo "$VICTIM_VMSTAT_SUMMARY"
    echo "stack_oom=$STACK_OOM victim_oom=$VICTIM_OOM"
    echo ""
    echo "--- Victim source Sysmon EventID counts ($T0 .. $T1) ---"
    echo "$VICTIM_SYSMON_COUNTS"
    echo ""
    echo "--- OpenObserve sysmon_raw sink response ---"
    echo "$O2_RESPONSE"
    echo ""
    echo "Saved report: $REPORT_FILE"
} | tee "$REPORT_FILE"
