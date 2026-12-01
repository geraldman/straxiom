#!/usr/bin/env bash
# markers.sh - end-to-end ingest-latency marker probe for Check 3 (D-032).
# Throwaway measurement tool.
#
# Where it runs: on the STACK VM (192.168.100.10), from the repo root (or anywhere).
#
# Waits 60 s (minute 1 of load), then sends MARKER_COUNT failed SSH logins spaced
# MARKER_SPACING_S apart using unique usernames marker-1..marker-N. Each marker is
# polled in OpenObserve's wazuh_alerts stream every MARKER_POLL_INTERVAL_S seconds
# up to 120 s, recording sent/found timestamps and upper-bound latency in ms.
#
# Usage:
#   bash eval/feasibility/check3/markers.sh
#   bash eval/feasibility/check3/markers.sh ~/check3-run3/markers.csv

set -u

# --- environment checks ------------------------------------------------------------------
if [ -z "${BASH_VERSINFO:-}" ] || [ "${BASH_VERSINFO[0]}" -lt 5 ]; then
    echo "markers.sh: needs bash >= 5" >&2
    exit 2
fi

script_dir=$(cd "$(dirname "$0")" && pwd) || exit 2
repo_root=$(cd "$script_dir/../../.." && pwd) || exit 2
params="$script_dir/params.env"
env_file="$repo_root/.env"

if [ ! -r "$params" ]; then
    echo "markers.sh: cannot read $params" >&2
    exit 2
fi
if [ ! -r "$env_file" ]; then
    echo "markers.sh: cannot read $env_file" >&2
    exit 2
fi

# shellcheck source=params.env
. "$params"

: "${STACK_IP:?STACK_IP not set in params.env}"
: "${VICTIM_IP:?VICTIM_IP not set in params.env}"
: "${OPENOBSERVE_PORT:?OPENOBSERVE_PORT not set in params.env}"
: "${SSH_CONNECT_TIMEOUT_S:?SSH_CONNECT_TIMEOUT_S not set in params.env}"
: "${MARKER_COUNT:?MARKER_COUNT not set in params.env}"
: "${MARKER_SPACING_S:?MARKER_SPACING_S not set in params.env}"
: "${MARKER_POLL_INTERVAL_S:?MARKER_POLL_INTERVAL_S not set in params.env}"

case "$MARKER_COUNT" in ''|*[!0-9]*|0) echo "markers.sh: MARKER_COUNT must be a positive integer" >&2; exit 2 ;; esac
case "$MARKER_SPACING_S" in ''|*[!0-9]*|0) echo "markers.sh: MARKER_SPACING_S must be a positive integer" >&2; exit 2 ;; esac

for cmd in ssh ssh-keygen curl grep cut sort; do
    if ! command -v "$cmd" >/dev/null 2>&1; then
        echo "markers.sh: $cmd is required" >&2
        exit 2
    fi
done

if ! ssh-keygen -F "$VICTIM_IP" >/dev/null 2>&1; then
    echo "markers.sh: $VICTIM_IP is not in known_hosts." >&2
    echo "  Pre-seed it first:  ssh-keyscan -H $VICTIM_IP >> ~/.ssh/known_hosts" >&2
    exit 2
fi

ZO_USER=$(grep '^ZO_ROOT_USER_EMAIL=' "$env_file" | head -1 | cut -d= -f2-)
ZO_PASS=$(grep '^ZO_ROOT_USER_PASSWORD=' "$env_file" | head -1 | cut -d= -f2-)
if [ -z "$ZO_USER" ] || [ -z "$ZO_PASS" ]; then
    echo "markers.sh: ZO_ROOT_USER_EMAIL or ZO_ROOT_USER_PASSWORD missing in $env_file" >&2
    exit 2
fi

export TZ=UTC

# --- log file ----------------------------------------------------------------------------
if [ $# -ge 1 ]; then
    out=$1
else
    printf -v stamp '%(%Y%m%dT%H%M%SZ)T' -1
    out="$script_dir/markers-$stamp.csv"
fi
if [ -e "$out" ]; then
    echo "markers.sh: $out already exists; refusing to overwrite" >&2
    exit 2
fi
mkdir -p "$(dirname "$out")" || exit 2
if ! printf 'marker,sent_utc_ms,found_utc_ms,latency_ms\n' > "$out"; then
    echo "markers.sh: cannot write $out" >&2
    exit 2
fi

latencies=()
not_found=0

summary() {
    local count=${#latencies[@]}
    echo "markers.sh summary"
    echo "  found              : $count / $MARKER_COUNT (not_found=$not_found)"
    if [ "$count" -gt 0 ]; then
        local sorted
        mapfile -t sorted < <(printf '%s\n' "${latencies[@]}" | sort -n)
        local mid=$(( count / 2 ))
        local median=${sorted[$mid]}
        local max=${sorted[$(( count - 1 ))]}
        echo "  latencies_ms       : ${sorted[*]}"
        echo "  median_ms          : $median"
        echo "  max_ms             : $max"
    fi
    echo "  log                : $out"
}

on_signal() {
    echo "markers.sh: interrupted" >&2
    summary
    exit 130
}
trap on_signal INT TERM

# --- main loop ---------------------------------------------------------------------------
sleep 60

for n in $(seq 1 "$MARKER_COUNT"); do
    next=$(( $(date +%s) + MARKER_SPACING_S ))
    sent=$(date +%s%3N)

    ssh -o BatchMode=yes -o PubkeyAuthentication=no \
        -o ConnectTimeout="$SSH_CONNECT_TIMEOUT_S" \
        "marker-$n@$VICTIM_IP" true </dev/null >/dev/null 2>&1

    found=""
    while [ -z "$found" ] && [ $(( $(date +%s%3N) - sent )) -lt 120000 ]; do
        t1=$(( (sent - 5000) * 1000 ))
        t2=$(( ($(date +%s%3N) + 60000) * 1000 ))
        sql="SELECT _timestamp FROM \\\"wazuh_alerts\\\" WHERE str_match(full_log, 'marker-$n')"
        body="{\"query\":{\"sql\":\"${sql}\",\"start_time\":${t1},\"end_time\":${t2},\"from\":0,\"size\":1}}"
        hits=$(curl -s -u "$ZO_USER:$ZO_PASS" \
            -H 'Content-Type: application/json' \
            "http://$STACK_IP:$OPENOBSERVE_PORT/api/default/_search" \
            -d "$body" | grep -o '"total":[0-9]*' | head -1 | cut -d: -f2)
        if [ "${hits:-0}" -gt 0 ]; then
            found=$(date +%s%3N)
        else
            sleep "$MARKER_POLL_INTERVAL_S"
        fi
    done

    if [ -n "$found" ]; then
        lat=$(( found - sent ))
        latencies+=("$lat")
    else
        found="NOT_FOUND"
        lat="NA"
        not_found=$(( not_found + 1 ))
    fi

    echo "marker-$n,$sent,$found,$lat" | tee -a "$out"

    if [ "$n" -lt "$MARKER_COUNT" ]; then
        rem=$(( next - $(date +%s) ))
        [ "$rem" -gt 0 ] && sleep "$rem"
    fi
done

summary
