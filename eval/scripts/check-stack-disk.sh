#!/usr/bin/env bash
# Read-only pre-flight disk check for STRAXIOM Stack VM (192.168.100.10).
# Guards against Wazuh archives.json (D-035) filling the 23 GB '/' filesystem
# during multi-run Phase 6-9 captures. Never executes docker or deletes files.

set -euo pipefail

MIN_FREE_MB="${MIN_FREE_MB:-3072}"
MAX_USED_PCT="${MAX_USED_PCT:-80}"
TARGET_MOUNT="${TARGET_MOUNT:-/}"
SHOW_CLEANUP=0

usage() {
  cat <<'EOF'
Usage: check-stack-disk.sh [--min-free-mb N] [--max-used-pct N] [--mount PATH] [--show-cleanup]

Checks available disk space on the Stack VM root filesystem (default: >= 3072 MB
free and <= 80% used). Exits 0 on PASS, 1 on FAIL, 2 on invalid arguments.
EOF
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --min-free-mb)
      MIN_FREE_MB="${2:?missing value for --min-free-mb}"
      shift 2
      ;;
    --max-used-pct)
      MAX_USED_PCT="${2:?missing value for --max-used-pct}"
      shift 2
      ;;
    --mount)
      TARGET_MOUNT="${2:?missing value for --mount}"
      shift 2
      ;;
    --show-cleanup)
      SHOW_CLEANUP=1
      shift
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

case "$MIN_FREE_MB" in
  ''|*[!0-9]*)
    echo "Invalid --min-free-mb: $MIN_FREE_MB (must be a non-negative integer)" >&2
    exit 2
    ;;
esac

case "$MAX_USED_PCT" in
  ''|*[!0-9]*)
    echo "Invalid --max-used-pct: $MAX_USED_PCT (must be an integer 1..100)" >&2
    exit 2
    ;;
esac

if [ "$MAX_USED_PCT" -lt 1 ] || [ "$MAX_USED_PCT" -gt 100 ]; then
  echo "Invalid --max-used-pct: $MAX_USED_PCT (must be 1..100)" >&2
  exit 2
fi

df_line="$(df -Pm "$TARGET_MOUNT" | awk 'NR==2 {print $2, $3, $4, $5}')"
read -r total_mb used_mb free_mb used_pct_raw <<< "$df_line"
used_pct="${used_pct_raw%%%}"

status="PASS"
reasons=()

if [ "$free_mb" -lt "$MIN_FREE_MB" ]; then
  status="FAIL"
  reasons+=("free ${free_mb} MB < required ${MIN_FREE_MB} MB")
fi

if [ "$used_pct" -gt "$MAX_USED_PCT" ]; then
  status="FAIL"
  reasons+=("used ${used_pct}% > max ${MAX_USED_PCT}%")
fi

printf '[%s] Stack disk check (%s): total=%s MB used=%s MB (%s%%) free=%s MB (policy: free>=%s MB, used<=%s%%)\n' \
  "$status" "$TARGET_MOUNT" "$total_mb" "$used_mb" "$used_pct" "$free_mb" "$MIN_FREE_MB" "$MAX_USED_PCT"

print_cleanup_guidance() {
  cat <<'EOF'

Manual Wazuh archives.json cleanup guidance (run manually on Stack VM):
  Note: lab/wazuh/ossec.conf sets <max_output_size>100M</max_output_size>, so
  wazuh-analysisd rotates archives.json into /var/ossec/logs/archives/YYYY/Mon/
  and wazuh-monitord compresses slices (.gz), but rotated slices are NOT auto-deleted.

  1. Inspect archive disk usage inside the Wazuh logs volume:
       sudo du -sh /var/lib/docker/volumes/straxiom_wazuh_logs/_data/archives \
                   /var/lib/docker/volumes/straxiom_wazuh_logs/_data/archives/archives.json

  2. Option A (Preferred - zero Vector checkpoint impact):
     Delete compressed rotated archive slices under dated YYYY/ directories:
       sudo find /var/lib/docker/volumes/straxiom_wazuh_logs/_data/archives/20* \
         -type f \( -name '*.gz' -o -name '*.json' -o -name '*.log' \) -delete

  3. Option B (Only if active archives.json itself exceeds headroom):
     Truncate active archives.json in-place after waiting >= 15s for Vector to flush:
       sudo truncate -s 0 /var/lib/docker/volumes/straxiom_wazuh_logs/_data/archives/archives.json

     Vector 0.61.0 safety note: pipeline/vector.yaml uses default `checksum`
     fingerprinting (first 256 bytes) on wazuh_archives_file. Truncating in-place
     causes Vector to detect size < checkpoint and new initial bytes once new
     events arrive, resetting file_position to 0 without losing subsequent events.
     If Vector ever stalls after truncation, recreate Vector with a clean checkpoint
     only after confirming OpenObserve received prior events.
EOF
}

if [ "$status" = "FAIL" ]; then
  printf 'Failure reason(s): %s\n' "$(IFS='; '; echo "${reasons[*]}")" >&2
  print_cleanup_guidance
  exit 1
fi

if [ "$SHOW_CLEANUP" -eq 1 ]; then
  print_cleanup_guidance
fi

exit 0
