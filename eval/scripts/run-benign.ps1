<#
.SYNOPSIS
Runs offline benign and hard-negative telemetry capture on the isolated Linux victim and reverts its snapshot.

.DESCRIPTION
Validates that the Linux victim VM is running, network-isolated (D-010), and has the
target clean snapshot before orchestrating Stack disk pre-flight checks, victim isolation
and Chrony offset checks (D-026), normal SSH auth sessions, and eval/scripts/benign_activity.sh
over SSH via the Stack VM. After telemetry flushes and the merged ground-truth label JSON is
written under ~/dev/straxiom/eval/labels/runs/<run_id>.json on Stack, powers off the victim,
restores the snapshot, re-applies GetHostTimeDisabled=1 (D-026), and restarts headless.
#>
[CmdletBinding()]
param(
    [int]$RoutineRounds = 6,
    [int]$AuthSessions = 5,
    [int]$IntervalSeconds = 2,
    [int]$FlushSeconds = 20,
    [string]$SnapshotName = "clean-phase3",
    [string]$VmName = "straxiom-vagrant-victim-01",
    [string]$StackHost = "192.168.100.10",
    [string]$StackUser = "",
    [string]$StackRepoDir = "~/dev/straxiom",
    [switch]$NoRevert,
    [switch]$AllowNonIsolated,
    [string]$VBoxManage = "C:\Program Files\Oracle\VirtualBox\VBoxManage.exe"
)

$ErrorActionPreference = "Stop"

if ($RoutineRounds -lt 1) {
    Write-Error "-RoutineRounds must be >= 1."
    exit 2
}
if ($AuthSessions -lt 0) {
    Write-Error "-AuthSessions must be >= 0."
    exit 2
}
if ($IntervalSeconds -lt 0) {
    Write-Error "-IntervalSeconds must be >= 0."
    exit 2
}
if ($FlushSeconds -lt 0) {
    Write-Error "-FlushSeconds must be >= 0."
    exit 2
}

if (-not (Test-Path $VBoxManage)) {
    Write-Error "VBoxManage not found at $VBoxManage"
    exit 1
}
if (-not (Get-Command ssh -ErrorAction SilentlyContinue)) {
    Write-Error "ssh executable not found in PATH."
    exit 1
}

function Get-VmInfoMap {
    param([string]$Name)
    $raw = & $VBoxManage showvminfo $Name --machinereadable 2>&1
    if ($LASTEXITCODE -ne 0) {
        throw "VBoxManage showvminfo failed for '$Name': $raw"
    }
    $map = @{}
    foreach ($line in $raw) {
        if ($line -match '^([^=]+)="?(.*?)"?$') {
            $map[$Matches[1]] = $Matches[2]
        }
    }
    return $map
}

function Test-SnapshotExists {
    param([string]$Name, [string]$SnapName)
    $raw = & $VBoxManage snapshot $Name list --machinereadable 2>&1
    if ($LASTEXITCODE -ne 0) {
        return $false
    }
    foreach ($line in $raw) {
        if ($line -match '^SnapshotName(?:-[0-9-]+)?="([^"]+)"$') {
            if ($Matches[1] -eq $SnapName) {
                return $true
            }
        }
    }
    return $false
}

function Stop-VictimVm {
    param([string]$Name)
    $info = Get-VmInfoMap -Name $Name
    if ($info["VMState"] -eq "poweroff") {
        return
    }
    Write-Output "Powering off '$Name' via ACPI..."
    & $VBoxManage controlvm $Name acpipowerbutton | Out-Null
    $waited = 0
    while ($waited -lt 46) {
        Start-Sleep -Seconds 2
        $waited += 2
        $info = Get-VmInfoMap -Name $Name
        if ($info["VMState"] -eq "poweroff") {
            return
        }
    }
    Write-Warning "ACPI shutdown timed out on '$Name'; forcing poweroff before snapshot revert."
    & $VBoxManage controlvm $Name poweroff | Out-Null
    Start-Sleep -Seconds 2
    $info = Get-VmInfoMap -Name $Name
    if ($info["VMState"] -ne "poweroff") {
        throw "Failed to power off '$Name' (state: $($info['VMState']))."
    }
}

$vmInfo = Get-VmInfoMap -Name $VmName
if ($vmInfo["VMState"] -ne "running") {
    Write-Error "Victim VM '$VmName' is '$($vmInfo['VMState'])' (expected 'running')."
    exit 1
}

if (-not $AllowNonIsolated) {
    if ($vmInfo["nic1"] -ne "null" -or $vmInfo["cableconnected1"] -ne "off") {
        Write-Error ("Refusing to run: '$VmName' is not isolated (nic1='$($vmInfo['nic1'])', " +
            "cableconnected1='$($vmInfo['cableconnected1'])'). Run lab\isolate-victim.ps1 first.")
        exit 1
    }
}

$shouldRevert = -not $NoRevert
if ($shouldRevert) {
    if (-not (Test-SnapshotExists -Name $VmName -SnapName $SnapshotName)) {
        Write-Error ("Snapshot '$SnapshotName' does not exist on '$VmName'. Create a clean " +
            "powered-off baseline first:`n" +
            "  .\lab\isolate-victim.ps1 -NoRestart`n" +
            "  & `"$VBoxManage`" snapshot $VmName take $SnapshotName --description `"Clean Phase 3 victim`"`n" +
            "  .\lab\isolate-victim.ps1")
        exit 1
    }
}

$stackIpForVictim = if ($StackHost -match '^\d+\.\d+\.\d+\.\d+$') { $StackHost } else { "192.168.100.10" }

$runConfig = [ordered]@{
    routine_rounds     = $RoutineRounds
    auth_sessions      = $AuthSessions
    interval_seconds   = $IntervalSeconds
    flush_seconds      = $FlushSeconds
    snapshot_name      = $SnapshotName
    vm_name            = $VmName
    stack_ip           = $stackIpForVictim
    stack_repo_dir     = $StackRepoDir
    allow_non_isolated = [bool]$AllowNonIsolated
    victim_ip          = "192.168.100.21"
    victim_user        = "vagrant"
    victim_host        = "linux-victim-01"
    max_clock_offset_ms = 100.0
}

$jsonCfg = $runConfig | ConvertTo-Json -Depth 5 -Compress
$b64Cfg = [Convert]::ToBase64String([System.Text.Encoding]::UTF8.GetBytes($jsonCfg))

$bashBody = @'
set -euo pipefail
export TZ=UTC

CFG_FILE="$(mktemp /tmp/straxiom-benign-cfg.XXXXXX.json)"
VICTIM_JSON="$(mktemp /tmp/straxiom-benign-victim.XXXXXX.json)"
trap 'rm -f "$CFG_FILE" "$VICTIM_JSON"' EXIT

printf '%s' "$STRAXIOM_BENIGN_CFG_B64" | base64 -d > "$CFG_FILE"

eval "$(python3 - "$CFG_FILE" <<'PYEOF'
import json, shlex, sys

cfg = json.load(open(sys.argv[1], "r", encoding="utf-8"))
for key, env_name in [
    ("routine_rounds", "ROUTINE_ROUNDS"),
    ("auth_sessions", "AUTH_SESSIONS"),
    ("interval_seconds", "INTERVAL_SECONDS"),
    ("flush_seconds", "FLUSH_SECONDS"),
    ("snapshot_name", "SNAPSHOT_NAME"),
    ("vm_name", "VM_NAME"),
    ("stack_ip", "STACK_IP"),
    ("stack_repo_dir", "STACK_REPO_DIR"),
    ("victim_ip", "VICTIM_IP"),
    ("victim_user", "VICTIM_USER"),
    ("victim_host", "VICTIM_HOST"),
    ("max_clock_offset_ms", "MAX_CLOCK_OFFSET_MS"),
]:
    print(f"{env_name}={shlex.quote(str(cfg[key]))}")
print(f"ALLOW_NON_ISOLATED={1 if cfg['allow_non_isolated'] else 0}")
PYEOF
)"

repo_dir="$STACK_REPO_DIR"
case "$repo_dir" in
  '~') repo_dir="$HOME" ;;
  '~/'*) repo_dir="$HOME/${repo_dir#\~/}" ;;
esac

disk_script="$repo_dir/eval/scripts/check-stack-disk.sh"
if [ -f "$disk_script" ]; then
  bash "$disk_script"
else
  read -r _ _ free_mb used_pct_raw <<< "$(df -Pm / | awk 'NR==2 {print $2, $3, $4, $5}')"
  used_pct="${used_pct_raw%%%}"
  if [ "$free_mb" -lt 3072 ] || [ "$used_pct" -gt 80 ]; then
    echo "Error: Stack disk check failed (free=${free_mb} MB, used=${used_pct}%)." >&2
    exit 1
  fi
fi

activity_script="$repo_dir/eval/scripts/benign_activity.sh"
if [ ! -f "$activity_script" ]; then
  echo "Error: $activity_script not found on Stack VM." >&2
  exit 1
fi

victim_key="$HOME/.ssh/straxiom-victim.key"
if [ ! -f "$victim_key" ]; then
  echo "Error: Victim SSH key not found at $victim_key." >&2
  exit 1
fi

SSH_OPTS=(
  -o BatchMode=yes
  -o StrictHostKeyChecking=no
  -o UserKnownHostsFile=/dev/null
  -o LogLevel=ERROR
  -o ConnectTimeout=10
  -i "$victim_key"
)
VICTIM_TARGET="${VICTIM_USER}@${VICTIM_IP}"

if [ "$ALLOW_NON_ISOLATED" -eq 0 ]; then
  set +e
  ssh "${SSH_OPTS[@]}" "$VICTIM_TARGET" "ip route get 1.1.1.1 >/dev/null 2>&1"
  route_rc=$?
  set -e
  if [ "$route_rc" -eq 0 ]; then
    echo "Error: Refusing to run benign capture on non-isolated victim (ip route get 1.1.1.1 succeeded)." >&2
    exit 1
  fi
fi

chrony_out="$(ssh "${SSH_OPTS[@]}" "$VICTIM_TARGET" "chronyc tracking")"
CHRONY_OFFSET_MS="$(CHRONY_OUT="$chrony_out" MAX_MS="$MAX_CLOCK_OFFSET_MS" python3 -c '
import os, re, sys

out = os.environ["CHRONY_OUT"]
max_ms = float(os.environ["MAX_MS"])
if "Not synchronised" in out:
    print("Error: Victim Chrony clock is Not synchronised.", file=sys.stderr)
    sys.exit(1)
m = re.search(r"System time\s*:\s*([0-9.eE+-]+)\s+seconds", out)
if not m:
    print(f"Error: Unable to parse Chrony System time offset:\n{out}", file=sys.stderr)
    sys.exit(1)
offset_ms = round(abs(float(m.group(1))) * 1000.0, 3)
if offset_ms > max_ms:
    print(f"Error: Victim Chrony offset {offset_ms} ms exceeds {max_ms} ms.", file=sys.stderr)
    sys.exit(1)
print(f"{offset_ms:.3f}")
')"
echo "Victim Chrony offset verified: ${CHRONY_OFFSET_MS} ms (<= ${MAX_CLOCK_OFFSET_MS} ms)."

AUTH_START_UTC="$(date -u +%Y-%m-%dT%H:%M:%S.%3NZ)"
AUTH_RC=0
if [ "$AUTH_SESSIONS" -gt 0 ]; then
  i=1
  while [ "$i" -le "$AUTH_SESSIONS" ]; do
    set +e
    ssh "${SSH_OPTS[@]}" "$VICTIM_TARGET" "id -un >/dev/null"
    rc=$?
    set -e
    if [ "$rc" -ne 0 ]; then
      AUTH_RC="$rc"
    fi
    if [ "$i" -lt "$AUTH_SESSIONS" ] && [ "$INTERVAL_SECONDS" -gt 0 ]; then
      sleep 1
    fi
    i=$(( i + 1 ))
  done
fi
AUTH_END_UTC="$(date -u +%Y-%m-%dT%H:%M:%S.%3NZ)"

ssh "${SSH_OPTS[@]}" "$VICTIM_TARGET" \
  'cat > /tmp/straxiom-benign-activity.sh && chmod +x /tmp/straxiom-benign-activity.sh' \
  < "$activity_script"

ssh "${SSH_OPTS[@]}" "$VICTIM_TARGET" \
  "bash /tmp/straxiom-benign-activity.sh --routine-rounds '$ROUTINE_ROUNDS' --interval-seconds '$INTERVAL_SECONDS' --stack-ip '$STACK_IP' --o2-port 5080 --output-json /tmp/straxiom-benign-result.json"

ssh "${SSH_OPTS[@]}" "$VICTIM_TARGET" \
  'cat /tmp/straxiom-benign-result.json' > "$VICTIM_JSON"

ssh "${SSH_OPTS[@]}" "$VICTIM_TARGET" \
  'rm -f /tmp/straxiom-benign-activity.sh /tmp/straxiom-benign-result.json' || true

if [ "$FLUSH_SECONDS" -gt 0 ]; then
  echo "Waiting ${FLUSH_SECONDS}s for telemetry flush to Stack/OpenObserve..."
  sleep "$FLUSH_SECONDS"
fi
FLUSH_END_UTC="$(date -u +%Y-%m-%dT%H:%M:%S.%3NZ)"

LABEL_PATH="$(
  CFG_FILE="$CFG_FILE" \
  VICTIM_JSON="$VICTIM_JSON" \
  REPO_DIR="$repo_dir" \
  CHRONY_OFFSET_MS="$CHRONY_OFFSET_MS" \
  AUTH_START_UTC="$AUTH_START_UTC" \
  AUTH_END_UTC="$AUTH_END_UTC" \
  AUTH_RC="$AUTH_RC" \
  FLUSH_END_UTC="$FLUSH_END_UTC" \
  python3 -c '
import json
import os
import re
from pathlib import Path

cfg = json.loads(Path(os.environ["CFG_FILE"]).read_text(encoding="utf-8"))
victim = json.loads(Path(os.environ["VICTIM_JSON"]).read_text(encoding="utf-8"))

auth_start = os.environ["AUTH_START_UTC"]
auth_end = os.environ["AUTH_END_UTC"]
auth_rc = int(os.environ["AUTH_RC"])
auth_sessions = int(cfg["auth_sessions"])
flush_end = os.environ["FLUSH_END_UTC"]

segments = []
if auth_sessions > 0:
    segments.append({
        "segment_id": "routine_auth",
        "label_class": "routine_benign",
        "hard_negative_type": None,
        "expected_verdict": "close",
        "description": f"Normal SSH admin logins ({auth_sessions} sessions) from Stack to victim for UEBA authentication baseline",
        "start_utc": auth_start,
        "end_utc": auth_end,
        "exit_code": auth_rc,
        "sessions": auth_sessions,
    })

segments.extend(victim.get("segments", []))

start_utc = auth_start if auth_sessions > 0 else victim["start_utc"]
end_utc = victim["end_utc"]
stamp = re.sub(r"[-:.]", "", start_utc)
run_id = f"{stamp}-benign"

merged = {
    "run_id": run_id,
    "label": "benign",
    "host": cfg["victim_host"],
    "victim_hostname": victim.get("host", ""),
    "vm_name": cfg["vm_name"],
    "victim_ip": cfg["victim_ip"],
    "start_utc": start_utc,
    "end_utc": end_utc,
    "flush_end_utc": flush_end,
    "os_release": victim.get("os_release", ""),
    "kernel": victim.get("kernel", ""),
    "effective_user": victim.get("effective_user", ""),
    "chrony_offset_ms": float(os.environ["CHRONY_OFFSET_MS"]),
    "isolated": not bool(cfg["allow_non_isolated"]),
    "dry_run": False,
    "snapshot_name": cfg["snapshot_name"],
    "routine_rounds": int(cfg["routine_rounds"]),
    "auth_sessions": auth_sessions,
    "interval_seconds": int(cfg["interval_seconds"]),
    "segments": segments,
}

labels_dir = Path(os.environ["REPO_DIR"]) / "eval" / "labels" / "runs"
labels_dir.mkdir(parents=True, exist_ok=True)
label_path = labels_dir / f"{run_id}.json"
label_path.write_text(json.dumps(merged, indent=2, ensure_ascii=True) + "\n", encoding="utf-8")
print(str(label_path))
'
)"

echo "STRAXIOM_BENIGN_LABEL_PATH=${LABEL_PATH}"
'@ -replace "`r`n", "`n"

$b64Script = [Convert]::ToBase64String([System.Text.Encoding]::UTF8.GetBytes($bashBody))
$remoteCmd = "tmps=`$(mktemp /tmp/straxiom-benign-run.XXXXXX); printf %s $b64Script | base64 -d > `$tmps && STRAXIOM_BENIGN_CFG_B64=$b64Cfg bash `$tmps; rc=`$?; rm -f `$tmps; exit `$rc"

$sshTarget = if ([string]::IsNullOrWhiteSpace($StackUser)) { $StackHost } else { "$StackUser@$StackHost" }

$sshExit = 0
try {
    Write-Output "Dispatching benign + hard-negative capture to '$VmName' via Stack ($sshTarget)..."
    & ssh -o BatchMode=yes $sshTarget $remoteCmd
    $sshExit = $LASTEXITCODE
} finally {
    if ($shouldRevert) {
        Write-Output "Reverting '$VmName' to snapshot '$SnapshotName'..."
        Stop-VictimVm -Name $VmName
        & $VBoxManage snapshot $VmName restore $SnapshotName
        if ($LASTEXITCODE -ne 0) {
            throw "VBoxManage snapshot restore failed for '$VmName' -> '$SnapshotName'."
        }
        & $VBoxManage setextradata $VmName "VBoxInternal/Devices/VMMDev/0/Config/GetHostTimeDisabled" "1"
        if ($LASTEXITCODE -ne 0) {
            throw "Failed to re-assert GetHostTimeDisabled=1 on '$VmName'."
        }
        & $VBoxManage startvm $VmName --type headless
        if ($LASTEXITCODE -ne 0) {
            throw "Failed to restart '$VmName' headless after snapshot restore."
        }
        Write-Output "Victim '$VmName' restored to '$SnapshotName' and restarted headless."
    }
}

if ($sshExit -ne 0) {
    Write-Error "Benign capture failed with exit code $sshExit."
    exit $sshExit
}
exit 0
