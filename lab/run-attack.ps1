<#
.SYNOPSIS
Runs a single offline Atomic Red Team test via Stack Ansible and reverts the victim snapshot.

.DESCRIPTION
Validates that the Linux victim VM is running, network-isolated (D-010), and has the
target clean snapshot before invoking lab/ansible/attack.yml on the Stack VM over SSH.
After telemetry flushes and the ground-truth label JSON is written on Stack, powers off
the victim, restores the snapshot, re-applies GetHostTimeDisabled=1 (D-026), and restarts
the victim headless.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$Technique,
    [int]$TestNumber,
    [string]$Guid,
    [string[]]$Arg = @(),
    [string]$SnapshotName = "clean-phase3",
    [string]$VmName = "straxiom-vagrant-victim-01",
    [string]$StackHost = "192.168.100.10",
    [string]$StackUser = "",
    [string]$StackRepoDir = "~/dev/straxiom",
    [int]$FlushSeconds = 15,
    [int]$TimeoutSeconds = 60,
    [switch]$Cleanup,
    [switch]$CheckPrereqs,
    [switch]$DryRun,
    [switch]$NoRevert,
    [switch]$AllowNonIsolated,
    [string]$VBoxManage = "C:\Program Files\Oracle\VirtualBox\VBoxManage.exe"
)

$ErrorActionPreference = "Stop"

if ($Technique -notmatch '^T\d{4}(\.\d{3})?$') {
    Write-Error "Invalid -Technique '$Technique'. Expected format T#### or T####.###."
    exit 2
}

$hasTestNum = $PSBoundParameters.ContainsKey("TestNumber")
$hasGuid = -not [string]::IsNullOrWhiteSpace($Guid)
if ($hasTestNum -eq $hasGuid) {
    Write-Error "Specify exactly one of -TestNumber or -Guid."
    exit 2
}
if ($hasTestNum -and $TestNumber -lt 1) {
    Write-Error "-TestNumber must be >= 1."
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

$shouldRevert = (-not $NoRevert) -and (-not $DryRun)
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

$extraVars = [ordered]@{
    technique              = $Technique
    art_args               = [string[]]@($Arg)
    post_run_flush_seconds = $FlushSeconds
    art_timeout            = $TimeoutSeconds
    dry_run                = [bool]$DryRun
    check_prereqs          = [bool]$CheckPrereqs
    cleanup                = [bool]$Cleanup
    allow_non_isolated     = [bool]$AllowNonIsolated
    snapshot_name          = $SnapshotName
}
if ($hasTestNum) {
    $extraVars["test_number"] = $TestNumber
} else {
    $extraVars["test_guid"] = $Guid
}

$jsonVars = $extraVars | ConvertTo-Json -Depth 5 -Compress
$b64Vars = [Convert]::ToBase64String([System.Text.Encoding]::UTF8.GetBytes($jsonVars))
$safeRepo = $StackRepoDir.Replace("'", "'\''")

$bashScript = @"
set -euo pipefail
export PATH="`$HOME/.local/bin:`$PATH"
repo_dir='$safeRepo'
if [ "`$repo_dir" = "~" ]; then
  repo_dir="`$HOME"
elif [ "`${repo_dir#~/}" != "`$repo_dir" ]; then
  repo_dir="`$HOME/`${repo_dir#~/}"
fi
cd "`$repo_dir/lab/ansible"
tmpvars=`$(mktemp /tmp/straxiom-attack-vars.XXXXXX.json)
trap 'rm -f "`$tmpvars"' EXIT
printf '%s' '$b64Vars' | base64 -d > "`$tmpvars"
ansible-playbook attack.yml -e "@`$tmpvars"
"@ -replace "`r`n", "`n"

$b64Script = [Convert]::ToBase64String([System.Text.Encoding]::UTF8.GetBytes($bashScript))
$remoteCmd = "tmps=`$(mktemp /tmp/straxiom-art-run.XXXXXX); printf %s $b64Script | base64 -d > `$tmps && bash `$tmps; rc=`$?; rm -f `$tmps; exit `$rc"

$sshTarget = if ([string]::IsNullOrWhiteSpace($StackUser)) { $StackHost } else { "$StackUser@$StackHost" }

$sshExit = 0
try {
    Write-Output "Dispatching $Technique to '$VmName' via Stack ($sshTarget)..."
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
    Write-Error "Attack playbook failed with exit code $sshExit."
    exit $sshExit
}
exit 0
