<#
.SYNOPSIS
Detaches (default) or re-attaches temporary NAT on a VirtualBox VM (D-010).

.DESCRIPTION
Powers off the target VM cleanly via ACPI if running, sets adapter 1 (--nic1)
to 'none' (isolated) or 'nat' (temporary logged internet path during provisioning),
optionally boots headless, and verifies the resulting NIC state.
#>
[CmdletBinding()]
param(
    [string]$VmName = "straxiom-vagrant-victim-01",
    [switch]$AttachNat,
    [switch]$NoRestart,
    [string]$VBoxManage = "C:\Program Files\Oracle\VirtualBox\VBoxManage.exe"
)

$ErrorActionPreference = "Stop"
if (-not (Test-Path $VBoxManage)) {
    Write-Error "VBoxManage not found at $VBoxManage"
    exit 1
}

function Get-VmState {
    param([string]$Name)
    $info = & $VBoxManage showvminfo $Name --machinereadable 2>&1
    if ($LASTEXITCODE -ne 0) {
        throw "VBoxManage showvminfo failed for '$Name': $info"
    }
    foreach ($line in $info) {
        if ($line -match '^VMState="([^"]+)"') {
            return $Matches[1]
        }
    }
    return "unknown"
}

$state = Get-VmState -Name $VmName
if ($state -ne "poweroff") {
    Write-Output "Shutting down '$VmName' (current state: $state) via ACPI..."
    & $VBoxManage controlvm $VmName acpipowerbutton | Out-Null
    $waited = 0
    while ($waited -lt 46) {
        Start-Sleep -Seconds 2
        $waited += 2
        $state = Get-VmState -Name $VmName
        if ($state -eq "poweroff") { break }
    }
    if ($state -ne "poweroff") {
        Write-Error "Timed out waiting for '$VmName' to power off (state: $state). Shut it down manually and retry."
        exit 1
    }
}

$targetNic1 = if ($AttachNat) { "nat" } else { "none" }
if ($AttachNat) {
    Write-Output "NOTE (D-010): Attaching temporary NAT (--nic1=nat) to '$VmName' for provisioning."
} else {
    Write-Output "Isolating '$VmName': removing NAT (--nic1=none, D-010)."
}

& $VBoxManage modifyvm $VmName "--nic1=$targetNic1"
if ($LASTEXITCODE -ne 0) {
    Write-Error "Failed to set --nic1=$targetNic1 on '$VmName'."
    exit 1
}

if (-not $NoRestart) {
    Write-Output "Starting '$VmName' headless..."
    & $VBoxManage startvm $VmName --type headless
    if ($LASTEXITCODE -ne 0) {
        Write-Error "Failed to start '$VmName'."
        exit 1
    }
}

Write-Output "--- Verified NIC state for '$VmName' ---"
& $VBoxManage showvminfo $VmName --machinereadable | Select-String '^VMState=|^nic1=|^nic2='
