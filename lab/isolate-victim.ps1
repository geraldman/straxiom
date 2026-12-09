<#
.SYNOPSIS
Detaches (default) or re-attaches temporary NAT on a VirtualBox VM (D-010).

.DESCRIPTION
Powers off the target VM cleanly via ACPI if running, sets adapter 1 (--nic1)
to 'null' with '--cable-connected1=off' (isolated; keeps PCI slot 1 intact so
Bento's eth0/eth1 naming does not shift host-only eth1 to eth0) or 'nat'
(temporary logged internet path during provisioning), optionally boots headless,
and verifies the resulting NIC state.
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

$targetNic1 = if ($AttachNat) { "nat" } else { "null" }
$targetCable1 = if ($AttachNat) { "on" } else { "off" }
if ($AttachNat) {
    Write-Output "NOTE (D-010): Attaching temporary NAT (--nic1=nat, cable on) to '$VmName' for provisioning."
} else {
    Write-Output "Isolating '$VmName': disconnecting NAT (--nic1=null --cable-connected1=off, D-010)."
}

& $VBoxManage modifyvm $VmName "--nic1=$targetNic1" "--cable-connected1=$targetCable1"
if ($LASTEXITCODE -ne 0) {
    Write-Error "Failed to set --nic1=$targetNic1 --cable-connected1=$targetCable1 on '$VmName'."
    exit 1
}

# D-026: keep VirtualBox Guest Additions from overwriting Chrony with host wall time.
& $VBoxManage setextradata $VmName "VBoxInternal/Devices/VMMDev/0/Config/GetHostTimeDisabled" "1"
if ($LASTEXITCODE -ne 0) {
    Write-Error "Failed to disable Guest Additions host time sync on '$VmName'."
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
& $VBoxManage showvminfo $VmName --machinereadable | Select-String '^VMState=|^nic1=|^cableconnected1=|^nic2='
