<#
.SYNOPSIS
Pre-flight host check before starting STRAXIOM VMs (brief §5, D-001, D-034).

.DESCRIPTION
Reads lab/lab.yml and verifies that host RAM, disk free space, running VMs,
WSL2 memory usage, and the isolated 192.168.100.1 host-only adapter meet
thresholds before booting a victim VM. Exits 0 on pass, 1 on any failure.
#>
[CmdletBinding()]
param(
    [string]$VBoxManage = "C:\Program Files\Oracle\VirtualBox\VBoxManage.exe"
)

$ErrorActionPreference = "Stop"
$labPath = Join-Path $PSScriptRoot "lab.yml"
if (-not (Test-Path $labPath)) {
    Write-Error "Missing $labPath"
    exit 1
}
if (-not (Test-Path $VBoxManage)) {
    Write-Error "VBoxManage not found at $VBoxManage"
    exit 1
}

function Read-LabConfig {
    param([string]$Path)
    $headroomMb = 1500
    $minDiskGb = 15
    $hostIp = "192.168.100.1"
    $devices = @()
    $section = ""
    $cur = $null

    foreach ($raw in (Get-Content -Path $Path)) {
        $line = ($raw -replace '\s+#.*$', '')
        if ([string]::IsNullOrWhiteSpace($line)) { continue }

        if ($line -match '^([a-zA-Z0-9_]+):\s*$') {
            $section = $Matches[1]
            continue
        }
        if ($section -eq "network" -and $line -match '^\s{2}host_ip:\s*(\S+)') {
            $hostIp = $Matches[1].Trim('"').Trim("'")
        } elseif ($section -eq "preflight") {
            if ($line -match '^\s{2}host_min_headroom_mb:\s*(\d+)') { $headroomMb = [int]$Matches[1] }
            elseif ($line -match '^\s{2}min_free_disk_gb:\s*(\d+)') { $minDiskGb = [int]$Matches[1] }
        } elseif ($section -eq "devices") {
            if ($line -match '^\s{2}([a-zA-Z0-9_-]+):\s*$') {
                if ($null -ne $cur) { $devices += $cur }
                $cur = [ordered]@{ name = $Matches[1]; vm_name = $Matches[1]; ram_mb = 0; enabled = $false }
            } elseif ($null -ne $cur) {
                if ($line -match '^\s{4}vm_name:\s*(\S+)') { $cur.vm_name = $Matches[1].Trim('"').Trim("'") }
                elseif ($line -match '^\s{4}ram_mb:\s*(\d+)') { $cur.ram_mb = [int]$Matches[1] }
                elseif ($line -match '^\s{4}enabled:\s*(true|false)') { $cur.enabled = ($Matches[1] -eq "true") }
            }
        }
    }
    if ($null -ne $cur) { $devices += $cur }

    return [pscustomobject]@{
        HeadroomMb = $headroomMb
        MinDiskGb  = $minDiskGb
        HostIp     = $hostIp
        Devices    = $devices
    }
}

$cfg = Read-LabConfig -Path $labPath
$failed = $false

function Write-Check {
    param([bool]$Ok, [string]$Name, [string]$Detail)
    $tag = if ($Ok) { "[PASS]" } else { "[FAIL]" }
    Write-Output ("{0,-7} {1,-22} {2}" -f $tag, $Name, $Detail)
    if (-not $Ok) { $script:failed = $true }
}

# 1. Running VirtualBox VMs
$runningNames = @()
$runningRaw = & $VBoxManage list runningvms 2>&1
foreach ($line in $runningRaw) {
    if ($line -match '^"([^"]+)"\s+\{') {
        $runningNames += $Matches[1]
    }
}
$expectedLabVms = @($cfg.Devices | Where-Object { $_.enabled } | ForEach-Object { $_.vm_name })
$unexpectedVms = @($runningNames | Where-Object { $expectedLabVms -notcontains $_ })
$vmOk = ($unexpectedVms.Count -eq 0)
$vmDetail = if ($vmOk) {
    if ($runningNames.Count -gt 0) { "running: $($runningNames -join ', ')" } else { "none running" }
} else {
    "unexpected running VM(s): $($unexpectedVms -join ', ') (stop to avoid IP/RAM conflict)"
}
Write-Check -Ok $vmOk -Name "VirtualBox VMs" -Detail $vmDetail

# 2. Available host RAM vs unstarted enabled VMs + headroom
$os = Get-CimInstance Win32_OperatingSystem
$availMb = [math]::Round($os.FreePhysicalMemory / 1024.0, 0)
$neededVmMb = 0
$pendingNames = @()
foreach ($dev in $cfg.Devices) {
    if ($dev.enabled -and ($runningNames -notcontains $dev.vm_name)) {
        $neededVmMb += $dev.ram_mb
        $pendingNames += "$($dev.vm_name):$($dev.ram_mb)MB"
    }
}
$requiredMb = $neededVmMb + $cfg.HeadroomMb
$ramOk = ($availMb -ge $requiredMb)
$ramDetail = "avail ${availMb} MB >= required ${requiredMb} MB (pending [$($pendingNames -join ', ')], headroom $($cfg.HeadroomMb) MB)"
Write-Check -Ok $ramOk -Name "Host Free RAM" -Detail $ramDetail

# 3. Free disk on C:
$driveC = Get-PSDrive -Name C
$freeGb = [math]::Round($driveC.Free / 1GB, 2)
$diskOk = ($freeGb -ge $cfg.MinDiskGb)
Write-Check -Ok $diskOk -Name "Host Disk C:" -Detail "free ${freeGb} GB >= min $($cfg.MinDiskGb) GB"

# 4. WSL2 memory check (vmmem / running distros)
$wslProcs = @(Get-Process -Name vmmem, vmmemWSL -ErrorAction SilentlyContinue)
$wslOk = ($wslProcs.Count -eq 0)
$wslDetail = if ($wslOk) { "stopped (no vmmem process)" } else { "WSL2 VM running ($($wslProcs.Name -join ', ')) - run 'wsl --shutdown'" }
Write-Check -Ok $wslOk -Name "WSL2 State" -Detail $wslDetail

# 5. Host-only adapter present
$hostOnlyRaw = (& $VBoxManage list hostonlyifs) -join "`n"
$netOk = ($hostOnlyRaw -match [regex]::Escape("IPAddress:       $($cfg.HostIp)")) -or
         ($hostOnlyRaw -match "IPAddress:\s+$([regex]::Escape($cfg.HostIp))\b")
Write-Check -Ok $netOk -Name "Host-Only Adapter" -Detail "expected $($cfg.HostIp) present: $netOk"

if ($failed) {
    Write-Output "Preflight FAILED. Resolve [FAIL] items before starting lab VMs."
    exit 1
}
Write-Output "Preflight PASSED."
exit 0
