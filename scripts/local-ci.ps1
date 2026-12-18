<#
.SYNOPSIS
Local pre-push CI gate for STRAXIOM (mirrors .github/workflows/ci.yml without Docker Desktop).

.DESCRIPTION
Tier 1 (default, no VMs required):
  1. Repo hygiene, LF line-ending check, and staged secret/artifact guard.
  2. art-unit-tests in an isolated %TEMP% venv with PyYAML==6.0.4 (prebuilt cp314 wheel).
  3. ueba-unit-tests in a zero-package stdlib-only %TEMP% venv.
  4. detections dependency resolution (pip --dry-run), unit tests, and Sigma lint
     in an isolated %TEMP% venv matching detections/requirements.txt.
  5. YAML syntax sanity across lab/, pipeline/, and .github/workflows/ci.yml.

Tier 2 (-Full, requires running Stack VM at 192.168.100.10):
  6. Live detections.eval_rules against Stack OpenObserve v1.1.2 (self-deleting temp stream).
  7. Prints the pinned Stack VM `vector test` command whenever pipeline/ changed
     (never runs docker automatically).
#>
[CmdletBinding()]
param(
    [switch]$Full,
    [switch]$FreshVenv,
    [string]$StackHost = "192.168.100.10",
    [string]$OpenObserveUrl = "http://192.168.100.10:5080",
    [string]$StackEnvPath = "~/dev/straxiom/.env",
    [string]$CacheRoot = (Join-Path $env:TEMP "straxiom-ci")
)

$ErrorActionPreference = "Stop"
$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$Results = New-Object System.Collections.Generic.List[object]

function Add-CheckResult {
    param([string]$Name, [bool]$Passed, [string]$Detail)
    $status = if ($Passed) { "PASS" } else { "FAIL" }
    $Results.Add([PSCustomObject]@{ Name = $Name; Passed = $Passed; Detail = $Detail })
    Write-Output ("[{0}]  {1,-26} {2}" -f $status, $Name, $Detail)
}

function Invoke-Step {
    param([string]$Name, [scriptblock]$Action)
    Write-Output "`n--- $Name ---"
    try {
        $detail = & $Action
        if ([string]::IsNullOrWhiteSpace($detail)) { $detail = "OK" }
        Add-CheckResult -Name $Name -Passed $true -Detail $detail
    } catch {
        Add-CheckResult -Name $Name -Passed $false -Detail $_.Exception.Message
    }
}

function Ensure-Venv {
    param(
        [string]$VenvName,
        [string]$DepsSpec,
        [string]$RequirementsFile = "",
        [string]$SinglePkg = ""
    )
    $venvDir = Join-Path $CacheRoot $VenvName
    $pyExe = Join-Path $venvDir "Scripts\python.exe"
    $stampFile = Join-Path $venvDir ".deps-stamp"

    if ($FreshVenv -and (Test-Path $venvDir)) {
        Remove-Item -Recurse -Force $venvDir
    }
    if (-not (Test-Path $pyExe)) {
        New-Item -ItemType Directory -Force -Path $CacheRoot | Out-Null
        & python -m venv $venvDir | Out-Host
        if ($LASTEXITCODE -ne 0) { throw "Failed to create venv at $venvDir" }
    }

    if ($RequirementsFile -ne "") {
        $reqPath = Join-Path $RepoRoot $RequirementsFile
        $reqHash = (Get-FileHash $reqPath -Algorithm SHA256).Hash.ToLower()
        $specHash = "req:$reqHash"
        # Always run dry-run resolution first so dependency conflicts fail even with a warm cache.
        & $pyExe -m pip install --quiet --dry-run -r $reqPath | Out-Host
        if ($LASTEXITCODE -ne 0) { throw "Dependency conflict in $RequirementsFile (pip --dry-run failed)" }
        $existing = if (Test-Path $stampFile) { (Get-Content $stampFile -Raw).Trim() } else { "" }
        if ($existing -ne $specHash) {
            & $pyExe -m pip install --quiet --no-cache-dir -r $reqPath | Out-Host
            if ($LASTEXITCODE -ne 0) { throw "pip install failed for $RequirementsFile" }
            Set-Content -Path $stampFile -Value $specHash -NoNewline
        }
    } elseif ($SinglePkg -ne "") {
        $specHash = "pkg:$SinglePkg"
        $existing = if (Test-Path $stampFile) { (Get-Content $stampFile -Raw).Trim() } else { "" }
        if ($existing -ne $specHash) {
            & $pyExe -m pip install --quiet --no-cache-dir $SinglePkg | Out-Host
            if ($LASTEXITCODE -ne 0) { throw "pip install failed for $SinglePkg" }
            Set-Content -Path $stampFile -Value $specHash -NoNewline
        }
    }

    return $pyExe
}

Push-Location $RepoRoot
try {
    Write-Output "STRAXIOM Local CI (Repo: $RepoRoot, Mode: $(if ($Full) { 'Tier 1 + Tier 2 (-Full)' } else { 'Tier 1' }))"

    # 1. Repo hygiene, secret guard, and pure-LF line-ending check
    Invoke-Step -Name "Repo Hygiene & LF Guard" -Action {
        $staged = @(& git diff --cached --name-only --diff-filter=ACM 2>$null)
        $modified = @(& git diff --name-only --diff-filter=ACM 2>$null)
        $toCheck = @($staged + $modified | Where-Object { -not [string]::IsNullOrWhiteSpace($_) } | Sort-Object -Unique)

        $forbidden = New-Object System.Collections.Generic.List[string]
        foreach ($p in $staged) {
            if ($p -match '(^|/)\.env$' -or $p -match '\.(bundle|pem|key)$') {
                $forbidden.Add($p)
            }
        }
        if ($forbidden.Count -gt 0) {
            throw ("Forbidden staged file(s): " + ($forbidden -join ", "))
        }

        $lfExts = @(".py", ".yml", ".yaml", ".sh", ".md", ".json", ".jsonl", ".xml", ".conf", ".service", ".rules", ".txt")
        $crlfFiles = New-Object System.Collections.Generic.List[string]
        $secretHits = New-Object System.Collections.Generic.List[string]

        foreach ($rel in $toCheck) {
            $fullPath = Join-Path $RepoRoot $rel
            if (-not (Test-Path $fullPath -PathType Leaf)) { continue }
            $ext = [System.IO.Path]::GetExtension($rel).ToLowerInvariant()
            $bytes = [System.IO.File]::ReadAllBytes($fullPath)
            if ($lfExts -contains $ext -and ($bytes -contains 13)) {
                $crlfFiles.Add($rel)
            }
            if ($staged -contains $rel -and $bytes.Length -lt 2097152) {
                $text = [System.Text.Encoding]::UTF8.GetString($bytes)
                if ($text -match 'o2oi_(?!ci_dummy)[A-Za-z0-9]{10,}' -or
                    $text -match 'sk-[A-Za-z0-9]{20,}' -or
                    $text -match '-----BEGIN (RSA |OPENSSH |EC )?PRIVATE KEY-----') {
                    $secretHits.Add($rel)
                }
            }
        }

        if ($crlfFiles.Count -gt 0) {
            throw ("CRLF detected in LF-required file(s): " + ($crlfFiles -join ", "))
        }
        if ($secretHits.Count -gt 0) {
            throw ("Potential secret detected in staged file(s): " + ($secretHits -join ", "))
        }
        return "checked $($toCheck.Count) changed file(s), 0 forbidden, 0 CRLF, 0 secret hits"
    }

    # 2. art-unit-tests (PyYAML-only isolated venv; 6.0.4 has prebuilt cp312-cp314 wheels)
    $artPy = $null
    Invoke-Step -Name "art-unit-tests (PyYAML only)" -Action {
        $script:artPy = Ensure-Venv -VenvName "venv-art" -DepsSpec "PyYAML==6.0.4" -SinglePkg "PyYAML==6.0.4"
        & $script:artPy -m unittest discover -s lab/ansible/roles/atomic_red_team/tests -v | Out-Host
        if ($LASTEXITCODE -ne 0) { throw "art-unit-tests failed (exit $LASTEXITCODE)" }
        return "passed (PyYAML 6.0.4)"
    }

    # 3. ueba-unit-tests (zero third-party packages)
    Invoke-Step -Name "ueba-unit-tests (stdlib only)" -Action {
        $stdlibPy = Ensure-Venv -VenvName "venv-stdlib" -DepsSpec "stdlib"
        & $stdlibPy -m unittest discover -s ueba/tests -v | Out-Host
        if ($LASTEXITCODE -ne 0) { throw "ueba-unit-tests failed (exit $LASTEXITCODE)" }
        return "passed (0 third-party packages)"
    }

    # 3b. eval-unit-tests & Dataset v1 / UEBA baseline integrity (zero third-party packages)
    Invoke-Step -Name "eval-unit-tests (stdlib only)" -Action {
        $stdlibPy = Ensure-Venv -VenvName "venv-stdlib" -DepsSpec "stdlib"
        & $stdlibPy -m unittest discover -s eval/tests -v | Out-Host
        if ($LASTEXITCODE -ne 0) { throw "eval-unit-tests failed (exit $LASTEXITCODE)" }
        & $stdlibPy -c "from ueba.model import UEBABaseline; b = UEBABaseline.load('ueba/baseline_v1.json'); assert b.train_event_count > 0; print('ueba/baseline_v1.json OK:', b.train_event_count, 'events')" | Out-Host
        if ($LASTEXITCODE -ne 0) { throw "ueba/baseline_v1.json integrity check failed" }
        return "passed (Dataset v1 + UEBA baseline_v1 verified, 0 third-party packages)"
    }

    # 4. detections dependency resolution, unit tests, and Sigma lint
    $detPy = $null
    Invoke-Step -Name "detections-tests & lint" -Action {
        $script:detPy = Ensure-Venv -VenvName "venv-detections" -DepsSpec "detections" -RequirementsFile "detections/requirements.txt"
        & $script:detPy -m unittest discover -s detections/tests -v | Out-Host
        if ($LASTEXITCODE -ne 0) { throw "detections unit tests failed (exit $LASTEXITCODE)" }
        & $script:detPy -m detections.lint | Out-Host
        if ($LASTEXITCODE -ne 0) { throw "detections.lint failed (exit $LASTEXITCODE)" }
        return "unit tests + lint passed (detections/requirements.txt resolved)"
    }

    # 5. Core YAML syntax sanity across lab/, pipeline/, and CI
    Invoke-Step -Name "Core YAML Syntax Check" -Action {
        $yamlPy = if ($script:artPy) { $script:artPy } else { "python" }
        $yamlCheck = @'
import sys, yaml
files = [
    "pipeline/vector.yaml",
    "pipeline/tests/ecs_transforms.yaml",
    "lab/lab.yml",
    "lab/versions.yml",
    "lab/docker-compose.yaml",
    ".github/workflows/ci.yml",
]
for f in files:
    with open(f, "r", encoding="utf-8") as fh:
        list(yaml.safe_load_all(fh))
print(f"parsed {len(files)} core YAML files")
'@
        $out = $yamlCheck | & $yamlPy -
        if ($LASTEXITCODE -ne 0) { throw "Core YAML parse failed" }
        return ($out | Out-String).Trim()
    }

    # 6. Tier 2 (-Full): live OpenObserve v1.1.2 detections.eval_rules
    if ($Full) {
        Invoke-Step -Name "detections-eval (live O2)" -Action {
            if (-not $script:detPy) {
                $script:detPy = Ensure-Venv -VenvName "venv-detections" -DepsSpec "detections" -RequirementsFile "detections/requirements.txt"
            }
            $prevEmail = [System.Environment]::GetEnvironmentVariable("ZO_ROOT_USER_EMAIL", "Process")
            $prevPass = [System.Environment]::GetEnvironmentVariable("ZO_ROOT_USER_PASSWORD", "Process")
            try {
                if ([string]::IsNullOrWhiteSpace($prevEmail) -or [string]::IsNullOrWhiteSpace($prevPass)) {
                    $envLines = @(& ssh -o BatchMode=yes -o ConnectTimeout=5 $StackHost "grep -E '^(ZO_ROOT_USER_EMAIL|ZO_ROOT_USER_PASSWORD)=' $StackEnvPath")
                    if ($LASTEXITCODE -ne 0) { throw "Unable to read OpenObserve creds from $StackHost ($StackEnvPath)" }
                    foreach ($line in $envLines) {
                        $parts = $line -split '=', 2
                        if ($parts.Length -eq 2) {
                            $k = $parts[0].Trim()
                            $v = $parts[1].Trim().Trim('"').Trim("'")
                            [System.Environment]::SetEnvironmentVariable($k, $v, "Process")
                        }
                    }
                }
                & $script:detPy -m detections.eval_rules --openobserve-url $OpenObserveUrl --stream ecs_events_local_ci | Out-Host
                if ($LASTEXITCODE -ne 0) { throw "Live detections.eval_rules failed (exit $LASTEXITCODE)" }
            } finally {
                [System.Environment]::SetEnvironmentVariable("ZO_ROOT_USER_EMAIL", $prevEmail, "Process")
                [System.Environment]::SetEnvironmentVariable("ZO_ROOT_USER_PASSWORD", $prevPass, "Process")
            }
            return "10/10 live rules passed on $OpenObserveUrl"
        }
    }

    # 7. Pipeline change notice (never run docker automatically)
    $pipeChanged = @(
        & git diff --name-only origin/dev...HEAD -- pipeline/ 2>$null
        & git diff --name-only -- pipeline/ 2>$null
        & git diff --cached --name-only -- pipeline/ 2>$null
    ) | Where-Object { -not [string]::IsNullOrWhiteSpace($_) } | Sort-Object -Unique

    if ($pipeChanged.Count -gt 0 -or $Full) {
        Write-Output "`n[INFO]  To run Vector unit tests on Stack VM ($StackHost):"
        Write-Output '        sudo docker run --rm -e ZO_ROOT_USER_EMAIL=ci@example.com -e O2_INGEST_TOKEN=o2oi_ci_dummy -e VECTOR_DANGEROUSLY_ALLOW_ENV_VAR_INTERPOLATION=true -v ~/dev/straxiom/pipeline/vector.yaml:/etc/vector/vector.yaml:ro -v ~/dev/straxiom/pipeline/tests:/etc/vector/tests:ro timberio/vector:0.61.0-alpine@sha256:3bb7ed5152910ed51729e256937b1d8a4bf67ff624e9d565e8e5877bffd015c7 test /etc/vector/vector.yaml /etc/vector/tests/ecs_transforms.yaml'
    }

    Write-Output "`n=== STRAXIOM Local CI Summary ==="
    $failed = @($Results | Where-Object { -not $_.Passed })
    foreach ($r in $Results) {
        $tag = if ($r.Passed) { "PASS" } else { "FAIL" }
        Write-Output ("  [{0}] {1,-28} {2}" -f $tag, $r.Name, $r.Detail)
    }

    if ($failed.Count -gt 0) {
        Write-Output "`nLocal CI FAILED ($($failed.Count) check(s)). Fix before pushing."
        exit 1
    }
    Write-Output "`nLocal CI PASSED ($($Results.Count)/$($Results.Count)). Safe to push."
    exit 0
} finally {
    Pop-Location
}
