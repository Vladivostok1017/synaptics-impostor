<#
.SYNOPSIS
  Ordered remediation for the Synaptics/xred Delphi RAT loader.
  DRY-RUN BY DEFAULT - nothing changes unless you pass -Execute.

.DESCRIPTION
  Handles the one ordering hazard that makes naive cleanup fail:
  the payload monitors the registry (RegistryMon) and rewrites its own
  Run value. Therefore:
      1. snapshot evidence
      2. kill the process first
      3. then remove the Run values
      4. then poll several times to prove they did not come back
      5. only then quarantine the install directory

  The install directory is MOVED to a quarantine folder with a SHA256
  manifest, never deleted, so the operation is reversible.

  Deliberately implemented as a PowerShell script rather than a compiled
  binary: an unsigned EXE that terminates processes and edits
  HKLM\...\Run has the same behavioural fingerprint as the malware and
  will be quarantined by Defender/EDR.

.PARAMETER Execute
  Actually perform the remediation. Omit for a dry run.

.PARAMETER QuarantineRoot
  Where the install directory is moved to.

.EXAMPLE
  .\remediate_synaptics.ps1              # dry run, show the plan
  .\remediate_synaptics.ps1 -Execute     # perform it
#>
[CmdletBinding()]
param(
    [switch] $Execute,
    [string] $InstallPath    = 'C:\ProgramData\Synaptics',
    [string] $QuarantineRoot = (Join-Path (Get-Location) 'quarantine'),
    [string] $RunValueName   = 'Synaptics Pointing Device Driver'
)

$ErrorActionPreference = 'Stop'
$stamp  = Get-Date -Format 'yyyyMMdd_HHmmss'
$runKeys = @(
    'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run',
    'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run',
    'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run'
)
$exe = Join-Path $InstallPath 'Synaptics.exe'
$mode = if ($Execute) { 'EXECUTE' } else { 'DRY-RUN' }

Write-Host "=== Synaptics loader remediation [$mode] ===" -ForegroundColor Cyan

# ---------------------------------------------------------------- 1. evidence
Write-Host "`n[1] snapshot"
$manifest = [ordered]@{
    timestamp = (Get-Date).ToString('o')
    install   = $InstallPath
    process   = $null
    runValues = @()
    files     = @()
}

$proc = Get-CimInstance Win32_Process -Filter "Name='Synaptics.exe'" |
        Where-Object { $_.ExecutablePath -eq $exe }
if ($proc) {
    $manifest.process = [ordered]@{
        pid = $proc.ProcessId; parent = $proc.ParentProcessId
        started = $proc.CreationDate; cmdline = $proc.CommandLine
    }
    Write-Host ("    running: PID {0}  '{1}'" -f $proc.ProcessId, $proc.CommandLine)
} else {
    Write-Host "    running: not present"
}

foreach ($k in $runKeys) {
    $item = Get-Item -LiteralPath $k -ErrorAction SilentlyContinue
    if ($item -and $item.GetValueNames() -contains $RunValueName) {
        $manifest.runValues += [ordered]@{ key = $k; value = $item.GetValue($RunValueName) }
        Write-Host ("    run key: {0} = {1}" -f $k, $item.GetValue($RunValueName))
    }
}

if (Test-Path -LiteralPath $InstallPath) {
    Get-ChildItem -LiteralPath $InstallPath -Recurse -Force -File -ErrorAction SilentlyContinue |
        ForEach-Object {
            $manifest.files += [ordered]@{
                path   = $_.FullName
                size   = $_.Length
                sha256 = (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash
            }
        }
    Write-Host ("    files: {0}" -f $manifest.files.Count)
} else {
    Write-Host "    install dir: absent (already handled?)"
}

New-Item -ItemType Directory -Force -Path $QuarantineRoot | Out-Null
$manifestPath = Join-Path $QuarantineRoot "evidence_$stamp.json"
$manifest | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $manifestPath -Encoding UTF8
Write-Host "    manifest -> $manifestPath"

if (-not $Execute) {
    Write-Host "`n[DRY-RUN] would now:" -ForegroundColor Yellow
    Write-Host "    2) terminate Synaptics.exe"
    Write-Host "    3) delete '$RunValueName' from $($runKeys.Count) Run keys"
    Write-Host "    4) poll 5x to verify the value stays gone"
    Write-Host "    5) move '$InstallPath' -> '$QuarantineRoot\$stamp'"
    Write-Host "    6) set NoDriveTypeAutoRun=255 (block autorun spread)"
    Write-Host "`nRe-run with -Execute to apply." -ForegroundColor Yellow
    return
}

# ------------------------------------------------------------ 2. kill first
Write-Host "`n[2] terminate"
Get-CimInstance Win32_Process -Filter "Name='Synaptics.exe'" |
    Where-Object { $_.ExecutablePath -eq $exe } |
    ForEach-Object {
        Write-Host ("    stopping PID {0}" -f $_.ProcessId)
        Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue
    }
Start-Sleep -Seconds 2

# ------------------------------------------------------- 3. remove run values
Write-Host "`n[3] remove persistence"
foreach ($k in $runKeys) {
    if (Test-Path -LiteralPath $k) {
        $item = Get-Item -LiteralPath $k
        if ($item.GetValueNames() -contains $RunValueName) {
            Remove-ItemProperty -LiteralPath $k -Name $RunValueName -Force
            Write-Host "    removed from $k"
        }
    }
}

# ------------------------------------------------- 4. prove it stayed gone
Write-Host "`n[4] verify persistence did not return"
$resurrected = $false
for ($i = 1; $i -le 5; $i++) {
    Start-Sleep -Seconds 2
    $found = @()
    foreach ($k in $runKeys) {
        $item = Get-Item -LiteralPath $k -ErrorAction SilentlyContinue
        if ($item -and $item.GetValueNames() -contains $RunValueName) { $found += $k }
    }
    if ($found.Count -gt 0) {
        $resurrected = $true
        Write-Host ("    check {0}: RESURRECTED in {1}" -f $i, ($found -join ', ')) -ForegroundColor Red
        break
    }
    Write-Host ("    check {0}: clean" -f $i)
}
if ($resurrected) {
    Write-Host "`n!! ABORT: persistence came back." -ForegroundColor Red
    Write-Host "   Another component is still running. Do NOT continue - document and stop." -ForegroundColor Red
    return
}

# ---------------------------------------------------------- 5. quarantine dir
Write-Host "`n[5] quarantine install directory"
if (Test-Path -LiteralPath $InstallPath) {
    $dest = Join-Path $QuarantineRoot "Synaptics_$stamp"
    try {
        Move-Item -LiteralPath $InstallPath -Destination $dest -Force
        Write-Host "    moved -> $dest"
    } catch {
        Write-Host "    move failed: $($_.Exception.Message)" -ForegroundColor Red
        Write-Host "    retry after a reboot, or from a rescue media session." -ForegroundColor Yellow
    }
} else {
    Write-Host "    already absent"
}

# ------------------------------------------------------------- 6. block autorun
Write-Host "`n[6] block autorun spread"
$pol = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer'
if (-not (Test-Path -LiteralPath $pol)) { New-Item -Path $pol -Force | Out-Null }
Set-ItemProperty -LiteralPath $pol -Name 'NoDriveTypeAutoRun' -Value 255 -Type DWord
Write-Host "    NoDriveTypeAutoRun = 255"

Write-Host "`n=== done ===" -ForegroundColor Green
Write-Host "Next:"
Write-Host "  - re-scan markers; any remaining carrier is a tool you must replace"
Write-Host "  - install synaptics_canary.ps1 at logon so a resurrection is visible"
Write-Host "  - do NOT plug in USB media until they have been scanned"
