<#
.SYNOPSIS
  "Canary" logon check for the Synaptics/xred RAT loader.

.DESCRIPTION
  This is the correct version of the "delete it at every boot" idea.

  A delete loop erases the evidence of re-infection, so you can never tell
  whether your cleanup held. A canary only LOOKS, and tells you the moment
  the loader comes back - which is the single most useful fact on a machine
  that cannot be reinstalled.

  Checks:
    1. is Synaptics.exe running from the known install path?
    2. does the Run value exist again?
    3. does the install directory exist again?
    4. optional: do marker strings reappear under a watch list?

  Results append to a log and to the Application event log (source "SynapticsCanary").
  Exit code 1 when something was found, so a scheduler can also react.

.EXAMPLE
  .\synaptics_canary.ps1
  .\synaptics_canary.ps1 -Watch 'C:\Users\Public'
#>
[CmdletBinding()]
param(
    [string] $InstallPath = 'C:\ProgramData\Synaptics',
    [string] $RunValueName = 'Synaptics Pointing Device Driver',
    [string[]] $Watch = @(),
    [string] $LogFile = (Join-Path (Get-Location) 'synaptics_canary.log')
)

$ErrorActionPreference = 'SilentlyContinue'
$exe = Join-Path $InstallPath 'Synaptics.exe'
$findings = [System.Collections.Generic.List[string]]::new()

$runKeys = @(
    'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run',
    'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run',
    'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run'
)

# 1. process
Get-CimInstance Win32_Process -Filter "Name='Synaptics.exe'" |
    Where-Object { $_.ExecutablePath -eq $exe } |
    ForEach-Object { $findings.Add("PROCESS pid=$($_.ProcessId) cmdline=$($_.CommandLine)") }

# 2. run values
foreach ($k in $runKeys) {
    $item = Get-Item -LiteralPath $k
    if ($item -and $item.GetValueNames() -contains $RunValueName) {
        $findings.Add("RUNKEY $k = $($item.GetValue($RunValueName))")
    }
}

# 3. install directory
if (Test-Path -LiteralPath $InstallPath) {
    $n = @(Get-ChildItem -LiteralPath $InstallPath -Recurse -Force -File).Count
    $findings.Add("DIR   $InstallPath recreated ($n files)")
}

# 4. optional marker sweep
foreach ($w in $Watch) {
    if (-not (Test-Path -LiteralPath $w)) { continue }
    Get-ChildItem -LiteralPath $w -Recurse -Force -File -ErrorAction SilentlyContinue |
        Where-Object { $_.Extension -match '^\.(exe|dll|scr|xls|xlsx)$' -and $_.Length -lt 64MB } |
        ForEach-Object {
            try {
                $t = [System.Text.Encoding]::ASCII.GetString([System.IO.File]::ReadAllBytes($_.FullName))
                if ($t.Contains('xred.site50.net')) { $findings.Add("CARRIER $($_.FullName)") }
            } catch { }
        }
}

# ---- report
$stamp = Get-Date -Format 'yyyy-MM-dd HH:mm:ss'
if ($findings.Count -eq 0) {
    Add-Content -LiteralPath $LogFile -Value "$stamp  OK  (no loader found)"
    exit 0
}

Add-Content -LiteralPath $LogFile -Value "$stamp  ALERT"
$findings | ForEach-Object { Add-Content -LiteralPath $LogFile -Value "    $_" }

if (-not [System.Diagnostics.EventLog]::SourceExists('SynapticsCanary')) {
    try { New-EventLog -LogName Application -Source 'SynapticsCanary' } catch { }
}
try {
    Write-EventLog -LogName Application -Source 'SynapticsCanary' -EntryType Warning `
        -EventId 4101 -Message ("Synaptics loader detected again:`n" + ($findings -join "`n"))
} catch { }

Write-Warning ("Synaptics loader detected again - remediation did NOT hold:")
$findings | ForEach-Object { Write-Warning "  $_" }
exit 1
