<#
.SYNOPSIS
  Read-only marker scanner for the Synaptics/xred Delphi RAT loader and its carriers.

.DESCRIPTION
  Byte-exact scan for the two highest-fidelity markers found in the sample
  (SHA256 CDA14C0E58254CCFA0D2DC322F1CFC221E81AF31BA0B0E25ADF3E365EBE40015):
      "xred.site50.net"   - update/C2 host
      "SUpdate.ini"       - config file name

  Writes a CSV inventory. NEVER deletes, moves, or executes anything.

  Use this to close the gap of only having scanned
  Downloads / Desktop / Documents: point it at every fixed drive and at
  removable media BEFORE those drives are trusted again.

.PARAMETER Path
  Roots to scan. Defaults to all ready fixed/removable drives.

.PARAMETER Extension
  File extensions to test. Defaults to executable/document types.

.PARAMETER MaxMB
  Skip files larger than this (default 64). Raise for big installers.

.PARAMETER OutFile
  CSV destination.

.EXAMPLE
  .\scan_markers.ps1
  .\scan_markers.ps1 -Path D:\,F:\ -OutFile F:\scan_D_F.csv
#>
[CmdletBinding()]
param(
    [string[]] $Path,
    [string[]] $Extension = @('.exe','.dll','.scr','.sys','.cpl','.ocx','.xls','.xlsx','.doc','.docm','.xlsm'),
    [int]      $MaxMB = 64,
    # Directories to skip. Cloud-sync roots (WPS/OneDrive/Dropbox) hold
    # on-demand placeholders: merely READING them makes the sync client fetch
    # the real file, which downloads data and burns cloud quota. Always
    # exclude them from a marker sweep.
    [string[]] $Exclude = @(),
    [string]   $OutFile = (Join-Path $PSScriptRoot ("scan_" + (Get-Date -Format 'yyyyMMdd_HHmmss') + ".csv"))
)

$ErrorActionPreference = 'SilentlyContinue'
$markers = @('xred.site50.net', 'SUpdate.ini')
$maxBytes = $MaxMB * 1MB

if (-not $Path) {
    $Path = Get-Volume | Where-Object { $_.DriveLetter -and $_.DriveType -in 'Fixed','Removable' } |
            ForEach-Object { "$($_.DriveLetter):\" }
}

$results   = [System.Collections.Generic.List[object]]::new()
$scanned   = 0
$skipped   = 0
$excluded  = 0
$started   = Get-Date
$excRx     = if ($Exclude.Count) { '(' + (($Exclude | ForEach-Object { [regex]::Escape($_) }) -join '|') + ')' } else { $null }

foreach ($root in $Path) {
    if (-not (Test-Path -LiteralPath $root)) { Write-Warning "skip (absent): $root"; continue }
    Write-Host "[*] scanning $root ..."
    Get-ChildItem -LiteralPath $root -Recurse -Force -File -ErrorAction SilentlyContinue |
        Where-Object { $Extension -contains $_.Extension.ToLower() } |
        Where-Object { if ($excRx -and $_.FullName -match $excRx) { $script:excluded++; return $false } else { return $true } } |
        ForEach-Object {
            if ($_.Length -gt $maxBytes) { $script:skipped++; return }
            $script:scanned++
            try {
                $bytes = [System.IO.File]::ReadAllBytes($_.FullName)
                $text  = [System.Text.Encoding]::ASCII.GetString($bytes)
                $hits  = @($markers | Where-Object { $text.Contains($_) })
                if ($hits.Count -gt 0) {
                    $results.Add([pscustomobject]@{
                        Path     = $_.FullName
                        Size     = $_.Length
                        Modified = $_.LastWriteTime
                        Markers  = ($hits -join ';')
                        Sha256   = (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash
                    })
                    Write-Host ("  HIT  " + $_.FullName) -ForegroundColor Red
                }
            } catch { }
        }
}

$results | Export-Csv -LiteralPath $OutFile -NoTypeInformation -Encoding UTF8

Write-Host ""
Write-Host ("files tested : {0}" -f $scanned)
Write-Host ("skipped >{0}MB: {1}" -f $MaxMB, $skipped)
Write-Host ("excluded     : {0}  (cloud-sync placeholders / caller paths)" -f $excluded)
Write-Host ("CARRIERS     : {0}" -f $results.Count) -ForegroundColor Yellow
Write-Host ("elapsed      : {0:N1}s" -f ((Get-Date) - $started).TotalSeconds)
Write-Host ("report       : {0}" -f $OutFile)

if ($results.Count -gt 0) {
    Write-Host ""
    Write-Host "Grouped by folder:" -ForegroundColor Yellow
    $results | Group-Object { Split-Path $_.Path -Parent } | Sort-Object Count -Descending |
        Select-Object -First 25 Count,Name | Format-Table -AutoSize | Out-String -Width 160 | Write-Host
}
