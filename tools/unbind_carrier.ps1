<#
.SYNOPSIS
  Recover the original program from a Synaptics/xred binder carrier.

.DESCRIPTION
  Measured structure of a carrier (e.g. the infected adb.exe):

      whole file = ONE PE image (Synaptics RAT stub, Delphi)
        .rsrc  (1,090,048 B)  contains
           @0xB46EC  1,013,248 B  PE  -> the original host ("Android Debug Bridge")
           @0x1ABCF0    15,360 B  PE  -> the RAT's own helper module

  There is NO encryption to break. The host is stored as a plain PE image
  inside the resource section, so recovery is structural:
      locate embedded PE candidates -> pick the host -> write it out.

  This script is EXTRACTION ONLY. It never overwrites or deletes a carrier.
  Verify the recovered file before trusting it (see -Verify note below).

.PARAMETER Path
  Carrier files to process.

.PARAMETER OutDir
  Where recovered programs are written.

.PARAMETER MinSize
  Minimum embedded PE size to consider (default 200 KB).

.EXAMPLE
  .\unbind_carrier.ps1 -Path 'C:\samples\adb.exe'
  .\unbind_carrier.ps1 -Path 'F:\quarantine\Synaptics_20261130' -OutDir F:\recovered
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string[]] $Path,
    [string] $OutDir = (Join-Path (Get-Location) 'recovered'),
    [int]    $MinSize = 200KB
)

$ErrorActionPreference = 'Stop'
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null

$markers = @('xred.site50.net','SUpdate.ini')

function Get-EmbeddedPEs {
    param([byte[]] $b)
    # Enumerate offsets that begin a structurally valid PE image.
    $found = [System.Collections.Generic.List[object]]::new()
    for ($i = 0; $i -lt $b.Length - 0x200; $i++) {
        if ($b[$i] -ne 0x4D -or $b[$i+1] -ne 0x5A) { continue }
        $lfanew = [BitConverter]::ToInt32($b, $i + 0x3C)
        if ($lfanew -le 0 -or $lfanew -gt 0x1000) { continue }          # sane header distance
        $e = $i + $lfanew
        if ($e + 0x60 -ge $b.Length) { continue }
        if ($b[$e] -ne 0x50 -or $b[$e+1] -ne 0x45) { continue }        # "PE"

        $nsec    = [BitConverter]::ToUInt16($b, $e + 6)
        $optSize = [BitConverter]::ToUInt16($b, $e + 20)
        if ($nsec -lt 1 -or $nsec -gt 32 -or $optSize -lt 0xE0) { continue }

        $secStart = $e + 24 + $optSize
        if ($secStart + $nsec * 40 -ge $b.Length) { continue }

        $end = 0
        $ok  = $true
        for ($s = 0; $s -lt $nsec; $s++) {
            $o  = $secStart + $s * 40
            $rp = [BitConverter]::ToUInt32($b, $o + 20)
            $rs = [BitConverter]::ToUInt32($b, $o + 16)
            # Section offsets are relative to the image start ($i), not to the
            # carrier file, so the bound must include $i.
            if (($i + $rp + $rs) -gt $b.Length) { $ok = $false; break }
            if ($rp + $rs -gt $end) { $end = $rp + $rs }
        }
        if (-not $ok -or $end -le 0) { continue }

        # The Authenticode certificate table is NOT a section: it sits after the
        # last section and is referenced by data-directory entry 4 (Security),
        # whose value is a FILE offset, not an RVA. Carving only to the end of the
        # sections silently drops the signature and makes every host look
        # unsigned, so extend the image to cover the certificate table.
        $magic  = [BitConverter]::ToUInt16($b, $e + 24)
        $ddBase = if ($magic -eq 0x20B) { $e + 24 + 112 } else { $e + 24 + 96 }
        if (($ddBase + 40) -lt $b.Length) {
            $certOff = [BitConverter]::ToUInt32($b, $ddBase + 32)
            $certSz  = [BitConverter]::ToUInt32($b, $ddBase + 36)
            if ($certOff -gt 0 -and $certSz -gt 0 -and
                ($i + $certOff + $certSz) -le $b.Length -and
                ($certOff + $certSz) -gt $end) {
                $end = $certOff + $certSz
            }
        }

        if (($i + $end) -gt $b.Length) { continue }   # carved range must fit

        $found.Add([pscustomobject]@{
            Offset   = $i
            ImageLen = $end
            Machine  = [BitConverter]::ToUInt16($b, $e + 4)
            Sections = $nsec
            Entry    = [BitConverter]::ToUInt32($b, $e + 0x28)
        })
        $i += 0x100   # skip ahead; header bytes are not the next image
    }
    return $found
}

$rows = [System.Collections.Generic.List[object]]::new()

foreach ($file in $Path) {
    if (-not (Test-Path -LiteralPath $file)) { Write-Warning "absent: $file"; continue }
    $items = if ((Get-Item -LiteralPath $file).PSIsContainer) {
        Get-ChildItem -LiteralPath $file -Recurse -Force -File |
            Where-Object { $_.Extension -match '^\.(exe|dll|scr)$' -and $_.Length -lt 64MB }
    } else { Get-Item -LiteralPath $file }

    foreach ($f in $items) {
        $b = [System.IO.File]::ReadAllBytes($f.FullName)
        $pe = Get-EmbeddedPEs -b $b
        # Candidates large enough to be a real program, excluding the outer image at 0
        $cands = $pe | Where-Object { $_.Offset -gt 0 -and $_.ImageLen -ge $MinSize }
        if (-not $cands) {
            $rows.Add([pscustomobject]@{ Carrier=$f.FullName; Status='no embedded host'; Recovered='' ; Size=0 })
            continue
        }

        foreach ($c in $cands) {
            $txt = [Text.Encoding]::ASCII.GetString($b, $c.Offset, $c.ImageLen)
            # Unique per CARRIER PATH: many carriers share a basename (adb.exe lives in
            # a dozen folders) and a basename-only output name silently overwrote them.
            $sha = [System.Security.Cryptography.SHA256]::Create()
            $h   = $sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($f.FullName.ToLowerInvariant()))
            $id  = ($h[0..3] | ForEach-Object { $_.ToString('x2') }) -join ''
            $name = 'pe_{0:X}_{1}_{2}' -f $c.Offset, $f.BaseName, $id
            $out  = Join-Path $OutDir ($name + '.recovered.exe')
            $bytes = New-Object byte[] $c.ImageLen
            [Array]::Copy($b, $c.Offset, $bytes, 0, $c.ImageLen)
            [System.IO.File]::WriteAllBytes($out, $bytes)

            $hasMarker = @($markers | Where-Object { $txt.Contains($_) }).Count -gt 0
            $rows.Add([pscustomobject]@{
                Carrier   = $f.FullName
                Offset    = ('0x{0:X}' -f $c.Offset)
                Size      = $c.ImageLen
                Machine   = ('0x{0:X4}' -f $c.Machine)
                Sections  = $c.Sections
                StillInfected = $hasMarker
                Recovered = $out
            })
        }
    }
}

$rows | Format-Table -AutoSize | Out-String -Width 220 | Write-Host
$csv = Join-Path $OutDir ('unbind_' + (Get-Date -Format 'yyyyMMdd_HHmmss') + '.csv')
$rows | Export-Csv -LiteralPath $csv -NoTypeInformation -Encoding UTF8
Write-Host "report -> $csv"

Write-Host @"

VERIFY BEFORE TRUSTING A RECOVERED FILE
  A recovered image is the program the binder carried. That does not by itself
  prove it is byte-identical to the vendor's official build: the infector could
  have patched the host before embedding it.
  Safe procedure:
    1. run this script, extract candidates
    2. compare recovered file against the official download of the SAME version
       (hash, size, or at least Authenticode signature)
    3. if signatures match, keep the recovery; otherwise re-download
  Anything with StillInfected=True is nested -- run this script on it again.
"@
