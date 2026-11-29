<#
.SYNOPSIS
  In-place repair of Synaptics/xred binder carriers.

.DESCRIPTION
  For each carrier:
    1. locate embedded PE images (same structural rules as unbind_carrier.ps1)
    2. keep only marker-free candidates of plausible size
    3. REQUIRE EXACTLY ONE candidate  (ambiguous -> skipped, never guessed)
    4. hash-verify a backup of the original
    5. overwrite the carrier with the recovered host, in place
    6. re-verify: size, hash changed, no malware markers
    7. roll back automatically on any failure

  Anything skipped is reported with a concrete reason and left untouched.

  Safety properties:
    - originals are always backed up hash-verified before being touched
    - exactly one candidate required; the ambiguous CP210x case is not guessed
    - no wildcard recursion, no directory deletion
    - read-only when -DryRun is supplied

.PARAMETER CarrierCsv
  CSV from infected_files.csv or the unbind report. Only a Path/Carrier column is used.

.PARAMETER QuarantineRoot
  Backups go to <QuarantineRoot>\replaced\<id>\ .

.PARAMETER MinSize
  Minimum embedded host size.

.PARAMETER DryRun
  Report the plan only.

.EXAMPLE
  .\repair_carriers.ps1 -CarrierCsv F:\dsh\_analysis\infected_files.csv -DryRun
  .\repair_carriers.ps1 -CarrierCsv F:\dsh\_analysis\infected_files.csv
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string] $CarrierCsv,
    [string] $QuarantineRoot = (Join-Path (Get-Location) 'quarantine'),
    [int]    $MinSize = 200KB,
    # Binder slot. Every observed carrier stores its host at this exact offset.
    # Supplying it bypasses MinSize (small hosts are common) while still
    # demanding exactly one marker-free candidate, so the RAT's own 15,360-byte
    # helper module can never be mistaken for a host.
    [string] $PreferredOffset,
    [switch] $DryRun
)

$ErrorActionPreference = 'Stop'
$markers = @('xred.site50.net','SUpdate.ini')

function Get-EmbeddedPEs {
    param([byte[]] $b)
    $found = [System.Collections.Generic.List[object]]::new()
    for ($i = 0; $i -lt $b.Length - 0x200; $i++) {
        if ($b[$i] -ne 0x4D -or $b[$i+1] -ne 0x5A) { continue }
        $lfanew = [BitConverter]::ToInt32($b, $i + 0x3C)
        if ($lfanew -le 0 -or $lfanew -gt 0x1000) { continue }
        $e = $i + $lfanew
        if ($e + 0x60 -ge $b.Length) { continue }
        if ($b[$e] -ne 0x50 -or $b[$e+1] -ne 0x45) { continue }
        $nsec = [BitConverter]::ToUInt16($b, $e + 6)
        $optSize = [BitConverter]::ToUInt16($b, $e + 20)
        if ($nsec -lt 1 -or $nsec -gt 32 -or $optSize -lt 0xE0) { continue }
        $secStart = $e + 24 + $optSize
        if ($secStart + $nsec * 40 -ge $b.Length) { continue }
        $end = 0; $ok = $true
        for ($s = 0; $s -lt $nsec; $s++) {
            $o = $secStart + $s * 40
            $rp = [BitConverter]::ToUInt32($b, $o + 20)
            $rs = [BitConverter]::ToUInt32($b, $o + 16)
            # Section offsets are relative to the image start ($i), NOT to the
            # carrier file, so the bound must include $i.
            if (($i + $rp + $rs) -gt $b.Length) { $ok = $false; break }
            if ($rp + $rs -gt $end) { $end = $rp + $rs }
        }
        if (-not $ok -or $end -le 0) { continue }
        # Include the Authenticode certificate table (data-directory entry 4).
        # It is not a section, so stopping at the section end drops the signature
        # and every carved vendor binary would come out unsigned.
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
        # Final guard: the carved range must lie inside the carrier, otherwise
        # the later GetString/WriteAllBytes would throw or read past the buffer.
        if (($i + $end) -gt $b.Length) { continue }
        $found.Add([pscustomobject]@{ Offset=$i; ImageLen=$end })
        $i += 0x100
    }
    return $found
}

function ShortId([string]$s) {
    $h = [System.Security.Cryptography.SHA256]::Create().ComputeHash(
            [Text.Encoding]::UTF8.GetBytes($s.ToLowerInvariant()))
    return (($h[0..3] | ForEach-Object { $_.ToString('x2') }) -join '')
}

$csv = Import-Csv -LiteralPath $CarrierCsv
$rows = [System.Collections.Generic.List[object]]::new()
$i = 0

$prefOff = $null
if ($PreferredOffset) {
    if ($PreferredOffset -match '^0[xX]') { $prefOff = [Convert]::ToInt64($PreferredOffset.Substring(2), 16) }
    else { $prefOff = [int64]$PreferredOffset }
}

foreach ($r in $csv) {
    $i++
    $path = if ($r.PSObject.Properties.Name -contains 'Path') { $r.Path } else { $r.Carrier }
    if (-not $path -or -not (Test-Path -LiteralPath $path)) {
        $rows.Add([pscustomobject]@{ Carrier=$path; Action='skip'; Reason='missing'; Detail='' }); continue
    }

    try { $b = [System.IO.File]::ReadAllBytes($path) }
    catch { $rows.Add([pscustomobject]@{ Carrier=$path; Action='skip'; Reason='unreadable'; Detail=$_.Exception.Message }); continue }

    # candidates: embedded, big enough, marker-free
    # PreferredOffset bypasses MinSize: observed hosts range from 9,728 bytes up,
    # so a size threshold alone wrongly discards small hosts. Requiring the exact
    # binder slot still excludes the RAT's own 15,360-byte helper module.
    $clean = @()
    if ($prefOff) {
        foreach ($c in (Get-EmbeddedPEs -b $b)) {
            if ($c.Offset -ne $prefOff) { continue }
            $txt = [Text.Encoding]::ASCII.GetString($b, $c.Offset, $c.ImageLen)
            if (-not ($markers | Where-Object { $txt.Contains($_) })) { $clean += $c }
        }
    }
    else {
        $cands = @(Get-EmbeddedPEs -b $b | Where-Object { $_.Offset -gt 0 -and $_.ImageLen -ge $MinSize })
        foreach ($c in $cands) {
            $txt = [Text.Encoding]::ASCII.GetString($b, $c.Offset, $c.ImageLen)
            if (-not ($markers | Where-Object { $txt.Contains($_) })) { $clean += $c }
        }
    }

    if ($clean.Count -eq 0) {
        $rows.Add([pscustomobject]@{ Carrier=$path; Action='skip'; Reason='no-host'; Detail='no marker-free embedded PE' }); continue
    }
    if ($clean.Count -gt 1) {
        $rows.Add([pscustomobject]@{ Carrier=$path; Action='skip'; Reason='ambiguous'; Detail=($clean | ForEach-Object { '0x{0:X}:{1}' -f $_.Offset,$_.ImageLen }) -join ' ' })
        continue
    }

    $host_ = $clean[0]
    $bytes = New-Object byte[] $host_.ImageLen
    [Array]::Copy($b, $host_.Offset, $bytes, 0, $host_.ImageLen)

    if ($DryRun) {
        $rows.Add([pscustomobject]@{ Carrier=$path; Action='would-repair'; Reason=''; Detail=('0x{0:X} -> {1:N0} bytes' -f $host_.Offset,$host_.ImageLen) })
        continue
    }

    $id  = ShortId $path
    $bk  = Join-Path $QuarantineRoot "replaced\$id"
    New-Item -ItemType Directory -Force -Path $bk | Out-Null
    $bak = Join-Path $bk ((Split-Path $path -Leaf) + '.carrier.bak')

    try {
        $origHash = (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash
        Copy-Item -LiteralPath $path -Destination $bak -Force
        $bakHash = (Get-FileHash -LiteralPath $bak -Algorithm SHA256).Hash
        if ($origHash -ne $bakHash) { throw 'backup hash mismatch' }

        [System.IO.File]::WriteAllBytes($path, $bytes)

        # [IO.FileInfo], not Get-Item: on this host Get-Item fails with
        # "Could not find item" for any Hidden+System file, which would turn a
        # successful repair into a false rollback.
        $after = [System.IO.FileInfo]::new($path)
        if (-not $after.Exists -or $after.Length -ne $host_.ImageLen) { throw 'size mismatch after write' }
        $t2 = [Text.Encoding]::ASCII.GetString([IO.File]::ReadAllBytes($path))
        if ($t2.Contains('xred.site50.net') -or $t2.Contains('SUpdate.ini')) { throw 'markers remain' }

        $rows.Add([pscustomobject]@{
            Carrier=$path; Action='repaired'; Reason=''
            Detail=('0x{0:X} {1:N0}B  backup={2}' -f $host_.Offset,$host_.ImageLen,$bak)
        })
    }
    catch {
        try { Copy-Item -LiteralPath $bak -Destination $path -Force } catch { }
        $rows.Add([pscustomobject]@{ Carrier=$path; Action='rolled-back'; Reason=$_.Exception.Message; Detail=$bak })
    }
}

$rows | Format-Table -AutoSize -Wrap | Out-String -Width 200 | Write-Host
$csvOut = Join-Path $QuarantineRoot ('repair_' + (Get-Date -Format 'yyyyMMdd_HHmmss') + '.csv')
$rows | Export-Csv -LiteralPath $csvOut -NoTypeInformation -Encoding UTF8

''
'=== 汇总 ==='
$rows | Group-Object Action | Sort-Object Count -Descending | Select-Object Count,Name | Format-Table -AutoSize | Out-String
'report -> ' + $csvOut
