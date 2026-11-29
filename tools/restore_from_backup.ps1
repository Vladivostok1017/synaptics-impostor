<#
.SYNOPSIS
  Re-derive an already-repaired file from its original carrier backup.

.DESCRIPTION
  The first repair pass used a carve that stopped at the end of the section
  table and therefore dropped the Authenticode certificate table, stripping
  vendor signatures from every signed binary it touched.

  This pass re-carves from the pristine carrier backups in
  F:\quarantine\replaced\<id>\*.carrier.bak with the fixed carve (which now
  includes data-directory entry 4), and writes the result back to the original
  path. Because Authenticode hashes the whole file, a signature that validates
  afterwards proves the restored bytes are the vendor original.

  No new backup is taken: the carrier backup already is the evidence.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string[]] $RepairCsv,
    [string] $QuarantineRoot = (Join-Path (Get-Location) 'quarantine'),
    # The binder's fixed host slot. Every carrier in this incident stores its
    # host here; the RAT's own 15,360-byte helper module sits later and must not
    # be mistaken for the host.
    [string] $PreferredOffset = '0xB46EC',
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
            if ($rp + $rs -gt $b.Length) { $ok = $false; break }
            if ($rp + $rs -gt $end) { $end = $rp + $rs }
        }
        if (-not $ok -or $end -le 0) { continue }
        # certificate table (data directory 4) is not a section
        $magic  = [BitConverter]::ToUInt16($b, $e + 24)
        $ddBase = if ($magic -eq 0x20B) { $e + 24 + 112 } else { $e + 24 + 96 }
        if (($ddBase + 40) -lt $b.Length) {
            $certOff = [BitConverter]::ToUInt32($b, $ddBase + 32)
            $certSz  = [BitConverter]::ToUInt32($b, $ddBase + 36)
            if ($certOff -gt 0 -and $certSz -gt 0 -and
                ($i + $certOff + $certSz) -le $b.Length -and
                ($certOff + $certSz) -gt $end) { $end = $certOff + $certSz }
        }
        $found.Add([pscustomobject]@{ Offset=$i; ImageLen=$end })
        $i += 0x100
    }
    return $found
}

$rows = [System.Collections.Generic.List[object]]::new()
$prefOff = if ($PreferredOffset -match '^0[xX]') { [Convert]::ToInt64($PreferredOffset.Substring(2),16) } else { [int64]$PreferredOffset }

foreach ($f in $RepairCsv) {
    $csv = Import-Csv -LiteralPath $f
    foreach ($r in ($csv | Where-Object { $_.Action -eq 'repaired' })) {
        $target = $r.Carrier
        $m = [regex]::Match($r.Detail, 'backup=(\S.*)$')
        $bak = if ($m.Success) { $m.Groups[1].Value.Trim() } else { $null }
        if (-not $bak -or -not (Test-Path -LiteralPath $bak)) {
            $rows.Add([pscustomobject]@{ Target=$target; Action='skip'; Reason="no backup ($bak)" }); continue
        }
        if (-not (Test-Path -LiteralPath $target)) {
            $rows.Add([pscustomobject]@{ Target=$target; Action='skip'; Reason='target missing' }); continue
        }

        $b = [IO.File]::ReadAllBytes($bak)
        $clean = @()
        foreach ($c in (Get-EmbeddedPEs -b $b)) {
            if ($c.Offset -ne $prefOff) { continue }
            $txt = [Text.Encoding]::ASCII.GetString($b, $c.Offset, $c.ImageLen)
            if (-not ($markers | Where-Object { $txt.Contains($_) })) { $clean += $c }
        }
        if ($clean.Count -ne 1) {
            $rows.Add([pscustomobject]@{ Target=$target; Action='skip'; Reason="candidates=$($clean.Count)" }); continue
        }

        $c = $clean[0]
        $bytes = New-Object byte[] $c.ImageLen
        [Array]::Copy($b, $c.Offset, $bytes, 0, $c.ImageLen)

        if ($DryRun) {
            $rows.Add([pscustomobject]@{ Target=$target; Action='would-restore'; Reason=('0x{0:X} {1:N0}B' -f $c.Offset,$c.ImageLen) })
            continue
        }
        try {
            [IO.File]::WriteAllBytes($target, $bytes)
            $fi = [System.IO.FileInfo]::new($target)
            if (-not $fi.Exists -or $fi.Length -ne $c.ImageLen) { throw 'size mismatch' }
            $t2 = [Text.Encoding]::ASCII.GetString([IO.File]::ReadAllBytes($target))
            if ($t2.Contains('xred.site50.net') -or $t2.Contains('SUpdate.ini')) { throw 'markers remain' }
            $sg = (Get-AuthenticodeSignature -LiteralPath $target).Status
            $rows.Add([pscustomobject]@{ Target=$target; Action='restored'; Reason=([string]$sg) })
        } catch {
            $rows.Add([pscustomobject]@{ Target=$target; Action='failed'; Reason=$_.Exception.Message })
        }
    }
}

$rows | Format-Table -AutoSize -Wrap | Out-String -Width 170 | Write-Host
$out = Join-Path $QuarantineRoot ('restore_' + (Get-Date -Format 'yyyyMMdd_HHmmss') + '.csv')
$rows | Export-Csv -LiteralPath $out -NoTypeInformation -Encoding UTF8
''
'=== 汇总 ==='
$rows | Group-Object Action | Sort-Object Count -Descending | Select-Object Count,Name | Format-Table -AutoSize | Out-String
'report -> ' + $out
