# Binder format

Scope: the on-disk layout of a carrier, and the two bounds rules required to
carve a host out of one. Enough to write a recovery tool; `tools/unbind_carrier.ps1`
implements it.

## Layout

A carrier is a **single PE image**. Nothing follows the last section, so this is
not "one file appended to another":

```
FileSize      = 0x1B4E00  (1,789,440)
Sections      = 8
SizeOfImage   = 0x1BB000
last raw byte covered by section table = 0x1B4E00
file size                              = 0x1B4E00
tail beyond sections                   = 0        <-- nothing appended
```

The outer image is the RAT stub. Two further PE images sit inside its `.rsrc`
section (`0x10A600`, 1,090,048 bytes):

| Offset | Size | Content |
|---|---|---|
| `0x0` | — | outer stub (Delphi RAT), entry point `0x9AB80` |
| `0xB46EC` | host | the original program |
| later | 15,360 | the RAT's own helper module |

The host is stored **plaintext, uncompressed**:

- region entropy ≈ **6.33 bit/byte** — encrypted or compressed data is ≥ 7.5
- printable-byte ratio ≈ 37%, consistent with x86 code
- an `MZ`/`PE` image sits at `0xB46EC`

Recovery is therefore a structural operation on the resource section. No
unpacking or decryption stage exists.

## Host slot

Across 579 carriers, every carrier that held a host held it at **exactly
`0xB46EC`**. Host size is not a usable discriminator: observed hosts ranged from
**9,728 bytes** to **18,096,640 bytes**.

Filtering candidates by size instead produced two distinct failures:

1. Hosts below the threshold were skipped — 43 carriers reported "no host" that
   were in fact repairable.
2. The RAT's 15,360-byte helper module sits above any threshold low enough to
   admit small hosts, and would then have been carved as if it were a program.

Filter on the offset; require exactly one marker-free candidate there.

## Bounds rule 1 — include the certificate table

Authenticode signatures are stored in the **certificate table**, referenced by
data-directory entry 4 (*Security*). Its value is a **file offset**, not an RVA,
and it lies **after the last section** — outside everything the section table
describes.

Carving to `max(PointerToRawData + SizeOfRawData)` therefore truncates the
signature. Every carved host then reports `NotSigned`, including vendor binaries
that were signed before infection:

```
sections end        = 0x8FE00
certificate table   = 0x8FE00 .. 0x92648   (10,312 bytes)
                     wRevision 0x0200, wCertificateType 0x0002 (PKCS#7)
```

Extend the carve to cover it, then verify:

```powershell
$magic  = [BitConverter]::ToUInt16($b, $e + 24)
$ddBase = if ($magic -eq 0x20B) { $e + 24 + 112 } else { $e + 24 + 96 }
$certOff = [BitConverter]::ToUInt32($b, $ddBase + 32)
$certSz  = [BitConverter]::ToUInt32($b, $ddBase + 36)
if ($certOff -gt 0 -and $certSz -gt 0 -and ($i + $certOff + $certSz) -le $b.Length) {
    $end = [Math]::Max($end, $certOff + $certSz)
}
```

| Host | Signature after fix | Signer |
|---|---|---|
| `cl.exe` | Valid | Microsoft Corporation |
| `VSIXInstaller.exe` | Valid | Microsoft Corporation |
| `SteamService.exe` | Valid | Valve Corp. |
| `wegameservice.exe` | Valid | Tencent Technology (Shenzhen) |

This is what separates *restoring* a binary from *substituting* one. Authenticode
hashes the whole file, so a host that validates is byte-identical to the vendor's
shipped build. A carve that only produces "plausible-looking executables" gives
you no way to tell a correct recovery from a wrong one — which matters when you
are about to overwrite 579 files in `Program Files`.

`tools/unbind_carrier.ps1` and `tools/repair_carriers.ps1` both include this step;
`restore_from_backup.ps1` exists because an earlier revision did not, and signed
binaries repaired before the fix lost their signatures and had to be re-derived
from the carrier backups.

## Bounds rule 2 — section offsets are image-relative

Section offsets are relative to the **image start**, not to the carrier file.
Comparing `rawPointer + rawSize` against the carrier length passes trivially on a
large carrier and then reads past the buffer on a malformed one
(`GetString … Index and count must refer to a location within the buffer`).
Note the `+ $i`:

```powershell
if (($i + $rp + $rs) -gt $b.Length) { $ok = $false; break }
...
if (($i + $end) -gt $b.Length) { continue }   # carved range must fit
```

## Windows behaviours that break naive tooling

1. **`Get-Item` fails on Hidden+System files.** `Get-Item -LiteralPath` returns
   *"Could not find item"* for a file that `cmd dir` lists and that
   `[System.IO.FileInfo]` reads without complaint. Since the loader is
   `Hidden,System`, this reads as "backup failed" or "file vanished" and can turn
   a successful write into a spurious rollback. Use `[System.IO.FileInfo]`.

2. **Cloud placeholders hydrate on read.** Directories such as
   `%USERPROFILE%\WPSDrive` hold on-demand stubs; *reading* one makes the sync
   client fetch the real file. A marker sweep of `C:\` triggered a 25 MB download
   from the cloud and a system notification. Exclude `WPS Cloud`, `WPSDrive`,
   `OneDrive`, `Dropbox`, `iCloudDrive` from any sweep.

## Carriers with no host

Some carriers hold no host at all — the stub was written over the original
rather than around it. Their marker strings sit at `0x98E4F` inside the stub's
own string table, next to `INIURL3`, `EXEURL1` and `SUpdate.ini`, and no `MZ`/`PE`
exists anywhere past offset 0. The original header is gone, so nothing can be
carved; these are dead executables that still carry the loader.

## Detection strings

```
0x92C26  http://xred.site50.net/syn/SUpdate.ini
0x92BD2  https://www.dropbox.com/s/n1w4p8gc6jzo0sg/SUpdate.ini?dl=1
0x98E1E  …/SUpdate.ini?dl=1        <- rewritten into carriers at this offset
0x98E4F  host-less variant's string table
```

Match on chain evidence — update URL *and* a config key *and* an exfil address.
Any single string here is reusable by unrelated software.
