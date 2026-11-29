# Binder format

The single most useful finding: **the infection is fully reversible, and the
reversibility is provable.**

## The outer file is one PE, not a wrapper plus payload

A carrier looks like "host executable with something appended". It is not.

```
FileSize      = 0x1B4E00  (1,789,440)
Sections      = 8
SizeOfImage   = 0x1BB000
last raw byte covered by section table = 0x1B4E00
file size                              = 0x1B4E00
tail beyond sections                   = 0        <-- nothing appended
```

The section table covers the file exactly. The outer image is the **RAT stub**;
its `.rsrc` section (`0x10A600`, 1,090,048 bytes) carries two embedded PE images:

| Offset | Size | Content |
|---|---|---|
| `0x0` | — | outer stub (Delphi RAT), entry point `0x9AB80` |
| `0xB46EC` | host | **the original program** |
| later | 15,360 | the RAT's own helper module |

The host is stored **plaintext, uncompressed, unencrypted**:

- payload-region entropy ≈ **6.33 bit/byte** (encrypted/compressed data is ≥ 7.5)
- printable-byte ratio ≈ 37% (normal x86 code)
- a plain `MZ`/`PE` image sits at `0xB46EC`

So recovering it is a structural operation. **No decryption algorithm is needed.**

## The 0xB46EC slot

Across 579 carriers the host was at **exactly `0xB46EC`** in every case where a
host existed. This is the binder's fixed slot and it is a far more reliable
discriminator than file size — observed hosts ranged from **9,728 bytes** to
**18,096,640 bytes**.

Using a size threshold instead produced two distinct failures:

1. real hosts below the threshold were skipped (43 carriers "unrepairable" that
   were perfectly repairable);
2. the RAT's own 15,360-byte helper module sat above the threshold and could be
   mistaken for the host — i.e. the "repair" would have replaced a program with
   a malware component.

## Carve bounds: the certificate table is not a section

Authenticode signatures live in the **certificate table**, referenced by
data-directory entry 4 (*Security*). Its value is a **file offset**, and it sits
**after** the last section — outside anything the section table describes.

First attempt carved up to `max(PointerToRawData + SizeOfRawData)`, so every
carved host reported `NotSigned`, including Microsoft's own `cl.exe`. The fix:

```
sections end        = 0x8FE00
certificate table   = 0x8FE00 .. 0x92648   (10,312 bytes)
                     wRevision 0x0200, wCertificateType 0x0002 (PKCS#7)
```

After including it, carved hosts verify:

| Host | Signature | Signer |
|---|---|---|
| `cl.exe` | Valid | Microsoft Corporation |
| `VSIXInstaller.exe` | Valid | Microsoft Corporation |
| `SteamService.exe` | Valid | Valve Corp. |
| `wegameservice.exe` | Valid | Tencent Technology (Shenzhen) |

**This is what makes mass repair defensible.** Authenticode hashes the entire
file, so a host that validates is byte-identical to the vendor's shipped build —
not merely "a plausible-looking executable". Repair restores the original; it
does not substitute one.

## Second bounds bug

Section offsets are relative to the **image start**, not to the carrier file.
The first version checked `rawPointer + rawSize <= carrierLength`, which passes
trivially on a large carrier and then reads past the buffer on a malformed
sample (`GetString … Index and count must refer to a location within the buffer`).
Correct check — note the `+ $i`:

```powershell
if (($i + $rp + $rs) -gt $b.Length) { $ok = $false; break }
...
if (($i + $end) -gt $b.Length) { continue }   # carved range must fit
```

## Environment traps

Two Windows behaviours that make otherwise-correct scripts fail in confusing
ways, both encountered here:

1. **`Get-Item` fails on Hidden+System files.** `Get-Item -LiteralPath` returns
   *"Could not find item"* for a file that `cmd dir` lists and that
   `[System.IO.FileInfo]` reads fine. Since the loader is `Hidden,System`, this
   produced a false "backup failed" and, worse, could have turned a successful
   repair into a spurious rollback. Always use `[System.IO.FileInfo]`.

2. **Cloud placeholders hydrate on read.** Directories such as
   `%USERPROFILE%\WPSDrive` hold on-demand stubs. Merely *reading* one makes the
   sync client download the real file — a "read-only" scan of `C:\` popped a
   system notification and pulled 25 MB from the cloud. Always exclude
   `WPS Cloud`, `WPSDrive`, `OneDrive`, `Dropbox`, `iCloudDrive` from sweeps.

## What is *not* recoverable

Some carriers held **no host at all**: the stub was written over the original
instead of wrapping it. Their marker strings sit at `0x98E4F` inside the stub's
own string table (adjacent to `INIURL3`, `EXEURL1`, `SUpdate.ini`), and no
`MZ`/`PE` exists anywhere beyond offset 0. The original program's header is
gone; nothing can be carved. These were quarantined as malware, not repaired.

## Detection strings that matter

```
0x92C26  http://xred.site50.net/syn/SUpdate.ini
0x92BD2  https://www.dropbox.com/s/n1w4p8gc6jzo0sg/SUpdate.ini?dl=1
0x98E1E  …/SUpdate.ini?dl=1        <- rewritten into carriers at this offset
0x98E4F  host-less variant's string table
```

Require **chain evidence** (host + config key + exfil address), not one reused
library string, or the rule will fire on unrelated software.
