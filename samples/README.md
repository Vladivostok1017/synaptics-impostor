# Samples

Two loader builds, kept as `.bin` so nothing executes on double-click.

| File | Size | SHA-256 |
|---|---|---|
| `loader_v1_CDA14C0E.bin` | 775,680 | `CDA14C0E58254CCFA0D2DC322F1CFC221E81AF31BA0B0E25ADF3E365EBE40015` |
| `loader_v2_3156C41B.bin` | 775,680 | `3156C41B4D9072C7AF84DABACC335DAFB9F36CFC8C000198E39E3E7105EFF10D` |

**These are live malware.** Same size, different builds — v1 came from
`C:\ProgramData\Synaptics\Synaptics.exe`, v2 landed through a BaiduNetdisk temp
directory (`Documents\BaiduNetdiskTmp\Inf1CF1g.exe`) about three weeks earlier.

## Why both

Running the two builds side by side is the fastest way to see what the operator
changed between drops: identical structure (i386 Delphi, 8 sections, entry point
`0x9AB80`, hostless — neither carries an embedded host) but a different hash,
which in this family means a rebuilt stub, usually a new `EXEURL1`/`PORT` set or
a re-ordered string table.

Neither file is a *carrier*: both are pure loader bodies. A carrier is a
different shape (outer PE whose `.rsrc` holds a host at `0xB46EC`) — see
[`../docs/binder-format.md`](../docs/binder-format.md). Carriers are not
published here because their `.rsrc` contains **third-party vendor binaries**
(Microsoft, Valve, Tencent, VMware). You can reproduce one locally by binding any
executable you own.

## Loading them for analysis

```powershell
# renamed on the fly so tooling that keys off extension behaves predictably
Copy-Item .\samples\loader_v1_CDA14C0E.bin .\work\loader_v1.exe
```

- **REA / Ghidra**: `open_binary` on the path; PE32 i386, Delphi RTTI is intact,
  so `IdTCPConnection` / `TIdSSLIOHandlerSocket` / `TKBLogger` come straight out
  of the symbol and string tables.
- **IDA**: same, load as PE32. Delphi `IsLibrary=false`.
- **YARA**: `yara -r ../yara/synaptics_xred.yar .`

Ghidra's default auto-analysis on a 775 KB Delphi binary takes a couple of
minutes; the first provider request often times out before it finishes. Warm the
session with a small request first, or run the CLI with a generous timeout.

## Static triage in one minute

The whole delivery chain is in plain ASCII — no unpacking required:

```powershell
$b = [IO.File]::ReadAllBytes('.\samples\loader_v1_CDA14C0E.bin')
$t = [Text.Encoding]::UTF8.GetString($b)
[regex]::Matches($t, '[\x20-\x7E]{6,}') |
  ForEach-Object { $_.Value } |
  Where-Object { $_ -match 'xred|SUpdate|InjUpdate|EXEINJ|smtp|gmail|afraid' }
```

Offsets for the interesting ones are in [`../iocs/strings.txt`](../iocs/strings.txt).

## If you run it anyway

Nothing here is packed or obfuscated, but it *is* a keylogger with autorun
spreading. Use a disposable VM with no shared folders and no host clipboard, and
snapshot before, not after. `InjUpdate` will try to reach `xred.site50.net`,
which is dead — expect a long DNS/file-timeout stall rather than clean behaviour.
