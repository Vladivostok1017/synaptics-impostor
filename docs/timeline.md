# Incident timeline

One machine, one infection, from first recorded artifact to clean scan.

All times come from filesystem timestamps or captured command output. Steps
without their own timestamp are listed in execution order and are not assigned
invented clock times.

## At a glance

| When | What | Artifact |
|---|---|---|
| before 2026-11-30 | Popup on launch, not investigated. No dated evidence survives, so the onset date is unknown. | — |
| 2026-11-30 04:31 | Install directory moved out of `C:\ProgramData\Synaptics` | `F:\quarantine\Synaptics_20261130_043148\` |
| 2026-11-30 | Loader identified, hashed, C2 extracted from strings | `samples/loader_v1_CDA14C0E.bin` |
| 2026-11-30 | Second, differently packed loader recovered | `samples/loader_v2_3156C41B.bin` |
| 2026-11-30 | Binder layout found: host plaintext at `.rsrc` offset `0xB46EC` | [`binder-format.md`](binder-format.md) |
| 2026-11-30 | Full-disk scan, C: E: F: — 105,354 files, 579 carriers | `iocs/iocs.csv` |
| 2026-11-30 | 579 carriers carved back to their original bytes; 1,596 MB of backups written | `F:\quarantine\replaced\<id>\*.carrier.bak` |
| 2026-11-30 | 5 hostless stubs moved to quarantine | `F:\quarantine\moved\` |
| 2026-11-30 | Re-scan: zero carriers outside quarantine; 10/10 sampled signatures Valid | scan CSV |
| 2026-11-30 05:30 | Case study published | commit `0878a9b` |

## What actually happened, in order

### 1. The popup

`Synaptics.exe` threw `The application was unable to start correctly
(0xc000012f)` — a bad-image error, not a crash of a working program. The
executable was unsigned, `i386`, hidden+system, and lived in a directory that a
real Synaptics touchpad driver never uses. It was trying to launch a second
file that had no `MZ` header at all, which is why the loader failed the way it
did.

That error is the whole reason the infection was noticed. A loader that had
shipped a valid payload would have run silently.

### 2. Persistence and control

- `HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run`
  value `Synaptics Pointing Device Driver`
- C2 base `http://xred.site50.net/`, fetching `syn/SUpdate.ini`, `Synaptics.rar`,
  `SSLLibrary.dll`
- `NoDriveTypeAutoRun` had been set to `255`, which stops Windows from acting on
  inserted media. Restored during remediation.

### 3. The carriers

The important finding was not the loader — it was the 579 infected third-party
programs. Each was a single valid PE whose `.rsrc` section carried the original
host binary in plaintext at a fixed offset, followed by a 15,360-byte helper.

Nothing was encrypted. That is what made repair possible instead of
reinstallation.

A first carve attempt produced executables that were all `NotSigned`, because
the carve ended at the last section and dropped the Authenticode certificate
table. Including the certificate table (data-directory entry 4) restored the
originals byte-exactly: `cl.exe`, `SteamService.exe`, and `VSIXInstaller.exe`
all came back with `Valid` vendor signatures.

### 4. Remediation

1. Kill the running loader.
2. Delete the `Run` value.
3. Move the install directory to quarantine.
4. Set `NoDriveTypeAutoRun` back to `1`.
5. Repair every carrier in place, keeping a backup per file.
6. Re-scan.

Result: 579 repaired, 5 hostless stubs quarantined, zero carriers outside
quarantine.

## What this timeline is good for

A reader can line their own logs up against these dates. If the popup appeared
on their machine and third-party executables started reporting
`0xc000012f`, the carrier set and the repair path apply directly — the loader
version does not need to match.

The gap between onset and first action is also the point. The machine ran
infected with no dated onset evidence, and the damage was 579 modified
executables rather than a wiped disk. Latency is what a binder buys an
attacker; plaintext storage is what it costs them.
