# Remediation playbook

Ordered so that no step undoes an earlier one. The ordering constraint is the
persistence monitor; step 1 explains what breaks if it is ignored.

## 0. Contain, then rotate credentials

Disconnect the host from the network. From a **different** device, rotate every
credential that was used on this machine: mail, banking, cloud, code hosting.
Cleanup does not undo years of keylogging; password rotation is more urgent than
the cleanup itself.

## 1. Terminate first, then clear persistence

`RegistryMon` rewrites the persistence value while the process is alive. Doing
these in the wrong order produces a key that reappears and a cleanup that looks
broken.

```powershell
# dry run first — it prints the plan and changes nothing
.\tools\remediate_synaptics.ps1

# then apply: stop process -> delete Run value -> poll 5x -> quarantine dir
.\tools\remediate_synaptics.ps1 -Execute -QuarantineRoot F:\quarantine
```

The script stops before step 4 if the Run value comes back, because a returning
value means another component is still resident. Treat that as a stop condition:
continuing would overwrite evidence while the infection is still live.

The install directory is **moved**, not deleted, with a SHA-256 manifest, so the
operation is reversible.

## 2. Close the spread channel

```powershell
# block autorun on all drive types (USB, network, fixed)
reg add "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer" `
  /v NoDriveTypeAutoRun /t REG_DWORD /d 255 /f
```

Turn AutoPlay off as well. The family spreads via `autorun.inf`, so this is the
single highest-value change on a machine that cannot be reinstalled.

## 3. Repair the carriers — verify on one file first

Never mass-repair before proving the extract works on your target environment.

```powershell
# a) find carriers (read-only)
.\tools\scan_markers.ps1 -Path 'C:\','E:\','F:\' `
  -Exclude 'WPS Cloud','WPSDrive','OneDrive','Dropbox','iCloudDrive'

# b) prove recovery on ONE carrier
.\tools\unbind_carrier.ps1 -Path 'C:\path\to\carrier.exe' -OutDir .\out
Get-AuthenticodeSignature .\out\*.recovered.exe
#    Valid  -> the carve reproduces a vendor-signed original; proceed
#    Absent -> the original was unsigned; compare behaviour or re-download

# c) trial on a CLI tool that is easy to test
#    (e.g. adb version) BEFORE trusting the batch

# d) batch repair, with backups and rollback
.\tools\repair_carriers.ps1 -CarrierCsv carriers.csv -PreferredOffset 0xB46EC
```

Each repair: hash-verified backup → carve → write → re-read → size check →
marker check → **automatic rollback on any failure**.

Files with no host cannot be repaired. Quarantine them; they are dead
executables that still carry the loader.

## 4. Deal with files that resists writing

Two common causes on Windows:

- **ReadOnly attribute** (WeChat-received files): `attrib -r "file.exe"`
- **File in use** by a running service: stop the service, or schedule the repair
  for the next boot.

## 5. Install a canary, not a delete loop

```powershell
schtasks /create /tn "SynapticsCanary" `
  /tr "pwsh -NoProfile -File <path>\tools\synaptics_canary.ps1" `
  /sc onlogon /rl highest /f
```

The canary only *looks*: process present, Run value back, install directory
recreated, markers reappeared. It logs and sets exit code 1.

A delete-on-boot script is worse than nothing here: it destroys the evidence
that re-infection occurred, so a machine that is still infected is
indistinguishable from one that is clean.

## 6. Verify

```powershell
# must report zero carriers outside your quarantine
.\tools\scan_markers.ps1 -Path 'C:\','E:\','F:\' `
  -Exclude 'WPS Cloud','WPSDrive','OneDrive','Dropbox','iCloudDrive'

# and re-check the two persistence locations
reg query "HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run"
reg query "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run"
```

Do not treat a clean scan as proof of a clean machine — treat it as proof that
the known mechanism is gone. A canary that stays quiet for weeks is the stronger
signal.

## 7. Media and backups

- Scan USB media **before** plugging it in, from a host that is known clean.
- Old backups of infected folders will re-introduce carriers. Treat archived
  `Downloads`/tool folders as infected.
- If the host carries payment, point-of-sale or regulated data, reimaging is
  still the defensible answer; repair is for machines that cannot be rebuilt.

## Anti-patterns

| Don't | Why |
|---|---|
| Delete the install directory and call it done | Hundreds of carriers regenerate it |
| Delete the Run value with the process alive | `RegistryMon` rewrites it |
| Run a delete loop at logon | Hides the evidence of persistence |
| Mass-replace files without checking signatures | You cannot distinguish "restored original" from "replaced with garbage" |
| Trust a filename or version resource | It says `Synaptics Pointing Device Driver` and is unsigned |
| Assume "it still runs, so the repair was fine" | An infected file also "runs fine" — that is the entire design |
