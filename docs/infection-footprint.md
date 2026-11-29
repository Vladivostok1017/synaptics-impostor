# Infection footprint

## Scale

| Metric | Value |
|---|---|
| Carriers repaired | **579** |
| Carrier backups taken | 579 (1,596 MB) |
| Vendors whose signed binaries were infected | ≥ 8 |
| Files scanned in final verification (C: + E: + F:) | 105,354 |
| Residual carriers outside the quarantine after cleanup | **0** |

The first sweep looked at three user folders and found 161 carriers. A full
volume scan found **425 more** — the majority inside `Program Files`. That delta
is the whole lesson of this document.

## Where it had landed

| Product | Example carriers |
|---|---|
| Microsoft Visual Studio 2022 | `cl.exe`, `link.exe`, `MSBuild.exe`, `csc.exe`, `vstest.console.exe`, `msvsmon.exe`, `VSIXInstaller.exe` |
| VMware | `vmware-authd.exe`, `vmnetcfg.exe`, `vmrun.exe`, `vmnat.exe`, `ovftool.exe` |
| Steam | `SteamService.exe`, `steamerrorreporter.exe`, `gldriverquery.exe` |
| Tencent WeGame / 直播伴侣 | `wegameservice.exe`, `tcls_core.exe`, `CrossProxy.exe`, media/ADB helpers |
| Android SDK / platform-tools | `adb.exe`, `fastboot.exe`, `mke2fs.exe`, `sqlite3.exe` |
| Python / setuptools (x3 environments) | `cli.exe`, `gui-32.exe`, `distlib\t32.exe` |
| Adobe Photoshop CC 2018 | `convert.exe`, `pngquant.exe`, `CRLogTransport.exe` |
| renpy, Adobe, Winstep, i4Tools, DJI, v2rayN, ToDesk… | assorted helpers |

Two files arrived through **WeChat file transfers**
(`Documents\xwechat_files\…\msg\file\…`), which is how it moved between
machines: an infected installer sent to a colleague re-infects their host.

## Why it kept coming back

The family's C2 is dead, so the loader does almost nothing observable at runtime
— no TCP connections, no new files, no visible console. What remained is the
replication logic, and it had a very large base to work from.

The practical consequence:

> Running `cl.exe` re-installed the malware. Running `steam.exe` re-installed the
> malware. Plugging in a USB stick with an infected helper re-installed the
> malware.

That is why user-facing remedies failed repeatedly:

- **Deleting `C:\ProgramData\Synaptics`** — 579 other copies, each carrying a
  complete loader, regenerate it on next execution.
- **A logon script that deletes the directory** — same, plus it erases the
  evidence that re-infection happened, so you can never tell whether the cleanup
  held.
- **Deleting the Run value while the process lives** — `RegistryMon` rewrites it
  within seconds.

## Discovery sequence (and what each step changed)

1. **Process + persistence triage** — identified the loader, its command line
   (`InjUpdate`) and the machine-wide Run value.
2. **Static string triage** — no Ghidra needed: the download chain, exfil mailbox
   and config keys are all plain ASCII in the binary.
3. **Marker sweep of three user folders** — 161 carriers. Looked like "a few
   tools".
4. **Structural analysis** — discovered the host-in-`.rsrc` layout at `0xB46EC`
   and proved recovery by extracting a working `adb`.
5. **Full volume sweep** — 425 additional carriers, mostly in `Program Files`,
   including signed Microsoft/Valve/Tencent binaries.

Step 5 is the one people skip. A three-folder scan answers "did I download
something bad"; only a full sweep answers "is the machine clean".

## Unrecoverable cases

Five files had **no host** — the stub had overwritten the original rather than
wrapping it. They were quarantined rather than repaired:

| File | Note |
|---|---|
| `Inf1CF1g.exe` | 775,680 B, pure loader body, different build hash |
| `内存代数(2).exe` | 30,208 B, small dropper, single PE with markers |
| `Nexus.exe` | 17.9 MB, host destroyed |
| `unins000.exe` | 3.1 MB, host destroyed |
| `MicrosoftEdgeWebview2Setup.exe` | 1.6 MB, host destroyed |

One additional carrier resisted repair because of a **ReadOnly attribute plus a
protected ACL** on a WeChat-received file; clearing `ReadOnly` was enough.

## Damage assessment

The sample had no live C2, so the immediate network risk was low. The residual
risk was local: keylogging, screen capture and clipboard collection writing
locally, and continuous re-infection of anything executed.

Credential exposure is the part that cannot be undone by cleanup. From first
execution onward, every password typed on the host should be considered
disclosed; a keylogger plus an SMTP exfil component plus multi-year persistence
is exactly that scenario. Rotate credentials from a *different* device.
