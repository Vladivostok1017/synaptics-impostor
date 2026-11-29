# Security policy

## Licence scope

The MIT grant in [`LICENSE`](LICENSE) covers the original analysis text, the
detection rules and the PowerShell tooling. It does not and cannot grant any
rights over the two malware samples under `samples/`, which are included as
analysis material only, nor over any third-party binary they reference.

## Samples in this repository

`samples/` holds two loader builds, renamed `.bin`:

```
samples/loader_v1_CDA14C0E.bin    775,680 B
samples/loader_v2_3156C41B.bin    775,680 B
```

They are the real thing — Delphi/i386 remote-access trojan with keylogging and
autorun spreading. The `.bin` extension is the only thing preventing an
accidental double-click, so treat the folder accordingly: static tooling,
snapshotted VM, no shared clipboard or folders.

What is **not** in the repository, and why:

- **Carriers** (infected host executables). Their `.rsrc` contains complete
  copies of third-party vendor binaries — Microsoft's `cl.exe`, Valve's
  `SteamService.exe`, Tencent's `wegameservice.exe`. Republishing those is a
  copyright problem, not a research one. The format is fully documented in
  [`docs/binder-format.md`](../docs/binder-format.md) and you can synthesise a
  carrier from any executable you own.
- **Carrier backups** produced by the remediation tooling, same reason.
- Repacked, encoded or encrypted variants of the loader.

Machine-readable indicators live in [`iocs/iocs.csv`](../iocs/iocs.csv),
[`iocs/strings.txt`](../iocs/strings.txt) and [`yara/`](../yara/).

## Using the tooling

The scripts in [`tools/`](../tools/) **modify files in place**. They were built
to be safe:

- backups are SHA-256 verified before any write;
- every write is re-read and re-checked, with automatic rollback on failure;
- destruction is opt-in (`-Execute`), extraction is always non-destructive.

That said:

1. Run `-DryRun` first. Read what it says it will do.
2. Keep a system image or at least a copy of the files you are about to touch.
3. Preferred order: **scan → verify recovery on one file → repair in batches →
   remove persistence → install the canary.**
4. Do not run this against a live laboratory system holding samples you still
   need; repair overwrites the carrier.

## Reporting a problem

If you find a bug that could cause data loss — a bad carve boundary, a rollback
that does not fire, a backup that fails verification silently — please open an
issue describing the input file's structure (not the file itself).

## Scope

Research was performed on systems owned by the author. Indicators are likely
defunct (the family's `site50.net` host and its dynamic-DNS token date to the
2016–2017 era). Treat them as historical indicators, not as an active campaign.
