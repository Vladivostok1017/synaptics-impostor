# Working on this repository

This repo is a written-up incident plus the tooling that cleaned it. Nothing
here is a general-purpose antivirus and nothing here is safe to run blind.

## Read in this order

1. [`README.md`](README.md) — what the family is
2. [`docs/binder-format.md`](docs/binder-format.md) — the on-disk layout the tools depend on
3. [`docs/remediation.md`](docs/remediation.md) — the order of operations
4. [`docs/timeline.md`](docs/timeline.md) — what happened, when
5. [`iocs/iocs.csv`](iocs/iocs.csv) — hashes and paths

## Tools

Every script writes nothing unless told to. Default paths are relative to the
current directory, so clone, `cd` into the folder you want artifacts written to,
and run from there. Any path can be overridden with a parameter.

| Script | Touches the system | Destructive | Start with |
|---|---|---|---|
| `tools/scan_markers.ps1` | no — read only | no | `-Path D:\ -OutFile scan.csv` |
| `tools/unbind_carrier.ps1` | writes recovered copies | no | one file first |
| `tools/repair_carriers.ps1` | rewrites carriers in place | **yes** | `-CarrierCsv … -DryRun` |
| `tools/restore_from_backup.ps1` | restores from `.carrier.bak` | replaces files | `-DryRun` |
| `tools/synaptics_canary.ps1` | appends to a log | no | `-LogFile canary.log` |
| `tools/remediate_synaptics.ps1` | kills a process, deletes a `Run` value, moves a directory | **yes** | no `-Execute` means print-only |

`Get-Help .\tools\<script>.ps1 -Full` lists every parameter.

### Recommended sequence

```
1. scan_markers.ps1 -Path C:\,D:\ -OutFile carriers.csv      # read only
2. review carriers.csv by hand; decide what you actually want to touch
3. repair_carriers.ps1 -CarrierCsv carriers.csv -DryRun       # prints the plan
4. repair_carriers.ps1 -CarrierCsv carriers.csv               # does it
5. verify: signatures Valid, program launches
6. restore_from_backup.ps1 -DryRun, then for real, if anything regressed
```

`remediate_synaptics.ps1` is the last step, not the first. Removing the loader
before repairing carriers means losing the running process you could have
observed, and it does not undo any modification.

## Requirements

- PowerShell 5.1 or 7+ on Windows
- No external modules, no admin rights for scanning
- Administrator for `remediate_synaptics.ps1` (registry and `ProgramData`)

## Do not commit

- Real `.carrier.bak` files or anything from a quarantine directory
- Third-party binaries you recovered — they belong to their vendors
- Full scan CSVs from a real machine; they contain local paths and usernames
- New samples. `samples/` holds exactly the two loaders this case needed, as
  `.bin`, renamed so nothing executes them by accident

## Reporting

For a false positive or a carrier the tools skip, open an issue with:

- the tool name and the exact command line
- the first 5 lines of the CSV, not the whole file
- the error text, if any

Do not paste hashes of files from a machine you do not own.

## Pull requests

Keep detection logic and documentation separate. A rule change should come with
the file it was tested against — described by hash and offset, not attached.

## Licence

MIT for the text, rules and tooling. See [`SECURITY.md`](SECURITY.md) for what
that does and does not cover.
