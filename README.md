# Synaptics Impostor

**A 2016-era Turkish Delphi RAT that wears the Synaptics touchpad driver as a disguise — and had quietly bound itself into 579 executables on one workstation, including Visual Studio, VMware and Steam.**

This repository is a complete, evidence-backed case study: family profile, the binder's on-disk format, the exact detection strings, and the PowerShell tooling used to locate and *restore* every infected binary.

> **The two loader builds are included under [`samples/`](samples/) as `.bin`** — extension neutralised so nothing runs on double-click. Static analysis, or a throwaway VM. Carriers are deliberately *not* included: they embed vendor binaries. Details in [`samples/README.md`](samples/README.md).

---

## TL;DR

| | |
|---|---|
| **Family** | Delphi / i386 remote-access trojan + file binder ("EXEINJ" / "EXELINJ") |
| **Disguise** | `C:\ProgramData\Synaptics\Synaptics.exe`, `Synaptics Pointing Device Driver`, **unsigned** |
| **Persistence** | `HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run` |
| **Update / C2 chain** | `http://xred.site50.net/syn/{SUpdate.ini, Synaptics.rar, SSLLibrary.dll}` + Dropbox / Google Drive mirrors |
| **C2 addressing** | `freedns.afraid.org` dynamic DNS — no hardcoded IP |
| **Exfiltration** | `smtp.gmail.com`, `xredline1/2/3@gmail.com` |
| **Capabilities** | Keylogging, screen capture, clipboard, process enumeration, debug-privilege token theft, SSL remote control, USB autorun spreading |
| **Binder format** | One outer PE, host stored **plaintext** in `.rsrc` at fixed offset **`0xB46EC`** |
| **Footprint on host** | **579** carriers, 1.6 GB, across 8 vendor products |
| **Recovery** | Carved hosts reproduce **Valid Authenticode signatures** → byte-exact vendor originals |

---

## Why this is interesting

Most write-ups stop at "here is a hash, don't run it." The two things worth reading here:

1. **The binder is fully reversible, and reversibility is *provable*.**
   Hosts sit unencrypted in the resource section. Because Authenticode hashes the whole file, a carved host that validates against Microsoft's, Valve's or Tencent's certificate is *byte-identical to what the vendor shipped*. That turns "clean the machine" from a wipe into a verifiable restore.

2. **A 2016 file infector was still spreading in 2026, and nobody noticed.**
   The family's C2 has been dead for years, so the only thing left running was the replication logic. It had already walked into `Program Files` and bound itself into compilers, hypervisor services and game clients. Every time the user compiled something, the malware was re-installed.

See [`docs/binder-format.md`](docs/binder-format.md) for the layout and the two carve bugs that had to be fixed before mass repair was safe.

---

## Repository layout

```
docs/
  family-profile.md        capabilities, C2, persistence, defunct infrastructure
  binder-format.md         PE layout, the 0xB46EC slot, certificate-table trap
  infection-footprint.md   what 579 carriers looked like across the host
  remediation.md           ordered playbook, with the RegistryMon race
iocs/
  iocs.csv                 machine-readable indicators
  strings.txt              raw in-binary strings with file offsets
yara/
  synaptics_xred.yar       detection rule (chain evidence, not single strings)
tools/
  scan_markers.ps1         read-only marker scan; MUST exclude cloud placeholders
  unbind_carrier.ps1       extract a host from one carrier (never overwrites)
  repair_carriers.ps1      in-place repair with hash-verified backup + rollback
  restore_from_backup.ps1  re-derive already-repaired files from carrier backups
  remediate_synaptics.ps1  kill process → clear persistence → quarantine (dry-run default)
  synaptics_canary.ps1     logon check: detect resurrection, never deletes
samples/
  loader_v1_CDA14C0E.bin   build A — 775,680 B, from ProgramData\Synaptics
  loader_v2_3156C41B.bin   build B — 775,680 B, landed via a netdisk temp dir
  README.md                what each build is, hashes, how to load it
```

## Quick start

```powershell
# 1. find carriers (read-only). Exclude cloud placeholders or the sync client
#    will download real files while you scan.
.\tools\scan_markers.ps1 -Path 'C:\','F:\' `
    -Exclude 'WPS Cloud','WPSDrive','OneDrive','Dropbox','iCloudDrive'

# 2. prove the recovery path works on ONE file before touching anything else
.\tools\unbind_carrier.ps1 -Path 'C:\path\carrier.exe' -OutDir .\out
Get-AuthenticodeSignature .\out\*.recovered.exe     # Valid == origin restored

# 3. repair, with backups and automatic rollback
.\tools\repair_carriers.ps1 -CarrierCsv .\carriers.csv -PreferredOffset 0xB46EC

# 4. kill the loader and its persistence
.\tools\remediate_synaptics.ps1            # dry run
.\tools\remediate_synaptics.ps1 -Execute

# 5. make a resurrection visible instead of hiding it
schtasks /create /tn "SynapticsCanary" `
  /tr "pwsh -NoProfile -File <path>\tools\synaptics_canary.ps1" `
  /sc onlogon /rl highest /f
```

## Design notes worth stealing

- **Backups are hash-verified before a file is touched**, and every write is followed by a size + marker re-check with automatic rollback. A repair either fully succeeds or leaves the original byte-identical.
- **`-PreferredOffset` instead of a size threshold.** Hosts ranged from 9,728 bytes to 18 MB. Filtering by size discarded real hosts and, worse, let the RAT's own 15,360-byte helper module qualify as a "host".
- **Never `Get-Item` a Hidden+System file** on Windows if you want reliable results — use `[System.IO.FileInfo]`. See [`docs/binder-format.md`](docs/binder-format.md#environment-traps).
- **A canary beats a delete loop.** Deleting on every boot erases the evidence of re-infection; a detector tells you the moment your cleanup failed.

## 中文摘要

这是一个伪装成 Synaptics 触摸板驱动的土耳其 Delphi 远控木马（2016 年前后产物），带**文件绑定器**。在一台工作站上，它把自身绑定进了 **579 个可执行文件**，包括 Visual Studio、VMware、Steam 和腾讯系工具。

本仓库不含任何样本二进制。核心贡献是：

1. **绑定格式完整解析**：宿主以明文存放在 PE 资源节固定偏移 `0xB46EC`，**不需要解密**即可还原。
2. **还原可证明**：切出的宿主签名 Valid（微软 / Valve / 腾讯），说明与厂商出厂原件字节一致。
3. **可复用的处置工具链**：扫描 → 单文件验证 → 批量修复（带备份与自动回滚）→ 清除持久化 → 复活检测。

关键教训：**切图长度必须包含 Authenticode 证书表**（数据目录第 4 项，不是段），否则切出的文件全部变成"未签名"；**段偏移是相对镜像起点的**，边界检查漏了 `+$i` 会在畸形样本上越界。

## Disclaimer

Independent incident-response research. Indicators are published to help defenders identify and remediate this family. The tooling is designed to *restore* files, not to distribute or weaponize anything. Use at your own risk on systems you own or are authorised to administer.

## License

MIT — see [`LICENSE`](LICENSE).
