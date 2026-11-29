# Family profile

## Identity

| Property | Value |
|---|---|
| Type | Remote-access trojan + file binder |
| Language / runtime | Delphi (Borland), i386 PE, 8 sections |
| Network stack | Indy (`TIdTCPConnection`, `TIdSSLIOHandlerSocket`) with SOCKS support |
| Size | 775,680 bytes (loader body) |
| Signature | **None** (`NotSigned`) |
| Version resource | `Synaptics Pointing Device Driver`, `Synaptics`, `1.0.0.4` |
| Attributes | `Hidden` + `System` |
| Install path | `C:\ProgramData\Synaptics\Synaptics.exe` |
| Install dir ACL | `Authenticated Users: Modify`, `BUILTIN\Users: Write`, plus a null-writer SID — writable by anyone |

The version resource declares the same strings a genuine Synaptics touchpad driver
uses — `Synaptics Pointing Device Driver`, company `Synaptics`, version `1.0.0.4`.
The binary is unsigned, so those strings, not a certificate, are what it relies on
to look legitimate in Task Manager and Autoruns. Whether the resource block was
copied from an installed driver or written by hand is not determinable from the
sample.

## Persistence

```
HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run
  "Synaptics Pointing Device Driver" = C:\ProgramData\Synaptics\Synaptics.exe
```

Observed command line at startup:

```
"C:\ProgramData\Synaptics\Synaptics.exe" InjUpdate
```

`InjUpdate` is both the process mode and a configuration key. A `RegistryMon`
component watches the persistence key, so deleting the Run value **while the
process is alive** causes it to be rewritten within seconds. Order matters:
terminate first, then delete, then poll to prove it stayed gone.

## Update / C2 chain

Three artefacts, HTTP, no TLS on the first hop:

| Purpose | URL |
|---|---|
| Config | `http://xred.site50.net/syn/SUpdate.ini` |
| Payload bundle | `http://xred.site50.net/syn/Synaptics.rar` |
| SSL library loaded at runtime | `http://xred.site50.net/syn/SSLLibrary.dll` |

Each has **Dropbox and Google Drive mirrors**:

```
https://www.dropbox.com/s/n1w4p8gc6jzo0sg/SUpdate.ini?dl=1
https://docs.google.com/uc?id=0BxsMXGfPIZfSVlVsOGlEVGxuZVk&export=download
https://www.dropbox.com/s/zhp1b06imehwylq/Synaptics.rar?dl=1
https://docs.google.com/uc?id=0BxsMXGfPIZfSTmlVYkxhSDg5TzQ&export=download
https://www.dropbox.com/s/fzj752whr3ontsm/SSLLibrary.dll?dl=1
https://docs.google.com/uc?id=0BxsMXGfPIZfSTmlVYkxhSDg5TzQ&export=download
```

The `0BxsMXGfPIZfS…` Drive ID shape is the pre-2017 format, which dates the
build. Note the dead-letter detail `\SSLLibrary.ddl` alongside the correct
`.dll` — a typo preserved in the loader's path-building code.

**C2 addressing is dynamic, not hardcoded:**

```
http://freedns.afraid.org/api/?action=getdyndns&sha=a30fa98efc092684e8d1c5cff797bcc613562978
```

The operator can repoint the server without touching payloads, so there is no
static IP to block. During this incident the loader made **no TCP connections**:
`site50.net` is dead, the Drive IDs are stale, and `freedns` returns nothing
useful. The sample is effectively a cut-off zombie whose only live behaviour is
local replication.

## Exfiltration

```
smtp.gmail.com
xredline1@gmail.com ; xredline2@gmail.com ; xredline3@gmail.com
```

Keys `PASSWORD` and `SENDMAIL` feed an `Auto Mail Sender` component. Related
Turkish operator strings: `Auto Mail Sender -> Active`, `Mail Sended`,
`Mail Sending...`.

## Capabilities (from static strings and imports)

| Area | Evidence |
|---|---|
| Keylogging | `TKBLogger` / `KBLogger` |
| Screen capture | `GetScreenImage`, `<<<<<<<<<<  SYSTEM LOG  >>>>>>>>>>` |
| Clipboard | `GetClipboardData` |
| Process enumeration | `CreateToolhelp32Snapshot`, `Process32First/Next`, `Toolhelp32ReadProcessMemory` |
| Privilege escalation to debug | `OpenProcessToken`, `LookupPrivilegeValueA`, `AdjustTokenPrivileges` |
| Process manipulation | `OpenProcess`, `ResumeThread`, `SetWindowsHookExA`, `CreateProcessA`, `ShellExecuteExA` |
| Remote control | Indy TCP + SSL + SOCKS proxy |
| Multi-Drive / USB spread | `[autorun]`, `autorun.inf`, `GetLogicalDrives` |

## Configuration keys

Configuration lives in an INI-style file with these keys:

```
FIRSTINJ  AUTOUPDATE  AUTOUPDATETIME  AUTORUNINJ
EXEINJ    EXELINJ    EXEURL1  PORT  PASSWORD  SENDMAIL
```

`EXEINJ` / `EXELINJ` are the binder switches for executables and Excel
documents. `AUTORUNINJ` drives the removable-media spreader.

## Operator UI strings (Turkish)

```
Güncelleme Denetleniyor...      Checking for update
Güncelleme Bulunamadı           Update not found
Yeni Sürüm İndiriliyor...       Downloading new version
Auto Update -> Active / Deactive
TCP Client -> Aktif / Pasif
ControlCenter -> Aktif / Pasif
```

## Attribution posture

The Turkish operator UI, Delphi + Indy toolchain, dynamic-DNS C2 and
`xred*`/`site50.net` naming match the "Synaptics" click-fraud / backdoor family
publicly discussed in the 2016–2019 era. No attempt is made here to attribute it
to a specific group; the value for defenders is the mechanism, not the name.
