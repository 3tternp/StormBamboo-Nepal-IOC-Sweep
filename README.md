# StormBamboo Nepal Flood Phishing: IOC Sweep

Read-only PowerShell sweep for the **StormBamboo** spear-phishing campaign that used the **26 August 2026 Nepal-Tibet flood** as a lure and was sent from a **compromised Bagmati Provincial Government (Nepal) mailbox** (Volexity, 10 December 2026).

Companion to Vairav Technology Security advisory **VTS-SA-2026-1211-STORMBAMBOO**.

> The script changes nothing, sends no network traffic and needs no internet access. It is a check, not a cleaner. A clean result does not prove a computer is clean: SLIVER runs in memory.

## What it checks

**Host mode** (default; Windows, run as Administrator)

| Check | Indicator |
|---|---|
| Files in each user's Downloads, Desktop, Documents, Temp, AppData, plus ProgramData and Windows\Temp | Lure names (`Information on the deceased*`, `POWERFUL_EDDY*`, `個人簡歷-徐懿慶*`, common lure archive names) and Volexity SHA-256 hashes |
| VSHELL (fake Lantern VPN) | `C:\ProgramData\OWSLYLMRFL\...`, `lantern-installer.exe` + `DuiLib.dll`, `log_P.de` |
| DLL side-loading | `0.exe` next to `mpclient.dll`, `libcef.dll` or `DuiLib.dll` |
| Run keys (HKLM and every loaded user hive) | Value `MgsRegRoot` or any value pointing into `OWSLYLMRFL` |
| Scheduled tasks | `Check User Clip Server` (string from Volexity's HEADACHE YARA rule; Vairav assessment that it may be a task name) |
| DNS client cache, hosts file | StormBamboo domains and IPs |
| Live TCP connections | StormBamboo IPs, with owning process |

**Log mode** (`-LogPath`; Windows, Linux or macOS with PowerShell 7)

Searches exported mail-gateway, proxy, DNS and firewall logs (text, CSV or JSON; plain or `.gz`) for StormBamboo domains and subdomains, IP addresses, URL paths on compromised legitimate sites (raw and URL-decoded), SHA-256 hashes, `/?dsfds=`, `?_=21763`, `Chrome/1337.0.0.0`, `adjust_static_windows.js`, the lure names, and the subject text `Humanitarian Assistance Request`.

## Usage

```powershell
git clone https://github.com/3tternp/StormBamboo-Nepal-IOC-Sweep.git
cd StormBamboo-Nepal-IOC-Sweep

# Host sweep on a suspected computer (as Administrator)
powershell -ExecutionPolicy Bypass -File .\StormBamboo-Sweep.ps1 -OutDir C:\IR\stormbamboo

# Faster: names, registry, tasks, DNS and connections only (no hashing)
powershell -ExecutionPolicy Bypass -File .\StormBamboo-Sweep.ps1 -NoHash

# Search exported logs (any OS)
pwsh ./StormBamboo-Sweep.ps1 -LogPath ./export/maillog.csv ./export/proxy ./export/dns.log.1.gz -OutDir ./report

# Add your own hashes
pwsh ./StormBamboo-Sweep.ps1 -ScanRoot D:\Quarantine -ExtraSha256 <sha256> <sha256>
```

| Parameter | Meaning |
|---|---|
| `-LogPath` | Files or folders of exported logs (switches to log mode) |
| `-OutDir` | Write `findings.csv` and `summary.json` |
| `-ScanRoot` | Override the folders scanned in host mode (works on any OS; skips registry, task, DNS and connection checks) |
| `-MaxFileMB` | Skip hashing files larger than this (default 100) |
| `-NoHash` | Do not hash files |
| `-ExtraSha256` | Additional SHA-256 values to look for |

## Exit codes

| Code | Meaning |
|---|---|
| 0 | Nothing found |
| 2 | Low-confidence matches only (generic lure archive name, lure subject, hosts-file entry): review |
| 3 | Strong indicator found: treat as an incident, isolate the computer, contact your SOC |
| 4 | Error |

## Indicators

Indicators come from Volexity's public repository ([volexity/threat-intel, 2026-12-10 StormBamboo](https://github.com/volexity/threat-intel/tree/main/2026/2026-12-10%20StormBamboo), `iocs.csv`) and the Volexity blog text. Hosts of compromised legitimate organisations (Indian government sites, AIIMS Raipur, BSNL, it.dalailama.com) are matched only on the specific malicious paths, not the whole domain.

Volexity's YARA rules are licensed for internal use and are **not** included here. Download them from Volexity's repository and use them with your own YARA or mail-scanning tools.

## Tests

```powershell
pwsh ./tests/run-tests.ps1
```

14 offline tests with harmless fixtures (no malware). CI runs them on Windows PowerShell 5.1, PowerShell 7 on Windows, and PowerShell 7 on Linux.

## References

- Volexity: [StormBamboo Exploits a Disaster in Nepal for Targeted Spear Phishing](https://www.volexity.com/blog/2026/12/10/stormbamboo-exploits-a-disaster-in-nepal-for-targeted-spear-phishing/) (10 Dec 2026)
- Vairav Technology Security advisory VTS-SA-2026-1211-STORMBAMBOO

## License

MIT. See [LICENSE](LICENSE).
