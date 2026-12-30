# PowerShell Scripts

A collection of standalone Windows administration and cleanup scripts. Each is
self-contained — download the `.ps1` and run it in an elevated PowerShell window
unless noted otherwise.

Most target **Windows PowerShell 5.1** (the built-in shell) and also work in
PowerShell 7+.

## Running a script

Scripts that modify the system need an elevated (Administrator) PowerShell. If
script execution is blocked, bypass the policy for that one process:

```powershell
Set-ExecutionPolicy Bypass -Scope Process -Force
.\<script>.ps1
```

## Index

| Script | Purpose | Elevation | Notes |
|--------|---------|-----------|-------|
| `RemoveRemoteAccessAndRMM.ps1` | Incident-response sweep: finds/uninstalls/wipes ~70 catalogued RMM & remote-access tools (ConnectWise, AnyDesk, TeamViewer, Atera, Splashtop, RustDesk, ngrok/Cloudflare tunnels, VNC, …), hunts for a custom/unknown backdoor by heuristics, traces inbound network exposure (listeners, live sessions, RDP/WinRM/SSH, firewall, local admins), then combs the whole drive for leftovers of what it found. Opens a report in Notepad and prompts to send it to IT. | Admin | `-ScanOnly` (audit, no changes — run this first), `-Force` (unattended), `-RemoveSuspicious` (act on heuristic hits), `-LogDir`. Catalogue based on [LOLRMM](https://lolrmm.io). |
| `getridofmcafee.ps1` | Fully removes McAfee: runs official uninstallers, then force-removes leftover processes, services, drivers, tasks, AppX packages, folders and registry keys. | Admin | Supports `-Force` (unattended), `-DeepScan` (whole-drive sweep), `-SkipUninstallers`. Writes a transcript to `%TEMP%`. |
| `UninstallScreenConnect.ps1` | Total removal of ScreenConnect / ConnectWise Control: runs every registered uninstaller, kills processes, deletes services and scheduled tasks, wipes known folders and registry keys, then sweeps the whole system drive for anything named `*screenconnect*` or `*connectwise*control*`. No undo. | Admin | `-Force` for unattended (skips the confirmation and reboot prompts). Writes a transcript to `%TEMP%`. |
| `UninstallEdge.ps1` | Fully uninstalls the Microsoft Edge browser using its own `setup.exe`, temporarily flipping the EEA region policy so removal is allowed even on consumer Windows (then restoring it). Keeps WebView2 and never touches Windows Search / Start menu / Widgets, then blocks Edge from silently reinstalling. | Admin | `-RemoveWebView2` also removes the WebView2 runtime + Edge Update (can break Search/Start/Widgets — off by default). |
| `RemoveAllBrowsers.ps1` | Removes every web browser it can find (Chrome, Firefox, Brave, Opera/GX/Air, Vivaldi, Edge Beta/Dev/Canary, Yandex, Chromium/Thorium, LibreWolf, Waterfox, Floorp, Zen, Pale Moon, SeaMonkey, Tor, Mullvad, Avast/AVG/CCleaner browsers, Epic, Comodo, Iron, Maxthon, UC, Wavebox, Sidekick, Arc, DuckDuckGo) for every user account: silent uninstallers first, then Store packages, services, tasks, startup entries, folders, shortcuts and registry traces. Microsoft Edge goes through `UninstallEdge.ps1` (WebView2 stays); IE11 is switched off. Other programs with "browser" in the name are listed, never removed. The PC may be left with no browser at all. | Admin | `-ScanOnly` (list only — run this first), `-KeepUserData` (keep bookmarks/passwords/profiles), `-KeepEdge`, `-Force` (no prompt). Writes a transcript to `%TEMP%`. |
| `RemoveAllAdobe.ps1` | Removes every Adobe product (Acrobat, Reader, all Creative Cloud apps and their hidden components, the CC desktop app, Genuine Service, Refresh Manager, AIR/Flash, Store apps, …) for every user — detected generically, not from a fixed list. Runs each uninstaller silently in dependency order, then Adobe's own Creative Cloud Cleaner Tool (signature-checked), then force-removes services, tasks, Store packages, the Adobe PDF printer, firewall rules, orphaned Windows Installer records, folders, COM/shell/file-type registrations, startup entries, PATH entries, credentials, and finally sweeps every fixed drive and the whole registry for anything named after Adobe. Adobe-named files in personal folders are listed, not deleted. | Admin | `-ScanOnly` (list only — run this first), `-IncludePersonalFiles` (also delete Adobe-named files in Documents/Desktop/other drives), `-SkipCleanerTool`, `-SkipDeepScan` (skip the drive + full-registry sweep), `-Force`. Transcript and report in `%TEMP%` (`AppPurge-*`). |
| `RemoveMicrosoftOffice.ps1` | Removes Microsoft Office / Microsoft 365 Apps (and the Office-platform products that share its install — Visio, Project, Access, language/proofing packs) for every user. Runs each uninstaller silently (Click-to-Run via its own ARP command forced silent; MSI via `msiexec /qn`), then Microsoft's own Support and Recovery Assistant (SaRA, signature-checked) to scrub leftovers, then force-removes the Click-to-Run/Office Source Engine services, `\Microsoft\Office\` scheduled tasks, Office Store packages, OneNote printers, firewall rules, orphaned `…-0000000FF1CE` Windows Installer records, program folders, user data, and Office COM/shell/file-type registrations, before sweeping every drive for files in Office locations. Detected by Office-specific signals (Click-to-Run, the 0FF1CE product family, Office app/package names, `\Microsoft Office\`/`ClickToRun` paths) — **never** by the bare word "Microsoft", so Windows, Edge, OneDrive, the standalone Teams app, Visual C++ and .NET are left alone. Outlook `.pst`/`.ost` data files are not touched. | Admin | `-ScanOnly` (list only — run this first), `-IncludePersonalFiles`, `-SkipSaRA`, `-SkipDeepScan` (skip the drive + path-registry sweep), `-Force`. Transcript and report in `%TEMP%` (`OffPurge-*`). |
| `RemoveAllChrome.ps1` | Removes Google Chrome (Stable, Beta, Dev, Canary; setup.exe and MSI installs; web apps) for every user, with **all** of its data: profiles, saved passwords, history, caches. Runs Chrome's own uninstallers silently, then force-removes services, tasks, firewall rules, orphaned Windows Installer records, folders, shortcuts, policies, file types, default-browser choices and COM classes. Also clears the caches Chrome leaves outside its folders (Temp/SystemTemp unpack folders, relocated cache folders, prefetch, jump lists, crash dumps, DNS), then sweeps the registry and every fixed drive. Google Update goes too unless another Google program (Drive, Earth, Chrome Remote Desktop, ...) needs it. Edge, Brave and Electron apps are not touched. | Admin | `-ScanOnly` (list only — run this first), `-IncludePersonalFiles` (also delete Chrome installers/portable copies in Downloads, other drives, ...), `-SkipDeepScan`, `-Force`. Transcript and report in `%TEMP%` (`AppPurge-*`). |
| `Fix_iqvw64e.sys_error/` | Removes Dell SupportAssist / PC-Doctor leftovers that trigger HVCI / Code Integrity blocks (e.g. the `iqvw64e.sys` popup). | Admin | Logs to `C:\Logs`. Reboot afterwards. |
| `RemoveAdobeCredentials/Remove-Adobe-Creds.ps1` | Deletes only Credential Manager entries whose target contains "adobe". | User | `-WhatIf` previews. Writes before/after inventories. |
| `Orphaned MSI files cleanup.ps1` | Finds orphaned MSI/MSP packages in the Windows Installer cache, exports a CSV, and moves them to a backup folder. | Admin | Non-destructive — moves rather than deletes. |
| `ForceDeleteStuckDirectory.ps1` | Force-deletes a stubborn folder/file: releases whatever is holding it open (kills processes, stops services, and signs out a logged-in profile + unloads its hives if needed), then takeown/icacls and delete. Refuses drive roots and system folders; tells you to reboot and rerun if anything is still locked. | Admin | Edit the `$p` path inside the script first, then run it. |
| `LiveBitlockerDecryptionMonitor.ps1` | Live progress + ETA for a BitLocker **decryption** job. | User | `-DriveLetter C:` `-IntervalSeconds 10`. |
| `PingMonitor.ps1` | Continuous timestamped ping monitor with logging. | User | `-Target`, `-IntervalSeconds`, `-LogDir`. |
| `Find-IpByMac.ps1` | Finds a device's IP address when all you have is its MAC (the one on the label of a printer, camera or router). Ping-sweeps a /24 so every live host gets an ARP entry — even one whose firewall drops pings — then looks the MAC up in the neighbor cache, and repeats until it appears. The device must be on the same subnet/VLAN. | User | `.\Find-IpByMac.ps1 -Subnet 192.168.1 -TargetMac AA-BB-CC-11-22-33`. `-Subnet` also takes `192.168.1.0` or `192.168.1.0/24`; `-TargetMac` takes dashes, colons, dots or none. Runs until found — Ctrl+C to stop, or `-MaxAttempts`. Also `-DelaySeconds`, `-StartHost`/`-EndHost`, `-PingTimeoutMs`. Returns the IP(s), so `$ip = .\Find-IpByMac.ps1 …` works. |
| `Export all saved Wi-Fi's.ps1` | Exports saved Wi-Fi profiles (incl. cleartext passwords) to a CSV. | User | Output contains plaintext passwords — handle with care. |

## ⚠️ Safety

Several of these scripts **delete files, services, or software**. They include
guards against removing drive roots and core system folders, but you should
still read a script before running it and make sure you have backups. The
Wi-Fi export writes cleartext passwords to disk — delete the CSV when done.
