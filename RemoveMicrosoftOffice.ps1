#Requires -Version 5.1
#Requires -RunAsAdministrator

<#
.SYNOPSIS
    Removes Microsoft Office / Microsoft 365 Apps from a Windows PC, then hunts
    down and deletes whatever Office left behind: files, folders, registry keys,
    services, scheduled tasks, Store packages, COM registrations, file
    associations, printers, firewall rules and Windows Installer records.

.DESCRIPTION
    This is the Office counterpart of RemoveAllAdobe.ps1 and
    UninstallScreenConnect.ps1, built the same way - but with one deliberate
    difference. Office is made by Microsoft, who also make Windows, so this
    script does NOT go after anything merely named "Microsoft" (that would wreck
    the operating system). It targets Office SPECIFICALLY, by signals that
    nothing else uses:

      * The Click-to-Run platform  (OfficeClickToRun.exe, the ClickToRun
        service and its folders, "productstoremove=" uninstall commands).
      * The Office product-code family  - every MSI whose GUID ends in
        ...-0000000FF1CE ("OFFICE"). This also covers Office-platform products
        that share the install: Visio, Project, Access Runtime, language and
        proofing packs.
      * The Office apps and Store packages  (Microsoft 365 Apps, the Office
        app / Office Hub, the Teams Meeting Add-in for Office, OneNote, the
        OneNote virtual printer, Office push-notification/actions helpers, ...).
      * Files, folders and registry keys under the Office locations
        (\Microsoft Office\, \Microsoft Shared\ClickToRun\, \Microsoft\Office\,
        \Microsoft\ClickToRun\, OfficeSoftwareProtectionPlatform, ...).

    Other Microsoft software - Windows itself, Edge, OneDrive, the standalone
    Teams app, Visual C++ redistributables, .NET - is left completely alone.

    In this order:

      1. Closes running Office apps (by name and by file path).
      2. Runs every Office uninstaller silently: Click-to-Run via its own ARP
         command (forced silent), MSI products via msiexec /qn.
      3. Runs Microsoft's own Support and Recovery Assistant (SaRA) with the
         Office uninstall scenario - downloaded from Microsoft, signature-
         checked - to scrub whatever survived. (Adobe's script does the same
         with Adobe's Cleaner Tool.)
      4. Force-removes what is left: processes, the Click-to-Run / Office Source
         Engine services, scheduled tasks under \Microsoft\Office\, Store
         packages (all users + provisioned), OneNote printers, firewall rules.
      5. Force-unregisters Office products Windows Installer still lists
         (GUID ...-0000000FF1CE), including their cached .msi/.msp files.
      6. Deletes Office program folders and every user's Office data, for every
         account on the PC (signed-out accounts too), plus the SYSTEM profile.
      7. Registry: the Microsoft\Office and OfficeSoftwareProtectionPlatform
         keys in HKLM and every user hive, leftover uninstall entries, Office
         App Paths and startup values, Office COM classes / ProgIDs / shell
         handlers / file associations, and SharedDLLs / Installer\Folders
         entries that point into Office paths.
      8. Deletes Office entries from Credential Manager (the account running this).
      9. Sweeps EVERY fixed drive for files and folders in Office locations.

    Matches inside program, system and AppData locations are deleted. Matches
    inside personal folders are only listed in the report unless
    -IncludePersonalFiles is given. Outlook data files (.pst / .ost) are never
    touched - your mail archives are left where they are.

    Locked files are queued for deletion at the next reboot. A transcript and a
    report are written to %TEMP% (the paths are printed at the end).

.PARAMETER ScanOnly
    Find and list everything that would be removed. Changes nothing.
    Run this first.

.PARAMETER IncludePersonalFiles
    Also delete Office-named files and folders found in personal locations
    (Documents, Desktop, other drives, ...). Off by default.

.PARAMETER SkipSaRA
    Don't download and run Microsoft's Support and Recovery Assistant.

.PARAMETER SkipDeepScan
    Skip the slow parts: the whole-drive file sweep and the path-based registry
    sweep. The known locations are still cleaned.

.PARAMETER Force
    No confirmation and no reboot prompt (for unattended use).

.EXAMPLE
    .\RemoveMicrosoftOffice.ps1 -ScanOnly
    See everything it found, change nothing.

.EXAMPLE
    .\RemoveMicrosoftOffice.ps1
    Remove all of Office, after typing YES.

.EXAMPLE
    .\RemoveMicrosoftOffice.ps1 -Force
    Remove all of Office with no prompts (for deployment).
#>

[CmdletBinding()]
param(
    [switch]$ScanOnly,
    [switch]$IncludePersonalFiles,
    [switch]$SkipSaRA,
    [switch]$SkipDeepScan,
    [switch]$Force
)

$ErrorActionPreference = 'Continue'
$ProgressPreference    = 'SilentlyContinue'

if ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess) {
    Write-Host 'Run this from 64-bit PowerShell (not "Windows PowerShell (x86)").' -ForegroundColor Red
    exit 1
}
if ($PSVersionTable.PSEdition -eq 'Core') {
    try { Import-Module Appx -UseWindowsPowerShell -WarningAction SilentlyContinue -ErrorAction Stop } catch { }
}

# ------------------------------------------------------------------ setup ----
# File names deliberately do not contain an Office path fragment, so the sweep
# never eats them.

$Stamp      = '{0:yyyyMMdd-HHmmss}' -f (Get-Date)
$LogFile    = Join-Path $env:TEMP "OffPurge-$Stamp.log"
$ReportFile = Join-Path $env:TEMP "OffPurge-$Stamp-report.txt"
try { Start-Transcript -Path $LogFile -Force | Out-Null } catch { }

function Write-Step  { param([string]$Text) Write-Host "`n=== $Text ===" -ForegroundColor Cyan }
function Write-Ok    { param([string]$Text) Write-Host "  [+] $Text" -ForegroundColor Green; $script:Removed++ }
function Write-Bad   { param([string]$Text) Write-Host "  [!] $Text" -ForegroundColor Yellow }
function Write-Info  { param([string]$Text) Write-Host "  [-] $Text" }
function Write-Would { param([string]$Text) Write-Host "  [?] would $Text" -ForegroundColor DarkYellow; $script:Would++ }

$script:Removed      = 0
$script:Would        = 0
$script:RebootNeeded = $false
$script:Resistant    = New-Object System.Collections.Generic.List[string]
$script:Review       = New-Object System.Collections.Generic.List[string]
$script:WinSkipped   = New-Object System.Collections.Generic.List[string]
$script:TriedMsi     = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
$script:RemovedClsids  = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
$script:RemovedProgIds = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
$script:RemovedAppIds  = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)

# MoveFileEx queues locked files for deletion at next reboot.
if (-not ('Win32.PendingDelete' -as [type])) {
    Add-Type -Namespace Win32 -Name PendingDelete -MemberDefinition @'
[DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
public static extern bool MoveFileEx(string lpExistingFileName, string lpNewFileName, int dwFlags);
'@
}

# ---------------------------------------------------------------- matchers ----
# Office is identified by distinctive signals, NEVER by the bare word
# "Microsoft" (which belongs to half of Windows).

# Uninstall display names that are Office's. Visio / Project / Access are the
# Office-platform products that share the Click-to-Run / 0FF1CE install.
$OfficeNameRx = '(?i)(Microsoft\s*365(\s|-|$)|Microsoft\s*Office|\bOffice\s*(1[0-9]|12|11|64-bit|32-bit|Click-?to-?Run|Shared|Professional|Home|Standard|Language|Proofing|Single)|Click-?to-?Run|Teams Meeting Add-?in for Microsoft Office|Microsoft Visio|Microsoft Project|Microsoft Access|Microsoft OneNote|Skype for Business|Microsoft Lync|Microsoft InfoPath|Microsoft SharePoint (Workspace|Designer))'

# MSI product/upgrade codes that are Office's: the suffix 0000000FF1CE
# ("OFFICE") is reserved for Office and nothing else.
$OfficeGuidRx = '(?i)-0000000FF1CE\}?\s*$'

# Click-to-Run uninstall commands.
$C2RRx = '(?i)OfficeClickToRun\.exe'

# A file-system / registry path that lives in an Office location. Requires a
# Microsoft-Office context, so LibreOffice, OpenOffice, "Office Depot" and a
# user's own "\Documents\Office" folder are all safe.
$OfficePathRx = '(?i)\\(Microsoft Office|Microsoft Shared\\(ClickToRun|OFFICE1[0-9]|Office1[0-9]|OFFICE12|OFFICE11)|Microsoft\\(ClickToRun|Office|OfficeSoftwareProtectionPlatform)|ClickToRun|OfficeSoftwareProtectionPlatform)(\\|$)'

# Executable leaf names that are Office's.
$OfficeExeRx = '(?i)^(winword|excel|powerpnt|msaccess|outlook|mspub|onenote|onenotem|onenoteim|visio|winproj|ois|graph|msoia|msouc|msoev|officeclicktorun|officec2rclient|officec2rclienthandler|appvlp|appvlp64|sdxhelper|clview|integratedoffice|integrator|firstrun2|msosync|groove|lync|lyncutil|uccapi|msqry32|dbmgr)\.exe$'

# Running-process names that are Office's (path check catches the rest).
$OfficeProcRx = '(?i)^(winword|excel|powerpnt|msaccess|outlook|mspub|onenote|onenotem|onenoteim|visio|winproj|ois|graph|msoia|msouc|officeclicktorun|officec2rclient|appvlp|sdxhelper|clview|integratedoffice|msosync|groove|lync|ucmapi)$'

# Service names that are Office's.
$OfficeSvcRx = '(?i)^(ClickToRunSvc|ose|ose64|OfficeSvc|OfficeClickToRun|C2RSvc)$'

# ProgIDs that are Office's by name.
$OfficeProgIdRx = '(?i)^(Word\.|Excel\.|PowerPoint\.|Outlook\.|Outlook$|Access\.|MSProject\.|Visio\.|VisioViewer\.|Publisher\.|OneNote\.|InfoPath\.|SharePoint\.|Groove\.|Lync\.|Office\.|OfficeTheme$|oet\.|odopen|ms-(word|excel|powerpoint|visio|access|project|infopath|officeapp|spd))'

# Registry key names (handler names) that are Office's wherever they appear.
$OfficeKeyRx = '(?i)^(Word\.|Excel\.|PowerPoint\.|Outlook\.|Access\.|MSProject|Visio\.|Publisher\.|OneNote\.|InfoPath|Office\.|OfficeTheme|ClickToRun|OfficeClickToRun|OfficeSoftwareProtectionPlatform)'

# Printers Office installs (OneNote; the OneNote Virtual Printer).
$OfficePrinterRx = '(?i)(OneNote|Send To OneNote|Microsoft Office Document Imag)'

# Drive-sweep leaf names (folders/files whose NAME alone marks them Office's).
$SweepLeafRx = '(?i)^(Microsoft Office( 1[0-9])?$|OFFICE1[0-9]$|Office1[0-9]$|OFFICE12$|OFFICE11$|ClickToRun$|OfficeClickToRun|OfficeSoftwareProtectionPlatform|Microsoft\.Office\.|Microsoft\.MicrosoftOfficeHub|Microsoft\.OfficePushNotification)'

function Test-OfficePath {
    param([string]$Text)
    if (-not $Text) { return $false }
    return ($Text -match $OfficePathRx)
}

# ------------------------------------------------------------ safety net ----

$CommonX86 = ${env:CommonProgramFiles(x86)}; if (-not $CommonX86) { $CommonX86 = $env:CommonProgramFiles }

$ProtectedPaths = @(
    $env:SystemDrive, $env:windir, $env:ProgramFiles, ${env:ProgramFiles(x86)}, $env:ProgramW6432,
    $env:CommonProgramFiles, ${env:CommonProgramFiles(x86)}, $env:CommonProgramW6432, $env:ProgramData,
    (Join-Path $env:SystemDrive 'Users'), $env:PUBLIC,
    (Join-Path $env:CommonProgramFiles 'Microsoft Shared'), (Join-Path $CommonX86 'Microsoft Shared')
) | Where-Object { $_ } | ForEach-Object { $_.TrimEnd('\') }
$script:ProfileDirs = @()

$w = [regex]::Escape($env:windir)
$WinAllowedRx = @(
    "^$w\\(Temp|Prefetch|Downloaded Program Files|Installer)\\.+",
    "^$w\\(System32|SysWOW64)\\config\\systemprofile\\AppData\\.+",
    "^$w\\ServiceProfiles\\[^\\]+\\AppData\\.+"
)
function Test-WindowsAllowed {
    param([string]$Path)
    foreach ($rx in $WinAllowedRx) { if ($Path -match $rx) { return $true } }
    return $false
}

# True for anything this script must never delete: drive roots, system
# folders, profiles, AppData roots, personal-folder roots, the shared Common
# Files root, and anything in the Windows folder except Office's own spots.
function Test-Protected {
    param([string]$Path)
    if (-not $Path) { return $true }
    $p = $Path.Trim().Trim('"').TrimEnd('\')
    if (-not [IO.Path]::IsPathRooted($p)) { return $true }
    if ($p -match '^[A-Za-z]:$' -or $p -match '^\\\\[^\\]+\\[^\\]+$') { return $true }
    if ($ProtectedPaths -contains $p) { return $true }
    if ($script:ProfileDirs -contains $p) { return $true }
    if ($p -match '(?i)^[a-z]:\\(Program Files( \(x86\))?|ProgramData|Users|Windows)(\\Common Files)?$') { return $true }
    if ($p -match '(?i)\\Common Files\\Microsoft Shared$') { return $true }
    if ($p -match '(?i)\\AppData(\\(Local|Roaming|LocalLow)(\\Temp|\\Packages|\\Programs|\\Microsoft)?)?$') { return $true }
    if ($p -match '(?i)\\(Desktop|Documents|Downloads|Pictures|Videos|Music|OneDrive[^\\]*|Start Menu|Programs|Startup)$') { return $true }
    if ($p.StartsWith($env:windir + '\', [StringComparison]::OrdinalIgnoreCase) -and -not (Test-WindowsAllowed $p)) { return $true }
    return $false
}

# ------------------------------------------------------- user profiles ----
# Every real profile, with its registry hives mounted under HKU. Signed-out
# accounts are loaded for the run and unloaded at the end.

$script:LoadedHives = New-Object System.Collections.Generic.List[string]

function Mount-Hive {
    param([string]$Name, [string]$File)
    if (Test-Path -LiteralPath "Registry::HKEY_USERS\$Name") { return $true }
    if (-not (Test-Path -LiteralPath $File)) { return $false }
    & reg.exe load "HKU\$Name" "$File" 2>&1 | Out-Null
    if ($LASTEXITCODE -eq 0) { $script:LoadedHives.Add($Name); return $true }
    return $false
}

function Get-UserProfiles {
    $out = @()
    $list = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList'
    foreach ($k in @(Get-ChildItem -LiteralPath $list -ErrorAction SilentlyContinue)) {
        $sid = $k.PSChildName
        if ($sid -notmatch '^S-1-5-21-[\d-]+$') { continue }
        $dir = (Get-ItemProperty -LiteralPath $k.PSPath -ErrorAction SilentlyContinue).ProfileImagePath
        if (-not $dir -or -not (Test-Path -LiteralPath $dir)) { continue }
        $dir = $dir.TrimEnd('\')
        $hasHive = Mount-Hive -Name $sid -File (Join-Path $dir 'NTUSER.DAT')
        $hasCls  = Mount-Hive -Name "${sid}_Classes" -File (Join-Path $dir 'AppData\Local\Microsoft\Windows\UsrClass.dat')
        $out += [pscustomobject]@{
            Sid = $sid; Dir = $dir; HasHive = $hasHive; HasClasses = $hasCls
            Local = Join-Path $dir 'AppData\Local'; Roaming = Join-Path $dir 'AppData\Roaming'; LocalLow = Join-Path $dir 'AppData\LocalLow'
        }
    }
    return $out
}

function Dismount-Hives {
    if (-not $script:LoadedHives.Count) { return }
    [GC]::Collect(); [GC]::WaitForPendingFinalizers()
    Start-Sleep -Milliseconds 500
    foreach ($h in $script:LoadedHives) { & reg.exe unload "HKU\$h" 2>&1 | Out-Null }
    $script:LoadedHives.Clear()
}

# ---------------------------------------------------- registry plumbing ----
# Paths are "HKEY_LOCAL_MACHINE\..." or "HKEY_USERS\...". Raw .NET access, so
# key names with '/' or '*' work and the walk is fast enough for whole hives.

$script:HKLM = [Microsoft.Win32.RegistryKey]::OpenBaseKey('LocalMachine', 'Registry64')
$script:HKU  = [Microsoft.Win32.RegistryKey]::OpenBaseKey('Users', 'Registry64')

function Open-RegKey {
    param([string]$Path, [bool]$Writable = $false)
    $i = $Path.IndexOf('\')
    if ($i -lt 0) { return $null }
    $hive = $Path.Substring(0, $i); $sub = $Path.Substring($i + 1)
    $base = $null
    if ($hive -eq 'HKEY_LOCAL_MACHINE') { $base = $script:HKLM } elseif ($hive -eq 'HKEY_USERS') { $base = $script:HKU }
    if (-not $base) { return $null }
    try { return $base.OpenSubKey($sub, $Writable) } catch { return $null }
}

function Test-RegKey {
    param([string]$Path)
    $k = Open-RegKey $Path
    if ($k) { $k.Close(); return $true }
    return $false
}

function Get-RegValue {
    param([string]$Path, [string]$Name)
    $k = Open-RegKey $Path
    if (-not $k) { return $null }
    try { return $k.GetValue($Name, $null, 'DoNotExpandEnvironmentNames') } catch { return $null } finally { $k.Close() }
}

function Get-SubValue {
    # Default (or named) value of a subkey of an already-open key.
    param($Key, [string]$Sub, [string]$Name = '')
    try {
        $s = $Key.OpenSubKey($Sub)
        if (-not $s) { return $null }
        try { return [string]$s.GetValue($Name, $null, 'DoNotExpandEnvironmentNames') } finally { $s.Close() }
    } catch { return $null }
}

function ConvertTo-RegNative {
    param([string]$Path)
    return ($Path -replace '^HKEY_LOCAL_MACHINE', 'HKLM' -replace '^HKEY_USERS', 'HKU')
}

function Remove-RegKey {
    param([string]$Path)
    if (-not (Test-RegKey $Path)) { return }
    if ($ScanOnly) { Write-Would "delete key $Path"; return }
    $cut = $Path.LastIndexOf('\')
    $parent = Open-RegKey $Path.Substring(0, $cut) $true
    if ($parent) {
        try { $parent.DeleteSubKeyTree($Path.Substring($cut + 1), $false) } catch { } finally { $parent.Close() }
    }
    if (Test-RegKey $Path) { & reg.exe delete (ConvertTo-RegNative $Path) /f 2>&1 | Out-Null }
    if (Test-RegKey $Path) { $script:Resistant.Add("registry key: $Path"); Write-Bad "Could not delete $Path" }
    else { Write-Ok "Deleted key $Path" }
}

function Remove-RegValue {
    param([string]$Path, [string]$Name)
    $label = $Name; if (-not $label) { $label = '(default)' }
    if ($ScanOnly) { Write-Would "delete value '$label' in $Path"; return }
    $k = Open-RegKey $Path $true
    if (-not $k) { $script:Resistant.Add("registry value: $Path -> $label"); Write-Bad "Could not open $Path"; return }
    try { $k.DeleteValue($Name, $false); Write-Ok "Deleted value '$label' in $Path" }
    catch { $script:Resistant.Add("registry value: $Path -> $label"); Write-Bad "Could not delete '$label' in ${Path}: $($_.Exception.Message)" }
    finally { $k.Close() }
}

# Software roots: both registry views of HKLM, every loaded user hive, and
# the service accounts.
function Get-SoftwareRoots {
    param($Profiles, [switch]$NoWow)
    $roots = @('HKEY_LOCAL_MACHINE\SOFTWARE')
    if (-not $NoWow) { $roots += 'HKEY_LOCAL_MACHINE\SOFTWARE\WOW6432Node' }
    foreach ($p in @($Profiles)) { if ($p.HasHive) { $roots += "HKEY_USERS\$($p.Sid)\Software" } }
    foreach ($s in 'S-1-5-18', 'S-1-5-19', 'S-1-5-20', '.DEFAULT') {
        if (Test-RegKey "HKEY_USERS\$s\Software") { $roots += "HKEY_USERS\$s\Software" }
    }
    return $roots
}

# ------------------------------------------------------- file removal ----

function Test-IsReparsePoint {
    param([string]$Path)
    try { return (([IO.File]::GetAttributes($Path) -band [IO.FileAttributes]::ReparsePoint) -ne 0) } catch { return $false }
}

function Remove-LinkOnly {
    # Delete a junction/symlink WITHOUT following it into its target.
    param([string]$Path)
    if (Test-Path -LiteralPath $Path -PathType Container) {
        cmd.exe /d /c "rd /q `"$Path`"" 2>&1 | Out-Null
        if (Test-Path -LiteralPath $Path) { try { [IO.Directory]::Delete($Path, $false) } catch { } }
    } else {
        try { [IO.File]::Delete($Path) } catch { }
    }
}

function Remove-NestedReparsePoints {
    # Unlink every junction/symlink inside a tree as a link, so the recursive
    # delete below can never walk through one into unrelated data.
    param([string]$Dir)
    foreach ($child in @(Get-ChildItem -LiteralPath $Dir -Force -ErrorAction SilentlyContinue)) {
        if (Test-IsReparsePoint $child.FullName) { Remove-LinkOnly $child.FullName }
        elseif ($child.PSIsContainer) { Remove-NestedReparsePoints -Dir $child.FullName }
    }
}

function Remove-ItemForcefully {
    param([string]$Path)
    if (-not $Path -or -not (Test-Path -LiteralPath $Path)) { return }
    $item = Get-Item -LiteralPath $Path -Force -ErrorAction SilentlyContinue
    if (-not $item) { return }
    $full = $item.FullName.TrimEnd('\')
    if (Test-Protected $full) { Write-Bad "Refusing to delete protected path: $full"; return }
    if ($ScanOnly) { Write-Would "delete $full"; return }

    if (Test-IsReparsePoint $full) {
        Remove-LinkOnly $full
        if (Test-Path -LiteralPath $full) { $script:Resistant.Add($full); Write-Bad "Could not remove link: $full" }
        else { Write-Ok "Removed link (target untouched): $full" }
        return
    }
    $isDir = Test-Path -LiteralPath $full -PathType Container
    if ($isDir) { Remove-NestedReparsePoints -Dir $full }

    # 1) plain delete
    Remove-Item -LiteralPath $full -Recurse -Force -ErrorAction SilentlyContinue
    if (-not (Test-Path -LiteralPath $full)) { Write-Ok "Deleted $full"; return }

    # 2) take ownership (Administrators + SYSTEM by SID, works on any language)
    if ($isDir) {
        takeown.exe /F "$full" /R /A /D Y 2>&1 | Out-Null
        icacls.exe "$full" /grant '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-18:(OI)(CI)F' /T /C /Q 2>&1 | Out-Null
    } else {
        takeown.exe /F "$full" /A 2>&1 | Out-Null
        icacls.exe "$full" /grant '*S-1-5-32-544:F' '*S-1-5-18:F' /C /Q 2>&1 | Out-Null
    }
    Remove-Item -LiteralPath $full -Recurse -Force -ErrorAction SilentlyContinue
    if (-not (Test-Path -LiteralPath $full)) { Write-Ok "Deleted (after taking ownership) $full"; return }

    # 3) queue for deletion at reboot
    if ($isDir) {
        foreach ($f in @(Get-ChildItem -LiteralPath $full -Recurse -Force -File -ErrorAction SilentlyContinue)) {
            [Win32.PendingDelete]::MoveFileEx($f.FullName, $null, 4) | Out-Null
        }
    }
    [Win32.PendingDelete]::MoveFileEx($full, $null, 4) | Out-Null
    $script:RebootNeeded = $true
    $script:Resistant.Add("$full (queued for deletion at reboot)")
    Write-Bad "Locked - queued for deletion at reboot: $full"
}

# ------------------------------------------------------- process helpers ----

function Start-AndWait {
    param([string]$Exe, [string]$Arguments, [string]$Style = 'Hidden', [int]$TimeoutSec = 600)
    Write-Info "Running: `"$Exe`" $Arguments"
    try {
        $sp = @{ FilePath = $Exe; PassThru = $true; WindowStyle = $Style; ErrorAction = 'Stop' }
        if ($Arguments) { $sp.ArgumentList = $Arguments }
        $proc = Start-Process @sp
        $null = $proc.Handle   # keeps ExitCode readable after the wait
    } catch {
        Write-Bad "Could not start it: $($_.Exception.Message)"
        return $null
    }
    if (-not $proc.WaitForExit($TimeoutSec * 1000)) {
        & taskkill.exe /PID $proc.Id /T /F 2>&1 | Out-Null
        Write-Bad "Gave up after $([int]($TimeoutSec / 60)) min; the forced cleanup will finish the job."
        return $null
    }
    return $proc.ExitCode
}

function Split-Command {
    # "C:\x\setup.exe" --a --b  ->  exe, arguments (unquoted paths with spaces too)
    param([string]$Cmd)
    $c = $Cmd.Trim()
    if ($c.StartsWith('"')) {
        $end = $c.IndexOf('"', 1)
        if ($end -gt 0) { return @($c.Substring(1, $end - 1), $c.Substring($end + 1).Trim()) }
    }
    $m = [regex]::Match($c, '^(.+?\.exe)\s*(.*)$', 'IgnoreCase')
    if ($m.Success) { return @($m.Groups[1].Value, $m.Groups[2].Value) }
    return @($c, '')
}

function Get-OfficeProcesses {
    param([switch]$ExceptServices)
    $svcPids = @{}
    if ($ExceptServices) {
        foreach ($s in @(Get-CimInstance Win32_Service -ErrorAction SilentlyContinue)) { if ($s.ProcessId) { $svcPids[[int]$s.ProcessId] = $true } }
    }
    foreach ($p in @(Get-CimInstance Win32_Process -ErrorAction SilentlyContinue)) {
        if ($p.ProcessId -eq $PID -or $p.ProcessId -le 4 -or $svcPids.ContainsKey([int]$p.ProcessId)) { continue }
        $path = [string]$p.ExecutablePath
        $hit = (($p.Name -replace '(?i)\.exe$', '') -match $OfficeProcRx) -or (Test-OfficePath $path)
        if ($hit) { $p }
    }
}

function Stop-OfficeProcesses {
    param([switch]$ExceptServices)
    $procs = @(Get-OfficeProcesses -ExceptServices:$ExceptServices)
    if (-not $procs.Count) { Write-Info 'none running'; return }
    foreach ($p in $procs) {
        if ($ScanOnly) { Write-Would "close $($p.Name) (PID $($p.ProcessId))"; continue }
        try { Stop-Process -Id $p.ProcessId -Force -ErrorAction Stop; Write-Ok "Closed $($p.Name) (PID $($p.ProcessId))" }
        catch { Write-Bad "Could not close $($p.Name): $($_.Exception.Message)" }
    }
    if (-not $ScanOnly) { Start-Sleep -Seconds 1 }
}

# ------------------------------------------------------ uninstall entries ----

function Test-OfficeEntry {
    param([string]$Name, [string]$Publisher, [string]$Uninstall, [string]$Quiet, [string]$KeyName)
    if (("$Name" -match $OfficeNameRx)) { return $true }
    if ($KeyName -match $OfficeGuidRx) { return $true }
    if (("$Uninstall $Quiet $KeyName") -match $OfficeGuidRx) { return $true }
    if (("$Uninstall $Quiet") -match $C2RRx) { return $true }
    return $false
}

function Get-OfficeUninstallEntries {
    param($Profiles)
    $roots = @('HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall',
               'HKEY_LOCAL_MACHINE\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall')
    foreach ($p in @($Profiles)) { if ($p.HasHive) { $roots += "HKEY_USERS\$($p.Sid)\Software\Microsoft\Windows\CurrentVersion\Uninstall" } }
    foreach ($root in $roots) {
        $rk = Open-RegKey $root
        if (-not $rk) { continue }
        foreach ($name in @($rk.GetSubKeyNames())) {
            $k = $null
            try { $k = $rk.OpenSubKey($name) } catch { }
            if (-not $k) { continue }
            $dn  = [string]$k.GetValue('DisplayName')
            $pub = [string]$k.GetValue('Publisher')
            $us  = [string]$k.GetValue('UninstallString')
            $qs  = [string]$k.GetValue('QuietUninstallString')
            $sys = [string]$k.GetValue('SystemComponent')
            $k.Close()
            if (-not $dn -and -not $us) { continue }
            if (Test-OfficeEntry -Name $dn -Publisher $pub -Uninstall $us -Quiet $qs -KeyName $name) {
                $label = $dn; if (-not $label) { $label = $name }
                [pscustomobject]@{ Name = $label; Publisher = $pub; Key = "$root\$name"; KeyName = $name; Uninstall = $us; Quiet = $qs }
            }
        }
        $rk.Close()
    }
}

# Apps before the plumbing; the Click-to-Run package itself goes last so its
# platform is there to run the per-product removals.
function Get-UninstallRank {
    param($Entry)
    $t = "$($Entry.Name) $($Entry.Uninstall) $($Entry.Quiet)"
    if ($t -match '(?i)Teams Meeting Add') { return 1 }        # add-ins first
    if ($t -match '(?i)Extensibility|Licensing|Localization|Proofing|MUI|Language') { return 2 }
    if ($t -match $C2RRx) { return 4 }                         # the C2R product last
    return 3
}

function Get-MsiGuid {
    param([string]$Text)
    return [regex]::Match($Text, '\{[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\}').Value
}

function Invoke-MsiUninstall {
    param([string]$Guid)
    [void]$script:TriedMsi.Add($Guid)
    $code = Start-AndWait -Exe "$env:windir\System32\msiexec.exe" -Arguments "/x $Guid /qn /norestart REBOOT=ReallySuppress" -TimeoutSec 900
    if ($code -eq 1618) {   # another installation is running: wait and retry once
        Write-Info 'Windows Installer is busy; retrying in 30 seconds.'
        Start-Sleep -Seconds 30
        $code = Start-AndWait -Exe "$env:windir\System32\msiexec.exe" -Arguments "/x $Guid /qn /norestart REBOOT=ReallySuppress" -TimeoutSec 900
    }
    if ($code -in 3010, 1641) { $script:RebootNeeded = $true }
    return $code
}

function Invoke-OfficeUninstaller {
    param($Entry)
    $cmd = $Entry.Quiet
    if (-not $cmd) { $cmd = $Entry.Uninstall }
    $guid = Get-MsiGuid "$cmd $($Entry.KeyName)"

    # Click-to-Run: run its own ARP command, forced silent, and let the
    # ClickToRun service finish in the background.
    if ($cmd -match $C2RRx) {
        $parts = Split-Command $cmd
        $exe = $parts[0]; $argLine = [string]$parts[1]
        if ($argLine -notmatch '(?i)(^|\s)DisplayLevel=')     { $argLine += ' DisplayLevel=False' }
        if ($argLine -notmatch '(?i)(^|\s)forceappshutdown=') { $argLine += ' forceappshutdown=True' }
        if ([IO.Path]::IsPathRooted($exe) -and -not (Test-Path -LiteralPath $exe)) {
            Write-Info 'Click-to-Run engine already gone; cleaning up directly.'; return
        }
        $code = Start-AndWait -Exe $exe -Arguments $argLine.Trim() -Style 'Hidden' -TimeoutSec 1800
        # The front-end can return before the service finishes; wait for the key.
        for ($i = 0; $i -lt 180 -and (Test-RegKey $Entry.Key); $i++) { Start-Sleep -Seconds 10 }
        if (-not (Test-RegKey $Entry.Key)) { Write-Ok "Uninstalled $($Entry.Name)" }
        elseif ($null -ne $code) { Write-Bad "$($Entry.Name) still registered (exit $code); SaRA / forced cleanup will handle it." }
        return
    }

    # MSI products (Teams add-in, Click-to-Run licensing/extensibility, ...)
    if ($guid -and ($cmd -match '(?i)msiexec' -or $Entry.KeyName -ieq $guid -or -not $cmd)) {
        $code = Invoke-MsiUninstall -Guid $guid
        if ($code -in 0, 1605, 1614, 3010, 1641) { Write-Ok "Uninstalled $($Entry.Name)" }
        elseif ($null -ne $code) { Write-Bad "msiexec returned $code for $($Entry.Name); SaRA / forced cleanup will handle it." }
        return
    }
    if (-not $cmd) { Write-Info "No uninstaller registered for $($Entry.Name); cleaning up directly."; return }

    # Some other registered uninstaller.
    $parts = Split-Command $cmd
    $exe = $parts[0]; $argLine = [string]$parts[1]; $style = 'Hidden'
    if (-not $Entry.Quiet) {
        $leaf = [IO.Path]::GetFileName($exe).ToLowerInvariant()
        if ($leaf -match '^unins\d*\.exe$') { $argLine += ' /VERYSILENT /SUPPRESSMSGBOXES /NORESTART' }
        elseif ($leaf -match '^(uninst|uninstall)') { if ($argLine -notmatch '(^|\s)/S(\s|$)') { $argLine += ' /S' } }
        else { $style = 'Normal' }
    }
    if ([IO.Path]::IsPathRooted($exe) -and -not (Test-Path -LiteralPath $exe)) {
        Write-Info 'Its uninstaller is already gone; cleaning up directly.'; return
    }
    $code = Start-AndWait -Exe $exe -Arguments $argLine.Trim() -Style $style -TimeoutSec 900
    for ($i = 0; $i -lt 30 -and (Test-RegKey $Entry.Key); $i++) { Start-Sleep -Seconds 1 }
    if (-not (Test-RegKey $Entry.Key)) { Write-Ok "Uninstalled $($Entry.Name)" }
    elseif ($null -ne $code) { Write-Bad "$($Entry.Name) is still registered (exit $code); SaRA / forced cleanup will handle it." }
}

# ----------------------------- Microsoft Support and Recovery Assistant ----
# Microsoft's own "completely uninstall Office" tool (the modern OffScrub).

function Invoke-SaRA {
    $url = 'https://aka.ms/SaRA_CommandLineVersionFiles'
    if ($ScanOnly) { Write-Would "download Microsoft SaRA and run 'SaRAcmd.exe -S OfficeScrubScenario -AcceptEula -OfficeVersion All'"; return }
    $dir = Join-Path $env:TEMP ('OffPurge-sara-' + [guid]::NewGuid().ToString('N').Substring(0, 8))
    New-Item -ItemType Directory -Path $dir -Force | Out-Null
    $zip = Join-Path $dir 'SaRAcmd.zip'
    try {
        [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
        Invoke-WebRequest -Uri $url -OutFile $zip -UseBasicParsing -TimeoutSec 300 -ErrorAction Stop
    } catch {
        Write-Bad "Could not download SaRA ($($_.Exception.Message)); skipping it."
        Remove-Item -LiteralPath $dir -Recurse -Force -ErrorAction SilentlyContinue
        return
    }
    try { Expand-Archive -LiteralPath $zip -DestinationPath $dir -Force -ErrorAction Stop }
    catch { Write-Bad "Could not extract SaRA ($($_.Exception.Message)); skipping it."; Remove-Item -LiteralPath $dir -Recurse -Force -ErrorAction SilentlyContinue; return }

    $exe = @(Get-ChildItem -LiteralPath $dir -Recurse -Filter 'SaRAcmd.exe' -ErrorAction SilentlyContinue | Select-Object -First 1)
    if (-not $exe.Count) {
        Write-Bad 'SaRAcmd.exe not found in the download; skipping it.'
        Remove-Item -LiteralPath $dir -Recurse -Force -ErrorAction SilentlyContinue; return
    }
    $exe = $exe[0].FullName
    $sig = Get-AuthenticodeSignature -FilePath $exe
    if ($sig.Status -ne 'Valid' -or "$($sig.SignerCertificate.Subject)" -notmatch 'Microsoft Corporation') {
        Write-Bad "The download is not validly signed by Microsoft ($($sig.Status)); not running it."
        Remove-Item -LiteralPath $dir -Recurse -Force -ErrorAction SilentlyContinue; return
    }
    $code = Start-AndWait -Exe $exe -Arguments '-S OfficeScrubScenario -AcceptEula -OfficeVersion All' -Style 'Hidden' -TimeoutSec 2400
    if ($null -ne $code) { Write-Info "SaRA finished (exit $code)." }
    Remove-Item -LiteralPath $dir -Recurse -Force -ErrorAction SilentlyContinue
}

# ----------------------------------------- Windows Installer leftovers ----

function Convert-PackedGuid {
    # {AC76BA86-1033-...} <-> 68AB67CA3301... (the same swap both ways)
    param([string]$Text)
    $h = ($Text -replace '[{}-]', '')
    if ($h.Length -ne 32) { return $null }
    $out = (-join ($h.Substring(0, 8)[7..0])) + (-join ($h.Substring(8, 4)[3..0])) + (-join ($h.Substring(12, 4)[3..0]))
    for ($i = 16; $i -lt 32; $i += 2) { $out += "$($h[$i + 1])$($h[$i])" }
    return $out.ToUpperInvariant()
}

function Format-Guid {
    param([string]$Hex)
    return '{' + $Hex.Substring(0, 8) + '-' + $Hex.Substring(8, 4) + '-' + $Hex.Substring(12, 4) + '-' + $Hex.Substring(16, 4) + '-' + $Hex.Substring(20, 12) + '}'
}

function Remove-InstallerCacheFile {
    param([string]$File)
    if ($File -and $File -match ('^' + [regex]::Escape($env:windir) + '\\Installer\\[^\\]+\.(msi|msp)$') -and (Test-Path -LiteralPath $File)) {
        Remove-ItemForcefully -Path $File
    }
}

function Clear-MsiLeftovers {
    $classes  = 'HKEY_LOCAL_MACHINE\SOFTWARE\Classes\Installer'
    $userData = 'HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Installer\UserData\S-1-5-18'
    $pk = Open-RegKey "$classes\Products"
    if (-not $pk) { Write-Info 'none'; return }
    $left = @()
    foreach ($packed in @($pk.GetSubKeyNames())) {
        $pn = Get-SubValue $pk $packed 'ProductName'
        $guid = Format-Guid (Convert-PackedGuid $packed)
        if ($guid -match $OfficeGuidRx -or $pn -match $OfficeNameRx) {
            $left += [pscustomobject]@{ Packed = $packed; Name = $pn; Guid = $guid }
        }
    }
    $pk.Close()
    if (-not $left.Count) { Write-Info 'none - Windows Installer has no Office products left'; return }

    $forced = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    foreach ($p in $left) {
        if ($ScanOnly) { Write-Would "uninstall / unregister MSI product $($p.Name) $($p.Guid)"; continue }
        if (-not $script:TriedMsi.Contains($p.Guid)) {
            Write-Info "Still registered: $($p.Name) $($p.Guid) - trying msiexec once more"
            [void](Invoke-MsiUninstall -Guid $p.Guid)
            if (-not (Test-RegKey "$classes\Products\$($p.Packed)")) { Write-Ok "Uninstalled $($p.Name)"; continue }
        }
        Write-Info "Force-unregistering $($p.Name) $($p.Guid)"
        [void]$forced.Add($p.Packed)
        Remove-InstallerCacheFile (Get-RegValue "$userData\Products\$($p.Packed)\InstallProperties" 'LocalPackage')
        $patches = Open-RegKey "$userData\Products\$($p.Packed)\Patches"
        if ($patches) {
            foreach ($pp in @($patches.GetSubKeyNames())) {
                Remove-InstallerCacheFile (Get-RegValue "$userData\Patches\$pp" 'LocalPackage')
                Remove-RegKey "$userData\Patches\$pp"
                Remove-RegKey "$classes\Patches\$pp"
            }
            $patches.Close()
        }
        Remove-RegKey "$userData\Products\$($p.Packed)"
        Remove-RegKey "$classes\Products\$($p.Packed)"
        Remove-RegKey "$classes\Features\$($p.Packed)"
        Remove-RegKey "HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\$($p.Guid)"
        Remove-RegKey "HKEY_LOCAL_MACHINE\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\$($p.Guid)"
        $iconDir = Join-Path $env:windir "Installer\$($p.Guid)"
        if (Test-Path -LiteralPath $iconDir) { Remove-ItemForcefully -Path $iconDir }
    }
    if (-not $forced.Count) { return }

    # Upgrade codes and component client lists that name the removed products.
    foreach ($list in @("$classes\UpgradeCodes", "$userData\Components")) {
        $lk = Open-RegKey $list
        if (-not $lk) { continue }
        Write-Info "Cleaning references in $list"
        foreach ($sub in @($lk.GetSubKeyNames())) {
            $sk = $null
            try { $sk = $lk.OpenSubKey($sub) } catch { }
            if (-not $sk) { continue }
            $names = @($sk.GetValueNames()); $sk.Close()
            $hits = @($names | Where-Object { $forced.Contains($_) })
            if (-not $hits.Count) { continue }
            if ($hits.Count -eq @($names | Where-Object { $_ }).Count) { Remove-RegKey "$list\$sub" }
            else { foreach ($h in $hits) { Remove-RegValue "$list\$sub" $h } }
        }
        $lk.Close()
    }
}

# --------------------------------------------- COM / shell / file types ----

$ClassSkip = @('CLSID', 'Interface', 'TypeLib', 'AppID', 'Installer', 'WOW6432Node', 'Wow6432Node', 'Applications',
               'SystemFileAssociations', 'MIME', 'Local Settings', 'PackagedCom', 'Extensions', 'ActivatableClasses',
               'AppUserModelId', 'Component Categories', 'DirectShow', 'MediaFoundation', 'Media Type', 'Protocols', 'PROTOCOLS')
# Windows' own base classes: never deleted, only their Office handlers are.
$ShellBase = @('*', 'AllFilesystemObjects', 'Directory', 'Directory\Background', 'Folder', 'Drive', 'DesktopBackground',
               'Unknown', 'exefile', 'lnkfile', 'batfile', 'cmdfile', 'comfile', 'htmlfile', 'txtfile', 'InternetShortcut',
               'http', 'https', 'ftp', 'mailto', 'file', 'Network', 'Printers', 'LibraryFolder', 'UserLibraryFolder')

function Get-ClassesRoots {
    param($Profiles)
    $roots = @('HKEY_LOCAL_MACHINE\SOFTWARE\Classes', 'HKEY_LOCAL_MACHINE\SOFTWARE\WOW6432Node\Classes')
    foreach ($p in @($Profiles)) { if ($p.HasClasses) { $roots += "HKEY_USERS\$($p.Sid)_Classes" } }
    return @($roots | Where-Object { Test-RegKey $_ })
}

# 1) COM classes whose server lives in an Office folder.
function Find-OfficeClsids {
    param([string]$Root)
    $found = @()
    $ck = Open-RegKey "$Root\CLSID"
    if (-not $ck) { return $found }
    foreach ($g in @($ck.GetSubKeyNames())) {
        $k = $null
        try { $k = $ck.OpenSubKey($g) } catch { }
        if (-not $k) { continue }
        try {
            $hit = $false
            foreach ($srv in 'InprocServer32', 'LocalServer32', 'InprocHandler32', 'LocalServer') {
                if (Test-OfficePath (Get-SubValue $k $srv)) { $hit = $true; break }
            }
            if (-not $hit -and ((Get-SubValue $k 'ProgID') -match $OfficeProgIdRx)) { $hit = $true }
            if ($hit) {
                [void]$script:RemovedClsids.Add($g)
                $app = [string]$k.GetValue('AppID')
                if ($app) { [void]$script:RemovedAppIds.Add($app) }
                $found += "$Root\CLSID\$g"
            }
        } finally { $k.Close() }
    }
    $ck.Close()
    return $found
}

# 2) ProgIDs / Applications entries that belong to Office.
function Find-OfficeProgIds {
    param([string]$Root)
    $found = @()
    $rk = Open-RegKey $Root
    if (-not $rk) { return $found }
    foreach ($n in @($rk.GetSubKeyNames())) {
        if ($n.StartsWith('.') -or $ClassSkip -contains $n) { continue }
        $isOffice = $n -match $OfficeProgIdRx
        if (-not $isOffice) {
            $k = $null
            try { $k = $rk.OpenSubKey($n) } catch { }
            if (-not $k) { continue }
            try {
                $c = Get-SubValue $k 'CLSID'
                if ($c -and $script:RemovedClsids.Contains($c)) { $isOffice = $true }
                elseif ($ShellBase -notcontains $n -and (Test-OfficePath (Get-SubValue $k 'shell\open\command'))) { $isOffice = $true }
            } finally { $k.Close() }
        }
        if ($isOffice -and $ShellBase -notcontains $n) {
            [void]$script:RemovedProgIds.Add($n)
            $found += "$Root\$n"
        }
    }
    $rk.Close()
    $ak = Open-RegKey "$Root\Applications"
    if ($ak) {
        foreach ($n in @($ak.GetSubKeyNames())) {
            if ($n -match $OfficeExeRx -or (Test-OfficePath (Get-SubValue $ak "$n\shell\open\command"))) { $found += "$Root\Applications\$n" }
        }
        $ak.Close()
    }
    return $found
}

# Handlers (context menu, property sheet, icon, preview, thumbnail, ...)
# that point at a removed Office COM class.
function Clear-Shellex {
    param([string]$Path, [int]$Depth = 0)
    $k = Open-RegKey $Path
    if (-not $k) { return }
    $subs = @($k.GetSubKeyNames())
    $del = @(); $recurse = @()
    foreach ($s in $subs) {
        $d = Get-SubValue $k $s
        if ($script:RemovedClsids.Contains($s) -or ($d -and $script:RemovedClsids.Contains($d))) { $del += "$Path\$s" }
        elseif ($Depth -lt 2) { $recurse += "$Path\$s" }
    }
    $k.Close()
    foreach ($x in $del) { Remove-RegKey $x }
    foreach ($x in $recurse) { Clear-Shellex -Path $x -Depth ($Depth + 1) }
}

# Right-click verbs that run an Office program.
function Clear-ShellVerbs {
    param([string]$Path)
    $k = Open-RegKey "$Path\shell"
    if (-not $k) { return }
    $del = @()
    foreach ($v in @($k.GetSubKeyNames())) {
        $cmd = Get-SubValue $k "$v\command"
        $de  = Get-SubValue $k "$v\command" 'DelegateExecute'
        $ech = Get-SubValue $k $v 'ExplorerCommandHandler'
        if ((Test-OfficePath $cmd) -or ($de -and $script:RemovedClsids.Contains($de)) -or ($ech -and $script:RemovedClsids.Contains($ech))) {
            $del += "$Path\shell\$v"
        }
    }
    $k.Close()
    foreach ($x in $del) { Remove-RegKey $x }
}

# 3) File extensions, base classes, type libraries, AppIDs.
function Clear-ClassReferences {
    param([string]$Root)
    $rk = Open-RegKey $Root
    if (-not $rk) { return }
    $exts = @($rk.GetSubKeyNames() | Where-Object { $_.StartsWith('.') })
    $rk.Close()
    foreach ($e in $exts) {
        $p = "$Root\$e"
        $def = [string](Get-RegValue $p '')
        if ($def -and $script:RemovedProgIds.Contains($def)) { Remove-RegValue $p '' }
        $ow = Open-RegKey "$p\OpenWithProgids"
        if ($ow) {
            $hits = @($ow.GetValueNames() | Where-Object { $_ -and $script:RemovedProgIds.Contains($_) }); $ow.Close()
            foreach ($h in $hits) { Remove-RegValue "$p\OpenWithProgids" $h }
        }
        $ol = Open-RegKey "$p\OpenWithList"
        if ($ol) {
            $hits = @($ol.GetSubKeyNames() | Where-Object { $_ -match $OfficeExeRx }); $ol.Close()
            foreach ($h in $hits) { Remove-RegKey "$p\OpenWithList\$h" }
        }
        Clear-Shellex "$p\shellex"
        Clear-ShellVerbs $p
    }
    foreach ($b in $ShellBase) { Clear-Shellex "$Root\$b\shellex"; Clear-ShellVerbs "$Root\$b" }
    $sfa = Open-RegKey "$Root\SystemFileAssociations"
    if ($sfa) {
        $names = @($sfa.GetSubKeyNames()); $sfa.Close()
        foreach ($n in $names) { Clear-Shellex "$Root\SystemFileAssociations\$n\shellex"; Clear-ShellVerbs "$Root\SystemFileAssociations\$n" }
    }
    # Type libraries that live in Office folders
    $tl = Open-RegKey "$Root\TypeLib"
    if ($tl) {
        $del = @()
        foreach ($g in @($tl.GetSubKeyNames())) {
            $gk = $null
            try { $gk = $tl.OpenSubKey($g) } catch { }
            if (-not $gk) { continue }
            $hit = $false
            foreach ($ver in @($gk.GetSubKeyNames())) {
                $vk = $null
                try { $vk = $gk.OpenSubKey($ver) } catch { }
                if (-not $vk) { continue }
                foreach ($lcid in @($vk.GetSubKeyNames() | Where-Object { $_ -match '^[0-9a-f]+$' })) {
                    foreach ($plat in 'win32', 'win64') { if (Test-OfficePath (Get-SubValue $vk "$lcid\$plat")) { $hit = $true } }
                }
                $vk.Close()
                if ($hit) { break }
            }
            $gk.Close()
            if ($hit) { $del += "$Root\TypeLib\$g" }
        }
        $tl.Close()
        foreach ($x in $del) { Remove-RegKey $x }
    }
    # AppIDs of removed classes, or named after an Office program
    $ai = Open-RegKey "$Root\AppID"
    if ($ai) {
        $del = @($ai.GetSubKeyNames() | Where-Object { $script:RemovedAppIds.Contains($_) -or $script:RemovedClsids.Contains($_) -or $_ -match $OfficeExeRx })
        $ai.Close()
        foreach ($x in $del) { Remove-RegKey "$Root\AppID\$x" }
    }
}

# 4) Lists outside Classes that refer to COM classes by ID.
function Clear-ClsidLists {
    param([string[]]$SoftwareRoots)
    foreach ($b in $SoftwareRoots) {
        $cv = "$b\Microsoft\Windows\CurrentVersion"
        foreach ($valList in "$cv\Shell Extensions\Approved", "$cv\PreviewHandlers") {
            $k = Open-RegKey $valList
            if (-not $k) { continue }
            $hits = @($k.GetValueNames() | Where-Object { $_ -and $script:RemovedClsids.Contains($_) }); $k.Close()
            foreach ($h in $hits) { Remove-RegValue $valList $h }
        }
        $k = Open-RegKey "$cv\ShellServiceObjectDelayLoad"
        if ($k) {
            $hits = @($k.GetValueNames() | Where-Object { $_ -and $script:RemovedClsids.Contains([string]$k.GetValue($_)) }); $k.Close()
            foreach ($h in $hits) { Remove-RegValue "$cv\ShellServiceObjectDelayLoad" $h }
        }
        foreach ($keyList in "$cv\Explorer\ShellIconOverlayIdentifiers", "$cv\Explorer\Browser Helper Objects") {
            $k = Open-RegKey $keyList
            if (-not $k) { continue }
            $del = @()
            foreach ($s in @($k.GetSubKeyNames())) {
                $d   = Get-SubValue $k $s
                if ($script:RemovedClsids.Contains($s) -or ($d -and $script:RemovedClsids.Contains($d))) { $del += "$keyList\$s" }
            }
            $k.Close()
            foreach ($x in $del) { Remove-RegKey $x }
        }
    }
}

# ------------------------------------ path-based registry sweep ----
# Values whose NAME or DATA is an Office path (SharedDLLs, Installer\Folders,
# MUICache, ...) and Run values that launch Office. No name-based hive walk -
# "office"/"microsoft" are far too common for that to be safe.

function Invoke-OfficePathSweep {
    param([string[]]$SoftwareRoots)
    foreach ($b in $SoftwareRoots) {
        $cv = "$b\Microsoft\Windows\CurrentVersion"
        # SharedDLLs: value name is a file path, data is a refcount.
        $sd = Open-RegKey "$cv\SharedDLLs"
        if ($sd) {
            $hits = @($sd.GetValueNames() | Where-Object { Test-OfficePath $_ }); $sd.Close()
            foreach ($h in $hits) { Remove-RegValue "$cv\SharedDLLs" $h }
        }
        # Installer\Folders: value name is a folder path.
        $if = Open-RegKey "$cv\Installer\Folders"
        if ($if) {
            $hits = @($if.GetValueNames() | Where-Object { Test-OfficePath $_ }); $if.Close()
            foreach ($h in $hits) { Remove-RegValue "$cv\Installer\Folders" $h }
        }
        # MUICache: value name is a file path, data a friendly name.
        foreach ($mui in "$b\Classes\Local Settings\Software\Microsoft\Windows\Shell\MuiCache",
                         "$b\Microsoft\Windows\ShellNoRoam\MUICache") {
            $mk = Open-RegKey $mui
            if (-not $mk) { continue }
            $hits = @($mk.GetValueNames() | Where-Object { Test-OfficePath $_ }); $mk.Close()
            foreach ($h in $hits) { Remove-RegValue $mui $h }
        }
        # Run / RunOnce: launch commands that point into Office.
        foreach ($rk in 'Run', 'RunOnce', 'Explorer\StartupApproved\Run', 'Explorer\StartupApproved\Run32') {
            $path = "$cv\$rk"
            $k = Open-RegKey $path
            if (-not $k) { continue }
            $hits = @($k.GetValueNames() | Where-Object { $_ -and (Test-OfficePath ([string]$k.GetValue($_))) })
            $k.Close()
            foreach ($h in $hits) { Remove-RegValue $path $h }
        }
        # App Paths: Office executables.
        $ap = "$cv\App Paths"
        $k = Open-RegKey $ap
        if ($k) {
            $del = @($k.GetSubKeyNames() | Where-Object { $_ -match $OfficeExeRx -or (Test-OfficePath (Get-SubValue $k $_)) })
            $k.Close()
            foreach ($x in $del) { Remove-RegKey "$ap\$x" }
        }
    }
}

# ------------------------------------------------------ drive sweep ----

function Get-HitClass {
    param([string]$Path, [bool]$IsDir)
    if ($Path.StartsWith($env:windir + '\', [StringComparison]::OrdinalIgnoreCase)) {
        if (Test-WindowsAllowed $Path) { return 'program' }
        return 'windows'
    }
    if (-not $IsDir -and $Path -match '(?i)\.(lnk|url)$') { return 'program' }
    if ($Path -match '(?i)^[a-z]:\\(Program Files( \(x86\))?|ProgramData)\\') { return 'program' }
    if ($Path -match '(?i)^[a-z]:\\Users\\[^\\]+\\AppData\\') { return 'program' }
    foreach ($d in $script:ProfileDirs) { if ($Path.StartsWith("$d\AppData\", [StringComparison]::OrdinalIgnoreCase)) { return 'program' } }
    return 'personal'
}

function Test-SweepHit {
    param([string]$FullName, [string]$Leaf, [bool]$IsDir)
    if (($FullName.TrimEnd('\') + '\') -match $OfficePathRx) { return $true }
    if ($Leaf -match $SweepLeafRx) { return $true }
    if (-not $IsDir -and $Leaf -match $OfficeExeRx) { return $true }
    return $false
}

function Find-OfficeFiles {
    $hits = New-Object System.Collections.Generic.List[object]
    $drives = @(Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=3' -ErrorAction SilentlyContinue | ForEach-Object { $_.DeviceID + '\' })
    $skip = @(
        (Join-Path $env:windir 'WinSxS'), (Join-Path $env:windir 'servicing'), (Join-Path $env:windir 'Installer'),
        (Join-Path $env:windir 'System32\DriverStore'), (Join-Path $env:windir 'SoftwareDistribution'),
        (Join-Path $env:windir 'System32\config'), (Join-Path $env:windir 'CSC')
    )
    foreach ($root in $drives) {
        Write-Info "Scanning $root ..."
        $stack = New-Object System.Collections.Generic.Stack[string]
        $stack.Push($root)
        $dirs = 0
        while ($stack.Count -gt 0) {
            $dir = $stack.Pop()
            $infos = $null
            try { $infos = ([IO.DirectoryInfo]$dir).GetFileSystemInfos() } catch { continue }
            $dirs++
            foreach ($fi in $infos) {
                $attr = $fi.Attributes
                $isDir = ($attr -band [IO.FileAttributes]::Directory) -ne 0
                if (Test-SweepHit -FullName $fi.FullName -Leaf $fi.Name -IsDir $isDir) {
                    $hits.Add([pscustomobject]@{ Path = $fi.FullName; IsDir = $isDir }); continue
                }
                if (-not $isDir -or ($attr -band [IO.FileAttributes]::ReparsePoint)) { continue }
                if ($fi.Name -eq '$Recycle.Bin' -or $fi.Name -eq 'System Volume Information') { continue }
                $isSkipped = $false
                foreach ($s in $skip) { if ($fi.FullName -ieq $s) { $isSkipped = $true; break } }
                if (-not $isSkipped) { $stack.Push($fi.FullName) }
            }
        }
        Write-Info "$root - $dirs folders checked"
    }
    return $hits
}

# ============================================================== main ====

try {
    Write-Host "`nMicrosoft Office / Microsoft 365 removal" -ForegroundColor Yellow
    if ($ScanOnly) { Write-Host 'SCAN ONLY - nothing will be changed.' -ForegroundColor Green }
    Write-Host "Log: $LogFile" -ForegroundColor Gray

    $Profiles = @(Get-UserProfiles)
    $script:ProfileDirs = @($Profiles | ForEach-Object { $_.Dir })
    $SoftwareRoots = @(Get-SoftwareRoots -Profiles $Profiles)

    # --------------------------------------------------------- inventory ----
    Write-Step 'Inventory'
    $entries = @(Get-OfficeUninstallEntries -Profiles $Profiles | Sort-Object @{ Expression = { Get-UninstallRank $_ } }, Name)
    $appx = @()
    try {
        $appx = @(Get-AppxPackage -AllUsers -PackageTypeFilter Main, Bundle -ErrorAction SilentlyContinue |
                  Where-Object { $_.Name -match '(?i)^Microsoft\.(Office\.|MicrosoftOfficeHub|OfficePushNotification)' } |
                  Sort-Object PackageFullName -Unique)
    } catch { }
    $services = @()
    foreach ($class in 'Win32_Service', 'Win32_SystemDriver') {
        $services += @(Get-CimInstance -ClassName $class -ErrorAction SilentlyContinue | Where-Object {
            $_.Name -match $OfficeSvcRx -or "$($_.DisplayName)" -match $OfficeNameRx -or (Test-OfficePath ([string]$_.PathName))
        })
    }
    $tasks = @(Get-ScheduledTask -ErrorAction SilentlyContinue | Where-Object {
        $t = $_
        "$($t.TaskPath)" -match '(?i)\\Microsoft\\Office\\' -or
        @($t.Actions | Where-Object { Test-OfficePath ([string]$_.Execute) }).Count -gt 0
    })

    Write-Host "  Installed programs ($($entries.Count)):" -ForegroundColor White
    foreach ($e in $entries) { Write-Host "    $($e.Name)  [$($e.KeyName)]" }
    Write-Host "  Store packages ($($appx.Count)):" -ForegroundColor White
    foreach ($a in $appx) { Write-Host "    $($a.PackageFullName)" }
    Write-Host "  Services/drivers ($($services.Count)):" -ForegroundColor White
    foreach ($s in $services) { Write-Host "    $($s.Name)  ($($s.DisplayName))" }
    Write-Host "  Scheduled tasks ($($tasks.Count)):" -ForegroundColor White
    foreach ($t in $tasks) { Write-Host "    $($t.TaskPath)$($t.TaskName)" }

    if (-not $ScanOnly -and -not $Force) {
        Write-Host "`nThis removes ALL Microsoft Office / Microsoft 365 software (and the Office-" -ForegroundColor Yellow
        Write-Host 'platform products that share its install: Visio, Project, Access, language/' -ForegroundColor Yellow
        Write-Host 'proofing packs) and deletes its files, settings and registry entries for every' -ForegroundColor Yellow
        Write-Host 'user on this PC. Save your work and close all Office apps first.' -ForegroundColor Yellow
        Write-Host 'Windows, Edge, OneDrive and the standalone Teams app are NOT touched.' -ForegroundColor Gray
        Write-Host 'Outlook data files (.pst / .ost) are left alone.' -ForegroundColor Gray
        if ($IncludePersonalFiles) { Write-Host '-IncludePersonalFiles: Office files in Documents/Desktop/other drives will be DELETED too.' -ForegroundColor Red }
        $confirm = Read-Host 'Type YES to continue'
        if ($confirm -cne 'YES') { Write-Host 'Aborted - nothing was changed.' -ForegroundColor Green; return }
    }

    # ---------------------------------------------- 1) close Office apps ----
    Write-Step 'Closing Office apps'
    Stop-OfficeProcesses -ExceptServices   # services stay up for the uninstallers

    # ------------------------------------------------- 2) uninstallers ----
    Write-Step 'Running Office uninstallers'
    if (-not $entries.Count) { Write-Info 'none registered' }
    foreach ($e in $entries) {
        if ($ScanOnly) { Write-Would "uninstall $($e.Name)"; continue }
        if (-not (Test-RegKey $e.Key)) { Write-Info "$($e.Name) - already gone"; continue }
        Write-Host "  $($e.Name)" -ForegroundColor White
        Invoke-OfficeUninstaller -Entry $e
        Start-Sleep -Seconds 2
    }

    # ------------------------------------------------- 3) SaRA cleaner ----
    if (-not $SkipSaRA) {
        Write-Step 'Microsoft Support and Recovery Assistant (Office uninstall scenario)'
        Invoke-SaRA
    }

    # ---------------------------------------- 4) services and processes ----
    Write-Step 'Removing Office services'
    $services = @()
    foreach ($class in 'Win32_Service', 'Win32_SystemDriver') {
        $services += @(Get-CimInstance -ClassName $class -ErrorAction SilentlyContinue | Where-Object {
            $_.Name -match $OfficeSvcRx -or "$($_.DisplayName)" -match $OfficeNameRx -or (Test-OfficePath ([string]$_.PathName))
        })
    }
    if (-not $services.Count) { Write-Info 'none left' }
    foreach ($svc in $services) {
        if ($ScanOnly) { Write-Would "stop and delete service $($svc.Name)"; continue }
        sc.exe config "$($svc.Name)" start= disabled 2>&1 | Out-Null
        Stop-Service -Name $svc.Name -Force -ErrorAction SilentlyContinue
        if ($svc.ProcessId) { Stop-Process -Id $svc.ProcessId -Force -ErrorAction SilentlyContinue }
        sc.exe delete "$($svc.Name)" 2>&1 | Out-Null
        $rc = $LASTEXITCODE
        sc.exe query "$($svc.Name)" 2>&1 | Out-Null
        if ($LASTEXITCODE -eq 1060) { Write-Ok "Deleted service $($svc.Name)" }
        elseif ($rc -in 0, 1072) { $script:RebootNeeded = $true; Write-Ok "Service $($svc.Name) marked for deletion at reboot" }
        else { $script:Resistant.Add("service: $($svc.Name)"); Write-Bad "Could not delete service $($svc.Name) (sc.exe exit $rc)" }
    }

    Write-Step 'Closing anything Office still running'
    Stop-OfficeProcesses

    # ------------------------------------------------ 5) scheduled tasks ----
    Write-Step 'Removing Office scheduled tasks'
    $tasks = @(Get-ScheduledTask -ErrorAction SilentlyContinue | Where-Object {
        $t = $_
        "$($t.TaskPath)" -match '(?i)\\Microsoft\\Office\\' -or
        @($t.Actions | Where-Object { Test-OfficePath ([string]$_.Execute) }).Count -gt 0
    })
    if (-not $tasks.Count) { Write-Info 'none left' }
    foreach ($t in $tasks) {
        if ($ScanOnly) { Write-Would "delete task $($t.TaskPath)$($t.TaskName)"; continue }
        try { Unregister-ScheduledTask -TaskName $t.TaskName -TaskPath $t.TaskPath -Confirm:$false -ErrorAction Stop; Write-Ok "Deleted task $($t.TaskPath)$($t.TaskName)" }
        catch { $script:Resistant.Add("task: $($t.TaskPath)$($t.TaskName)"); Write-Bad "Could not delete task $($t.TaskName): $($_.Exception.Message)" }
    }
    # The \Microsoft\Office task folder, once emptied.
    try {
        $sched = New-Object -ComObject Schedule.Service
        $sched.Connect()
        $msFolder = $sched.GetFolder('\Microsoft')
        foreach ($f in @($msFolder.GetFolders(0))) {
            if ($f.Name -eq 'Office' -and $f.GetTasks(1).Count -eq 0 -and $f.GetFolders(0).Count -eq 0) {
                if ($ScanOnly) { Write-Would "delete task folder $($f.Path)" }
                else { try { $msFolder.DeleteFolder('Office', 0); Write-Ok "Deleted task folder $($f.Path)" } catch { } }
            }
        }
    } catch { }

    # -------------------------------------------------- 6) Store apps ----
    Write-Step 'Removing Office Store packages'
    try {
        $appx = @(Get-AppxPackage -AllUsers -PackageTypeFilter Main, Bundle -ErrorAction SilentlyContinue |
                  Where-Object { $_.Name -match '(?i)^Microsoft\.(Office\.|MicrosoftOfficeHub|OfficePushNotification)' } |
                  Sort-Object PackageFullName -Unique)
        if (-not $appx.Count) { Write-Info 'none installed' }
        foreach ($pkg in $appx) {
            if ($ScanOnly) { Write-Would "remove Store package $($pkg.PackageFullName) for all users"; continue }
            if (-not (Get-AppxPackage -AllUsers -Name $pkg.Name -ErrorAction SilentlyContinue)) { continue }
            try { Remove-AppxPackage -Package $pkg.PackageFullName -AllUsers -ErrorAction Stop }
            catch { try { Remove-AppxPackage -Package $pkg.PackageFullName -ErrorAction Stop } catch { } }
            if (Get-AppxPackage -AllUsers -Name $pkg.Name -ErrorAction SilentlyContinue | Where-Object { $_.PackageFullName -eq $pkg.PackageFullName }) {
                $script:Resistant.Add("Store package: $($pkg.PackageFullName)"); Write-Bad "Could not remove $($pkg.PackageFullName)"
            } else { Write-Ok "Removed Store package $($pkg.PackageFullName)" }
        }
        foreach ($pp in @(Get-AppxProvisionedPackage -Online -ErrorAction SilentlyContinue | Where-Object { "$($_.DisplayName)" -match '(?i)^Microsoft\.(Office\.|MicrosoftOfficeHub|OfficePushNotification)' })) {
            if ($ScanOnly) { Write-Would "deprovision $($pp.DisplayName)"; continue }
            try { Remove-AppxProvisionedPackage -Online -PackageName $pp.PackageName -ErrorAction Stop | Out-Null; Write-Ok "Deprovisioned $($pp.DisplayName)" }
            catch { Write-Bad "Could not deprovision $($pp.DisplayName): $($_.Exception.Message)" }
        }
    } catch { Write-Bad "Store package cleanup failed: $($_.Exception.Message)" }

    # ----------------------------------------------- 7) OneNote printers ----
    Write-Step 'Removing Office printers (OneNote)'
    if (Get-Command Get-Printer -ErrorAction SilentlyContinue) {
        $printers = @(Get-Printer -ErrorAction SilentlyContinue | Where-Object { "$($_.Name) $($_.DriverName)" -match $OfficePrinterRx })
        $drivers  = @(Get-PrinterDriver -ErrorAction SilentlyContinue | Where-Object { $_.Name -match $OfficePrinterRx })
        if (-not ($printers.Count + $drivers.Count)) { Write-Info 'none' }
        foreach ($p in $printers) {
            if ($ScanOnly) { Write-Would "remove printer $($p.Name)"; continue }
            try { Remove-Printer -Name $p.Name -ErrorAction Stop; Write-Ok "Removed printer $($p.Name)" } catch { Write-Bad "Printer $($p.Name): $($_.Exception.Message)" }
        }
        if (-not $ScanOnly -and $drivers.Count) { Restart-Service -Name Spooler -Force -ErrorAction SilentlyContinue; Start-Sleep -Seconds 2 }
        foreach ($d in $drivers) {
            if ($ScanOnly) { Write-Would "remove printer driver $($d.Name)"; continue }
            try { Remove-PrinterDriver -Name $d.Name -RemoveFromDriverStore -ErrorAction Stop; Write-Ok "Removed driver $($d.Name)" }
            catch { try { Remove-PrinterDriver -Name $d.Name -ErrorAction Stop; Write-Ok "Removed driver $($d.Name)" } catch { Write-Bad "Driver $($d.Name): $($_.Exception.Message)" } }
        }
    } else { Write-Info 'print management cmdlets not available; skipped' }

    # ------------------------------------------------ 8) firewall rules ----
    Write-Step 'Removing Office firewall rules'
    try {
        $rules = @()
        $filters = @(Get-NetFirewallApplicationFilter -All -ErrorAction SilentlyContinue | Where-Object { Test-OfficePath ([string]$_.Program) })
        if ($filters.Count) { $rules += @($filters | Get-NetFirewallRule -ErrorAction SilentlyContinue) }
        $rules += @(Get-NetFirewallRule -ErrorAction SilentlyContinue | Where-Object { "$($_.DisplayName) $($_.Group)" -match $OfficeNameRx })
        $rules = @($rules | Sort-Object Name -Unique)
        if (-not $rules.Count) { Write-Info 'none' }
        foreach ($r in $rules) {
            if ($ScanOnly) { Write-Would "delete firewall rule $($r.DisplayName)"; continue }
            try { Remove-NetFirewallRule -Name $r.Name -ErrorAction Stop; Write-Ok "Deleted firewall rule $($r.DisplayName)" }
            catch { Write-Bad "Firewall rule $($r.DisplayName): $($_.Exception.Message)" }
        }
    } catch { Write-Bad "Firewall cleanup failed: $($_.Exception.Message)" }

    # ------------------------------------- 9) Windows Installer records ----
    Write-Step 'Windows Installer leftovers'
    Clear-MsiLeftovers

    # ---------------------------------------------- 10) known folders ----
    Write-Step 'Deleting Office program folders and user data'
    $folders = New-Object System.Collections.Generic.List[string]
    foreach ($root in @($env:ProgramFiles, ${env:ProgramFiles(x86)}, $env:ProgramW6432)) {
        if ($root) { foreach ($n in 'Microsoft Office', 'Microsoft Office 15', 'Microsoft Office 16') { $folders.Add((Join-Path $root $n)) } }
    }
    foreach ($root in @($env:CommonProgramFiles, ${env:CommonProgramFiles(x86)}, $env:CommonProgramW6432)) {
        if (-not $root) { continue }
        foreach ($n in 'Microsoft Shared\ClickToRun', 'Microsoft Shared\OFFICE16', 'Microsoft Shared\OFFICE15',
                       'Microsoft Shared\OFFICE14', 'Microsoft Shared\Office16', 'Microsoft Shared\Office15') {
            $folders.Add((Join-Path $root $n))
        }
    }
    if ($env:ProgramData) {
        foreach ($n in 'Microsoft\ClickToRun', 'Microsoft\Office', 'Microsoft\OfficeSoftwareProtectionPlatform') {
            $folders.Add((Join-Path $env:ProgramData $n))
        }
    }
    foreach ($sys in 'System32', 'SysWOW64') {
        foreach ($sub in 'Local\Microsoft\Office', 'Roaming\Microsoft\Office') {
            $folders.Add((Join-Path $env:windir "$sys\config\systemprofile\AppData\$sub"))
        }
    }
    foreach ($p in $Profiles) {
        $folders.Add((Join-Path $p.Local 'Microsoft\Office'))
        $folders.Add((Join-Path $p.Roaming 'Microsoft\Office'))
        $folders.Add((Join-Path $p.Local 'Microsoft\OneNote'))
        $folders.Add((Join-Path $p.Local 'Microsoft\OfficeSoftwareProtectionPlatform'))
    }
    $any = $false
    foreach ($f in ($folders | Select-Object -Unique)) {
        if (Test-Path -LiteralPath $f) { $any = $true; Remove-ItemForcefully -Path $f }
    }
    if (-not $any) { Write-Info 'none present' }

    Write-Step 'Deleting Office shortcuts'
    $shell = $null
    try { $shell = New-Object -ComObject WScript.Shell } catch { }
    $places = @((Join-Path $env:ProgramData 'Microsoft\Windows\Start Menu\Programs'), (Join-Path $env:PUBLIC 'Desktop'))
    foreach ($p in $Profiles) {
        $places += (Join-Path $p.Roaming 'Microsoft\Windows\Start Menu\Programs')
        $places += (Join-Path $p.Dir 'Desktop')
        $places += (Join-Path $p.Dir 'OneDrive\Desktop')
    }
    $any = $false
    foreach ($place in $places) {
        if (-not (Test-Path -LiteralPath $place)) { continue }
        foreach ($lnk in @(Get-ChildItem -LiteralPath $place -Filter '*.lnk' -Recurse -Force -ErrorAction SilentlyContinue)) {
            $target = ''
            if ($shell) { try { $target = $shell.CreateShortcut($lnk.FullName).TargetPath } catch { } }
            if ((Test-OfficePath $target) -or $lnk.BaseName -match $OfficeNameRx) { $any = $true; Remove-ItemForcefully -Path $lnk.FullName }
        }
    }
    if (-not $any) { Write-Info 'none' }

    # --------------------------------------------------- 11) registry ----
    Write-Step 'Registry: Office keys and uninstall entries'
    foreach ($b in $SoftwareRoots) {
        foreach ($n in 'Microsoft\Office', 'Microsoft\OfficeSoftwareProtectionPlatform', 'Policies\Microsoft\Office') {
            Remove-RegKey "$b\$n"
        }
    }
    foreach ($e in @(Get-OfficeUninstallEntries -Profiles $Profiles)) { Remove-RegKey $e.Key }

    Write-Step 'Registry: App Paths, startup, SharedDLLs and MUICache (Office paths)'
    Invoke-OfficePathSweep -SoftwareRoots $SoftwareRoots

    Write-Step 'Registry: COM classes, file types, context menus, shell extensions'
    $classRoots = @(Get-ClassesRoots -Profiles $Profiles)
    $del = @()
    foreach ($r in $classRoots) { $del += @(Find-OfficeClsids -Root $r) }
    foreach ($r in $classRoots) { $del += @(Find-OfficeProgIds -Root $r) }
    Write-Info "$($script:RemovedClsids.Count) COM class(es) and $($script:RemovedProgIds.Count) ProgID(s) belong to Office"
    foreach ($x in $del) { Remove-RegKey $x }
    foreach ($r in $classRoots) { Clear-ClassReferences -Root $r }
    Clear-ClsidLists -SoftwareRoots $SoftwareRoots

    # ------------------------------------------------ 12) credentials ----
    Write-Step 'Credential Manager (this account)'
    $creds = @()
    foreach ($line in @(cmdkey.exe /list 2>$null)) {
        if ($line -match '^\s*Target:\s*(.+)$') {
            $tgt = $Matches[1].Trim()
            if ($tgt -match '(?i)(MicrosoftOffice1[0-9]_Data|msteams_adalsso|Office1[0-9]_|SSPI:|MicrosoftOffice)') { $creds += $tgt }
        }
    }
    if (-not $creds.Count) { Write-Info 'none' }
    foreach ($c in $creds) {
        if ($ScanOnly) { Write-Would "delete saved credential $c"; continue }
        cmdkey.exe "/delete:$c" 2>&1 | Out-Null
        if ($LASTEXITCODE -eq 0) { Write-Ok "Deleted credential $c" } else { Write-Bad "Could not delete credential $c" }
    }

    # ------------------------------------------------ 13) drive sweep ----
    if (-not $SkipDeepScan) {
        Write-Step 'Sweeping every drive for Office files and folders (this can take a while)'
        $hits = @(Find-OfficeFiles)
        Write-Info "$($hits.Count) match(es)"
        $selfDir = ''; if ($PSScriptRoot) { $selfDir = $PSScriptRoot.TrimEnd('\') }
        $ordered = @($hits | Where-Object { $_.IsDir } | Sort-Object { $_.Path.Length }) + @($hits | Where-Object { -not $_.IsDir })
        foreach ($h in $ordered) {
            $full = $h.Path
            if (-not (Test-Path -LiteralPath $full)) { continue }   # went with its parent
            if ($full -ieq $PSCommandPath -or $full -like "$env:TEMP\OffPurge-*") { continue }
            if ($selfDir -and ($selfDir -ieq $full -or $selfDir.StartsWith("$full\", [StringComparison]::OrdinalIgnoreCase) -or
                               $full.StartsWith("$selfDir\", [StringComparison]::OrdinalIgnoreCase))) { continue }
            switch (Get-HitClass -Path $full -IsDir $h.IsDir) {
                'program'  { Remove-ItemForcefully -Path $full }
                'windows'  { $script:WinSkipped.Add($full) }
                'personal' {
                    if ($IncludePersonalFiles -and -not (Test-Protected $full)) { Remove-ItemForcefully -Path $full }
                    else { $script:Review.Add($full) }
                }
            }
        }
    } else {
        Write-Step 'Drive sweep skipped (-SkipDeepScan)'
    }

    # ------------------------------------------------------- summary ----
    Write-Step 'Summary'
    $report = New-Object System.Collections.Generic.List[string]
    $report.Add("Microsoft Office removal report - $(Get-Date)")
    $report.Add("Computer: $env:COMPUTERNAME   Mode: $(if ($ScanOnly) { 'scan only' } else { 'removal' })")
    $report.Add('')
    if ($ScanOnly) { $report.Add("Would remove: $($script:Would) item(s)") } else { $report.Add("Removed: $($script:Removed) item(s)") }
    if ($script:Resistant.Count) {
        $report.Add(''); $report.Add('COULD NOT BE REMOVED:')
        foreach ($x in $script:Resistant) { $report.Add("  $x") }
    }
    if ($script:Review.Count) {
        $report.Add(''); $report.Add('Office-named items in personal locations (NOT deleted - may be your own work;')
        $report.Add('rerun with -IncludePersonalFiles to delete them, or delete by hand):')
        foreach ($x in $script:Review) { $report.Add("  $x") }
    }
    if ($script:WinSkipped.Count) {
        $report.Add(''); $report.Add('Office-named items inside the Windows folder (left alone):')
        foreach ($x in $script:WinSkipped) { $report.Add("  $x") }
    }
    if ($script:RebootNeeded) { $report.Add(''); $report.Add('A REBOOT is required to finish removing locked files and services.') }
    $report | Out-File -FilePath $ReportFile -Encoding UTF8
    $report | ForEach-Object { Write-Host "  $_" }
    Write-Host "`n  Report: $ReportFile" -ForegroundColor Gray
    Write-Host "  Log:    $LogFile" -ForegroundColor Gray
} finally {
    try { $script:HKLM.Close(); $script:HKU.Close() } catch { }
    Dismount-Hives
    try { Stop-Transcript | Out-Null } catch { }
}

if (-not $ScanOnly) {
    if ($script:RebootNeeded) { Write-Host "`nA reboot is REQUIRED to finish." -ForegroundColor Yellow }
    else { Write-Host "`nDone. A reboot is recommended." -ForegroundColor Green }
    if (-not $Force) {
        $answer = Read-Host 'Reboot now? [y/N]'
        if ($answer -match '^(y|yes)$') { Restart-Computer -Force }
    }
}
