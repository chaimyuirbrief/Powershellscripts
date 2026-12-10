#Requires -Version 5.1
#Requires -RunAsAdministrator

<#
.SYNOPSIS
    Removes every Adobe product from a Windows PC, then hunts down and deletes
    whatever Adobe left behind: files, folders, registry keys, services, tasks,
    Store packages, COM registrations, file associations, printers, firewall
    rules, Windows Installer records and saved credentials.

.DESCRIPTION
    Nothing is hard-coded to a product list. Anything whose uninstall entry,
    publisher, file path, signature or registry name says "Adobe" (or
    "Macromedia") is a target: Acrobat, Reader, every Creative Cloud app and
    its hidden components (CoreSync, CCX Process, CC Library, Notification
    Client, HD_ASU, ...), the Creative Cloud desktop app, Genuine Service,
    Refresh Manager, AIR, Flash, Shockwave, Digital Editions, DNG Converter,
    Substance 3D, Store apps (Photoshop Express, Express, the Acrobat sparse
    package), and so on.

    In this order:

      1. Closes running Adobe apps (by name, by folder and by file signature).
      2. Runs every Adobe uninstaller silently, in a safe order: Creative Cloud
         apps, then MSI/other products (Acrobat, Reader, ...), then Creative
         Cloud components, then shared plumbing (Refresh Manager, Genuine
         Service, update services), then the Creative Cloud desktop app last.
      3. Runs Adobe's own Creative Cloud Cleaner Tool (downloaded from Adobe,
         signature-checked) with --removeAll=ALL.
      4. Force-removes what survived: processes, services, drivers, scheduled
         tasks, Store packages (all users + provisioned), the "Adobe PDF"
         printer, firewall rules.
      5. Force-unregisters Adobe products Windows Installer still thinks are
         installed, including their cached .msi/.msp files.
      6. Deletes Adobe program folders and every user's Adobe data, for every
         account on the PC (signed-out accounts too), plus the SYSTEM profile.
      7. Registry: Adobe keys in HKLM and every user hive, leftover uninstall
         entries, startup entries, App Paths, COM classes, ProgIDs, type
         libraries, shell extensions, context menus, icon overlays, browser
         helper objects, Office add-ins, Chrome/Edge extension registrations,
         file associations, PATH entries; then a full walk of HKLM\SOFTWARE
         and every user's Software key for anything else named after Adobe.
      8. Deletes Adobe entries from Credential Manager (the account running this).
      9. Sweeps EVERY fixed drive for files and folders named after Adobe.

    Matches inside program, system and AppData locations are deleted. Matches
    inside personal folders (Documents, Desktop, Pictures, other drives, your
    synced "Creative Cloud Files", ...) might be your own work, so they are
    only listed in the report unless -IncludePersonalFiles is given. Matches
    inside the Windows folder are left alone, except Adobe's own spots there.

    Locked files are queued for deletion at the next reboot. A transcript and a
    report are written to %TEMP% (the paths are printed at the end).

.PARAMETER ScanOnly
    Find and list everything that would be removed. Changes nothing.
    Run this first.

.PARAMETER IncludePersonalFiles
    Also delete Adobe-named files and folders found in personal locations
    (Documents, Desktop, Downloads, Pictures, Videos, other drives, Creative
    Cloud Files, ...). This can delete your own projects. Off by default.

.PARAMETER SkipCleanerTool
    Don't download and run Adobe's Creative Cloud Cleaner Tool.

.PARAMETER SkipDeepScan
    Skip the slow parts: the whole-drive file sweep and the full registry walk.
    The known locations are still cleaned.

.PARAMETER Force
    No confirmation and no reboot prompt (for unattended use).

.EXAMPLE
    .\RemoveAllAdobe.ps1 -ScanOnly
    See everything it found, change nothing.

.EXAMPLE
    .\RemoveAllAdobe.ps1
    Remove all of Adobe, after typing YES.

.EXAMPLE
    .\RemoveAllAdobe.ps1 -IncludePersonalFiles -Force
    Remove all of Adobe including Adobe-named files in personal folders, no prompts.
#>

[CmdletBinding()]
param(
    [switch]$ScanOnly,
    [switch]$IncludePersonalFiles,
    [switch]$SkipCleanerTool,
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
# File names deliberately do not contain "adobe", so the sweep never eats them.

$Stamp      = '{0:yyyyMMdd-HHmmss}' -f (Get-Date)
$LogFile    = Join-Path $env:TEMP "AppPurge-$Stamp.log"
$ReportFile = Join-Path $env:TEMP "AppPurge-$Stamp-report.txt"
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
$script:HostsLines   = New-Object System.Collections.Generic.List[string]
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

# Free text (names, publishers, display names)
$AdobeText = '(?i)adobe|macromedia'
# A path with a folder or file whose name contains adobe/macromed(ia)
$AdobePathRx = '(?i)\\[^\\"]*(adobe|macromed)[^\\"]*(\\|"|\s|$)'
# A string that looks like a file path (for registry value names)
$LooksLikePath = '(?i)^("?[a-z]:\\|\\\\|%[a-z_]+%)'
# Registry key names that are Adobe's wherever they appear
$AdobeKeyRx = '(?i)^(adobe|macromedia|macromed|acrobat|acroexch|acropdf|acroiehelper|pdfmaker)'
# ProgIDs that are Adobe's by name
$AdobeProgIdRx = '(?i)^(adobe|macromedia|acrobat|acroexch|acropdf|acroiehelper|pdfmaker|pdf\.pdfctrl|photoshop\.|illustrator\.|indesign\.|incopy\.|aftereffects\.|premiere|lightroom\.)'
# Executables that are Adobe's by name
$AdobeExeRx = '(?i)^(adobe.*|creative cloud.*|acrobat|acrord32|acrodist|acrocef|rdrcef|acrotray|photoshop|illustrator|indesign|incopy|afterfx|ccxprocess|cclibrary|agsservice|agmservice|armsvc)\.exe$'
# Process names that are Adobe's by name (path and signature checks catch the rest)
$AdobeProcRx = '(?i)^(creative cloud|adobe|acrobat|acrord32|acrocef|rdrcef|acrotray|acrodist|ccxprocess|cclibrary|agsservice|agmservice|armsvc|photoshop|illustrator|indesign|incopy|afterfx)'
# Service names that are Adobe's by name
$AdobeSvcRx = '(?i)^(adobe|agsservice|agmservice|armsvc)'
# File and folder names the drive sweep goes after
$SweepRx = '(?i)adobe|macromed|^acrobat|^acrord|^acrocef|^rdrcef|^acrotray|^ccxprocess|^cclibrary|^agsservice|^agmservice|^armsvc|^creative cloud'

# A user whose account folder is called e.g. "adobeuser" must not make every
# path in that profile look like Adobe's: that folder is masked first.
$script:AdobeProfileRx = $null
function Test-AdobePath {
    param([string]$Text)
    if (-not $Text) { return $false }
    if ($script:AdobeProfileRx) { $Text = $Text -replace $script:AdobeProfileRx, 'C:\Users\profile' }
    return ($Text -match $AdobePathRx)
}

# ------------------------------------------------------------ safety net ----

$CommonX86 = ${env:CommonProgramFiles(x86)}; if (-not $CommonX86) { $CommonX86 = $env:CommonProgramFiles }

$ProtectedPaths = @(
    $env:SystemDrive, $env:windir, $env:ProgramFiles, ${env:ProgramFiles(x86)}, $env:ProgramW6432,
    $env:CommonProgramFiles, ${env:CommonProgramFiles(x86)}, $env:CommonProgramW6432, $env:ProgramData,
    (Join-Path $env:SystemDrive 'Users'), $env:PUBLIC
) | Where-Object { $_ } | ForEach-Object { $_.TrimEnd('\') }
$script:ProfileDirs = @()

$w = [regex]::Escape($env:windir)
$WinAllowedRx = @(
    "^$w\\(Temp|Prefetch|Downloaded Program Files|Installer)\\.+",
    "^$w\\(System32|SysWOW64)\\Macromed(\\.*)?$",
    "^$w\\(System32|SysWOW64)\\config\\systemprofile\\AppData\\.+",
    "^$w\\ServiceProfiles\\[^\\]+\\AppData\\.+"
)
function Test-WindowsAllowed {
    param([string]$Path)
    foreach ($rx in $WinAllowedRx) { if ($Path -match $rx) { return $true } }
    return $false
}

# True for anything this script must never delete: drive roots, system
# folders, profiles, AppData roots, personal-folder roots, and anything in
# the Windows folder except Adobe's own spots there.
function Test-Protected {
    param([string]$Path)
    if (-not $Path) { return $true }
    $p = $Path.Trim().Trim('"').TrimEnd('\')
    if (-not [IO.Path]::IsPathRooted($p)) { return $true }
    if ($p -match '^[A-Za-z]:$' -or $p -match '^\\\\[^\\]+\\[^\\]+$') { return $true }
    if ($ProtectedPaths -contains $p) { return $true }
    if ($script:ProfileDirs -contains $p) { return $true }
    if ($p -match '(?i)^[a-z]:\\(Program Files( \(x86\))?|ProgramData|Users|Windows)(\\Common Files)?$') { return $true }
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
# the service accounts (Adobe's services write there).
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

    # 3) cmd fallback
    if ($isDir) { cmd.exe /d /c "rd /s /q `"$full`"" 2>&1 | Out-Null } else { cmd.exe /d /c "del /f /q `"$full`"" 2>&1 | Out-Null }
    if (-not (Test-Path -LiteralPath $full)) { Write-Ok "Deleted (cmd) $full"; return }

    # 4) locked: queue for deletion at reboot, children first
    $targets = @()
    if ($isDir) {
        $targets += @(Get-ChildItem -LiteralPath $full -Recurse -Force -ErrorAction SilentlyContinue |
                      Sort-Object { $_.FullName.Length } -Descending | Select-Object -ExpandProperty FullName)
    }
    $targets += $full
    $queued = 0
    foreach ($t in $targets) { if ([Win32.PendingDelete]::MoveFileEx($t, $null, 4)) { $queued++ } }
    if ($queued -gt 0) {
        $script:RebootNeeded = $true
        Write-Bad "Locked - $queued item(s) queued for deletion at reboot: $full"
    } else {
        icacls.exe "$full" /reset /T /C /Q 2>&1 | Out-Null
        $script:Resistant.Add($full)
        Write-Bad "Still resistant: $full"
    }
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
        # Kill the whole tree, not just the wrapper, so nothing keeps running
        # while the forced cleanup deletes its files.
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

function Get-AdobeProcesses {
    param([switch]$ExceptServices)
    $svcPids = @{}
    if ($ExceptServices) {
        foreach ($s in @(Get-CimInstance Win32_Service -ErrorAction SilentlyContinue)) { if ($s.ProcessId) { $svcPids[[int]$s.ProcessId] = $true } }
    }
    foreach ($p in @(Get-CimInstance Win32_Process -ErrorAction SilentlyContinue)) {
        if ($p.ProcessId -eq $PID -or $p.ProcessId -le 4 -or $svcPids.ContainsKey([int]$p.ProcessId)) { continue }
        $path = [string]$p.ExecutablePath
        $hit = (($p.Name -replace '(?i)\.exe$', '') -match $AdobeProcRx) -or (Test-AdobePath $path)
        if (-not $hit -and $path) {
            try { if ([Diagnostics.FileVersionInfo]::GetVersionInfo($path).CompanyName -match '(?i)^\s*adobe') { $hit = $true } } catch { }
        }
        if ($hit) { $p }
    }
}

function Stop-AdobeProcesses {
    param([switch]$ExceptServices)
    $procs = @(Get-AdobeProcesses -ExceptServices:$ExceptServices)
    if (-not $procs.Count) { Write-Info 'none running'; return }
    foreach ($p in $procs) {
        if ($ScanOnly) { Write-Would "close $($p.Name) (PID $($p.ProcessId))"; continue }
        try { Stop-Process -Id $p.ProcessId -Force -ErrorAction Stop; Write-Ok "Closed $($p.Name) (PID $($p.ProcessId))" }
        catch { Write-Bad "Could not close $($p.Name): $($_.Exception.Message)" }
    }
    if (-not $ScanOnly) { Start-Sleep -Seconds 1 }
}

# ------------------------------------------------------ uninstall entries ----

function Get-AdobeUninstallEntries {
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
            $k.Close()
            if (-not $dn -and -not $us) { continue }
            if ("$dn $pub" -match $AdobeText -or (Test-AdobePath $us) -or $name -match $AdobeKeyRx) {
                $label = $dn; if (-not $label) { $label = $name }
                [pscustomobject]@{ Name = $label; Publisher = $pub; Key = "$root\$name"; KeyName = $name; Uninstall = $us; Quiet = $qs }
            }
        }
        $rk.Close()
    }
}

# Apps before the things they depend on; Creative Cloud itself goes last.
function Get-UninstallRank {
    param($Entry)
    $u = "$($Entry.Uninstall) $($Entry.Quiet)"
    if ($Entry.Name -match '(?i)^Adobe Creative Cloud$' -or $u -match '(?i)Creative Cloud Uninstaller') { return 5 }
    if ($Entry.Name -match '(?i)Refresh Manager|Genuine|Update Service|Acrobat Update|Adobe Update' -or $u -match '(?i)AdobeCleanUpUtility|AdobeGCClient') { return 4 }
    if ($u -match '(?i)\\HDBox\\' -and $u -match '(?i)--mode=2') { return 3 }   # CC internal components
    if ($u -match '(?i)\\HDBox\\') { return 1 }                                 # CC apps
    return 2                                                                    # MSI and everything else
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

function Invoke-AdobeUninstaller {
    param($Entry)
    $cmd = $Entry.Uninstall
    if ($Entry.Quiet) { $cmd = $Entry.Quiet }
    $guid = Get-MsiGuid "$cmd $($Entry.KeyName)"

    # MSI (Acrobat, Reader, Refresh Manager, AIR, ...)
    if ($guid -and ($cmd -match '(?i)msiexec' -or $Entry.KeyName -ieq $guid -or -not $cmd)) {
        $code = Invoke-MsiUninstall -Guid $guid
        if ($code -in 0, 1605, 1614, 3010, 1641) { Write-Ok "Uninstalled $($Entry.Name)" }
        elseif ($null -ne $code) { Write-Bad "msiexec returned $code for $($Entry.Name); the forced cleanup will handle it." }
        return
    }
    if (-not $cmd) { Write-Info "No uninstaller registered for $($Entry.Name); cleaning up directly."; return }

    $parts = Split-Command $cmd
    $exe = $parts[0]; $argLine = [string]$parts[1]; $style = 'Hidden'; $timeout = 600

    if ($cmd -match '(?i)\\HDBox\\') {
        # Creative Cloud app or component. Adobe's documented silent form is
        # HDBox\Setup.exe --uninstall=1 --sapCode --baseVersion --platform.
        $sap  = [regex]::Match($cmd, '(?i)--sapCode=([^\s"]+)').Groups[1].Value
        $ver  = [regex]::Match($cmd, '(?i)--productVersion=([^\s"]+)').Groups[1].Value
        $plat = [regex]::Match($cmd, '(?i)--productPlatform=([^\s"]+)').Groups[1].Value
        $setup = Join-Path $CommonX86 'Adobe\Adobe Desktop Common\HDBox\Setup.exe'
        if ($sap -and $ver -and $plat -and (Test-Path -LiteralPath $setup)) {
            $code = Start-AndWait -Exe $setup -Arguments "--uninstall=1 --sapCode=$sap --baseVersion=$ver --platform=$plat --deleteUserPreferences=true" -TimeoutSec 900
            for ($i = 0; $i -lt 15 -and (Test-RegKey $Entry.Key); $i++) { Start-Sleep -Seconds 1 }
            if (-not (Test-RegKey $Entry.Key)) { Write-Ok "Uninstalled $($Entry.Name)"; return }
            Write-Info "Setup.exe returned $code; trying the registered uninstaller."
        }
        $timeout = 900
    } elseif ($exe -match '(?i)Creative Cloud Uninstaller\.exe$') {
        $argLine = '-uninstall'; $style = 'Normal'   # can still ask for a click
    } elseif ($exe -match '(?i)AdobeCleanUpUtility\.exe$') {
        $timeout = 180                                # Genuine Service: no UI, no switches
    } elseif (-not $Entry.Quiet) {
        $leaf = [IO.Path]::GetFileName($exe).ToLowerInvariant()
        if ($leaf -match '^unins\d+\.exe$') { $argLine += ' /VERYSILENT /SUPPRESSMSGBOXES /NORESTART' }   # Inno Setup
        elseif ($leaf -match '^(uninst|uninstall)') { if ($argLine -notmatch '(^|\s)/S(\s|$)') { $argLine += ' /S' } }   # NSIS
        else { $style = 'Normal' }   # unknown: let any UI show rather than hang invisibly
    }

    if ([IO.Path]::IsPathRooted($exe) -and -not (Test-Path -LiteralPath $exe)) {
        Write-Info "Its uninstaller is already gone; cleaning up directly."
        return
    }
    $code = Start-AndWait -Exe $exe -Arguments $argLine.Trim() -Style $style -TimeoutSec $timeout
    for ($i = 0; $i -lt 30 -and (Test-RegKey $Entry.Key); $i++) { Start-Sleep -Seconds 1 }
    if (-not (Test-RegKey $Entry.Key)) { Write-Ok "Uninstalled $($Entry.Name)" }
    elseif ($null -ne $code) { Write-Bad "$($Entry.Name) is still registered (exit $code); the forced cleanup will handle it." }
}

# ------------------------------------------------- Adobe's cleaner tool ----

function Invoke-CleanerTool {
    param($Profiles)
    $url = 'https://swupmf.adobe.com/webfeed/CleanerTool/win/AdobeCreativeCloudCleanerTool.exe'
    if ($ScanOnly) { Write-Would "download Adobe's Creative Cloud Cleaner Tool and run it with --removeAll=ALL"; return }
    $dir = Join-Path $env:TEMP ('AppPurge-cct-' + [guid]::NewGuid().ToString('N').Substring(0, 8))
    New-Item -ItemType Directory -Path $dir -Force | Out-Null
    $exe = Join-Path $dir 'AdobeCreativeCloudCleanerTool.exe'
    try {
        [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
        Invoke-WebRequest -Uri $url -OutFile $exe -UseBasicParsing -TimeoutSec 180 -ErrorAction Stop
    } catch {
        Write-Bad "Could not download the Cleaner Tool ($($_.Exception.Message)); skipping it."
        Remove-Item -LiteralPath $dir -Recurse -Force -ErrorAction SilentlyContinue
        return
    }
    $sig = Get-AuthenticodeSignature -FilePath $exe
    if ($sig.Status -ne 'Valid' -or "$($sig.SignerCertificate.Subject)" -notmatch 'O="?Adobe') {
        Write-Bad "The download is not validly signed by Adobe ($($sig.Status)); not running it."
        Remove-Item -LiteralPath $dir -Recurse -Force -ErrorAction SilentlyContinue
        return
    }
    $code = Start-AndWait -Exe $exe -Arguments '--eulaAccepted=1 --removeAll=ALL' -Style 'Normal' -TimeoutSec 1200
    if ($null -ne $code) { Write-Info "Cleaner Tool finished (exit $code)." }
    # It writes its log into Documents; keep a copy with our log, then delete it.
    foreach ($p in @($Profiles)) {
        foreach ($docs in @((Join-Path $p.Dir 'Documents'), (Join-Path $p.Dir 'OneDrive\Documents'))) {
            $cl = Join-Path $docs 'Adobe Creative Cloud Cleaner Tool.log'
            if (Test-Path -LiteralPath $cl) {
                Copy-Item -LiteralPath $cl -Destination (Join-Path $env:TEMP "AppPurge-$Stamp-cct.log") -Force -ErrorAction SilentlyContinue
                Remove-Item -LiteralPath $cl -Force -ErrorAction SilentlyContinue
            }
        }
    }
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
        if ($pn -match $AdobeText) { $left += [pscustomobject]@{ Packed = $packed; Name = $pn; Guid = (Format-Guid (Convert-PackedGuid $packed)) } }
    }
    $pk.Close()
    if (-not $left.Count) { Write-Info 'none - Windows Installer has no Adobe products left'; return }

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
# Windows' own base classes: never deleted, only their Adobe handlers are.
$ShellBase = @('*', 'AllFilesystemObjects', 'Directory', 'Directory\Background', 'Folder', 'Drive', 'DesktopBackground',
               'Unknown', 'exefile', 'lnkfile', 'batfile', 'cmdfile', 'comfile', 'htmlfile', 'txtfile', 'InternetShortcut',
               'http', 'https', 'ftp', 'mailto', 'file', 'Network', 'Printers', 'LibraryFolder', 'UserLibraryFolder')

function Get-ClassesRoots {
    param($Profiles)
    $roots = @('HKEY_LOCAL_MACHINE\SOFTWARE\Classes', 'HKEY_LOCAL_MACHINE\SOFTWARE\WOW6432Node\Classes')
    foreach ($p in @($Profiles)) { if ($p.HasClasses) { $roots += "HKEY_USERS\$($p.Sid)_Classes" } }
    return @($roots | Where-Object { Test-RegKey $_ })
}

# 1) COM classes whose server lives in an Adobe folder.
function Find-AdobeClsids {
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
                if (Test-AdobePath (Get-SubValue $k $srv)) { $hit = $true; break }
            }
            if (-not $hit -and ((Get-SubValue $k 'ProgID') -match $AdobeProgIdRx)) { $hit = $true }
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

# 2) ProgIDs / protocols / Applications entries that belong to Adobe.
function Find-AdobeProgIds {
    param([string]$Root)
    $found = @()
    $rk = Open-RegKey $Root
    if (-not $rk) { return $found }
    foreach ($n in @($rk.GetSubKeyNames())) {
        if ($n.StartsWith('.') -or $ClassSkip -contains $n) { continue }
        $isAdobe = $n -match $AdobeProgIdRx
        if (-not $isAdobe) {
            $k = $null
            try { $k = $rk.OpenSubKey($n) } catch { }
            if (-not $k) { continue }
            try {
                $c = Get-SubValue $k 'CLSID'
                if ($c -and $script:RemovedClsids.Contains($c)) { $isAdobe = $true }
                elseif ($ShellBase -notcontains $n -and (Test-AdobePath (Get-SubValue $k 'shell\open\command'))) { $isAdobe = $true }
            } finally { $k.Close() }
        }
        if ($isAdobe -and $ShellBase -notcontains $n) {
            [void]$script:RemovedProgIds.Add($n)
            $found += "$Root\$n"
        }
    }
    $rk.Close()
    $ak = Open-RegKey "$Root\Applications"
    if ($ak) {
        foreach ($n in @($ak.GetSubKeyNames())) {
            if ($n -match $AdobeExeRx -or (Test-AdobePath (Get-SubValue $ak "$n\shell\open\command"))) { $found += "$Root\Applications\$n" }
        }
        $ak.Close()
    }
    return $found
}

# Handlers (context menu, property sheet, icon, preview, thumbnail, ...)
# that point at a removed COM class.
function Clear-Shellex {
    param([string]$Path, [int]$Depth = 0)
    $k = Open-RegKey $Path
    if (-not $k) { return }
    $subs = @($k.GetSubKeyNames())
    $del = @(); $recurse = @()
    foreach ($s in $subs) {
        $d = Get-SubValue $k $s
        if ($script:RemovedClsids.Contains($s) -or ($d -and $script:RemovedClsids.Contains($d)) -or $s -match $AdobeKeyRx) { $del += "$Path\$s" }
        elseif ($Depth -lt 2) { $recurse += "$Path\$s" }
    }
    $k.Close()
    foreach ($x in $del) { Remove-RegKey $x }
    foreach ($x in $recurse) { Clear-Shellex -Path $x -Depth ($Depth + 1) }
}

# Right-click verbs that run an Adobe program.
function Clear-ShellVerbs {
    param([string]$Path)
    $k = Open-RegKey "$Path\shell"
    if (-not $k) { return }
    $del = @()
    foreach ($v in @($k.GetSubKeyNames())) {
        $cmd = Get-SubValue $k "$v\command"
        $de  = Get-SubValue $k "$v\command" 'DelegateExecute'
        $ech = Get-SubValue $k $v 'ExplorerCommandHandler'
        if ($v -match $AdobeKeyRx -or (Test-AdobePath $cmd) -or ($de -and $script:RemovedClsids.Contains($de)) -or ($ech -and $script:RemovedClsids.Contains($ech))) {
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
            $hits = @($ol.GetSubKeyNames() | Where-Object { $_ -match $AdobeExeRx }); $ol.Close()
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
    # Type libraries that live in Adobe folders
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
                    foreach ($plat in 'win32', 'win64') { if (Test-AdobePath (Get-SubValue $vk "$lcid\$plat")) { $hit = $true } }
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
    # AppIDs of removed classes, or named after an Adobe program
    $ai = Open-RegKey "$Root\AppID"
    if ($ai) {
        $del = @($ai.GetSubKeyNames() | Where-Object { $script:RemovedAppIds.Contains($_) -or $script:RemovedClsids.Contains($_) -or $_ -match $AdobeExeRx })
        $ai.Close()
        foreach ($x in $del) { Remove-RegKey "$Root\AppID\$x" }
    }
}

# 4) Lists outside Classes that refer to COM classes / ProgIDs by ID.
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
        foreach ($keyList in "$cv\Explorer\ShellIconOverlayIdentifiers", "$cv\Explorer\Browser Helper Objects", "$b\Microsoft\Internet Explorer\Extensions") {
            $k = Open-RegKey $keyList
            if (-not $k) { continue }
            $del = @()
            foreach ($s in @($k.GetSubKeyNames())) {
                $d   = Get-SubValue $k $s
                $ext = Get-SubValue $k $s 'ClsidExtension'
                $exe = Get-SubValue $k $s 'Exec'
                if ($script:RemovedClsids.Contains($s) -or ($d -and $script:RemovedClsids.Contains($d)) -or
                    ($ext -and $script:RemovedClsids.Contains($ext)) -or (Test-AdobePath $exe) -or $s -match $AdobeKeyRx) { $del += "$keyList\$s" }
            }
            $k.Close()
            foreach ($x in $del) { Remove-RegKey $x }
        }
        # Office add-ins (Acrobat PDFMaker and friends)
        $off = Open-RegKey "$b\Microsoft\Office"
        if ($off) {
            $apps = @($off.GetSubKeyNames()); $off.Close()
            foreach ($a in $apps) {
                $ak = Open-RegKey "$b\Microsoft\Office\$a\Addins"
                if (-not $ak) { continue }
                $del = @($ak.GetSubKeyNames() | Where-Object { $_ -match $AdobeKeyRx -or $script:RemovedProgIds.Contains($_) }); $ak.Close()
                foreach ($x in $del) { Remove-RegKey "$b\Microsoft\Office\$a\Addins\$x" }
            }
        }
    }
}

# ------------------------------------------------- full registry sweep ----
# Walks a whole tree. Deletes keys named after Adobe or after a removed COM
# class, values whose NAME is an Adobe path (SharedDLLs, Installer\Folders,
# MUICache, compatibility stores, ...), and startup values that run Adobe.

function Invoke-RegistrySweep {
    param([string]$Root, [string[]]$Skip)
    $keys = New-Object System.Collections.Generic.List[string]
    $vals = New-Object System.Collections.Generic.List[object]
    $stack = New-Object System.Collections.Generic.Stack[string]
    $stack.Push($Root)
    $scanned = 0
    while ($stack.Count -gt 0) {
        $path = $stack.Pop()
        $k = Open-RegKey $path
        if (-not $k) { continue }
        $scanned++
        try {
            $isRun = $path -match '(?i)\\(Run|RunOnce|RunOnceEx|RunServices|RunServicesOnce|StartupApproved\\Run|StartupApproved\\Run32)$'
            foreach ($vn in @($k.GetValueNames())) {
                if (-not $vn) { continue }
                if ($script:RemovedClsids.Contains($vn) -or ($vn -match $LooksLikePath -and (Test-AdobePath $vn))) { $vals.Add(@($path, $vn)); continue }
                if ($isRun -and ($vn -match $AdobeText -or (Test-AdobePath ([string]$k.GetValue($vn))))) { $vals.Add(@($path, $vn)) }
            }
            $isAppPaths = $path -match '(?i)\\App Paths$'
            foreach ($sn in @($k.GetSubKeyNames())) {
                $child = "$path\$sn"
                if ($sn -match $AdobeKeyRx -or $script:RemovedClsids.Contains($sn)) { $keys.Add($child); continue }
                if ($isAppPaths) {
                    if ($sn -match $AdobeExeRx -or (Test-AdobePath (Get-SubValue $k $sn))) { $keys.Add($child) }
                    continue
                }
                $skipIt = $false
                foreach ($s in $Skip) { if ($child -ieq $s) { $skipIt = $true; break } }
                if (-not $skipIt) { $stack.Push($child) }
            }
        } catch { } finally { $k.Close() }
    }
    Write-Info "$Root - $scanned keys checked, $($keys.Count) key(s) and $($vals.Count) value(s) to remove"
    foreach ($x in $keys) { Remove-RegKey $x }
    foreach ($v in $vals) { if (Test-RegKey $v[0]) { Remove-RegValue $v[0] $v[1] } }
}

function Clear-PathVariable {
    param([string]$KeyPath)
    $k = Open-RegKey $KeyPath $true
    if (-not $k) { return }
    try {
        $raw = $k.GetValue('Path', $null, 'DoNotExpandEnvironmentNames')
        if (-not $raw) { return }
        $kind = $k.GetValueKind('Path')
        $parts = @(([string]$raw) -split ';')
        $keep = @($parts | Where-Object { -not (Test-AdobePath $_) })
        if ($keep.Count -eq $parts.Count) { return }
        $gone = @($parts | Where-Object { Test-AdobePath $_ }) -join '; '
        if ($ScanOnly) { Write-Would "remove from PATH ($KeyPath): $gone"; return }
        $k.SetValue('Path', ($keep -join ';'), $kind)
        Write-Ok "Removed from PATH ($KeyPath): $gone"
    } catch { Write-Bad "Could not update PATH in ${KeyPath}: $($_.Exception.Message)" } finally { $k.Close() }
}

# ------------------------------------------------------ drive sweep ----

function Get-HitClass {
    param([string]$Path, [bool]$IsDir)
    if ($Path.StartsWith($env:windir + '\', [StringComparison]::OrdinalIgnoreCase)) {
        if (Test-WindowsAllowed $Path) { return 'program' }
        return 'windows'
    }
    if (-not $IsDir -and $Path -match '(?i)\.(lnk|url)$') { return 'program' }   # shortcuts are never your work
    if ($Path -match '(?i)^[a-z]:\\(Program Files( \(x86\))?|ProgramData)\\') { return 'program' }
    if ($Path -match '(?i)^[a-z]:\\Users\\[^\\]+\\AppData\\') { return 'program' }
    foreach ($d in $script:ProfileDirs) { if ($Path.StartsWith("$d\AppData\", [StringComparison]::OrdinalIgnoreCase)) { return 'program' } }
    return 'personal'
}

function Find-AdobeFiles {
    $hits = New-Object System.Collections.Generic.List[object]
    $drives = @(Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=3' -ErrorAction SilentlyContinue | ForEach-Object { $_.DeviceID + '\' })
    $skip = @(
        (Join-Path $env:windir 'WinSxS'), (Join-Path $env:windir 'servicing'), (Join-Path $env:windir 'Installer'),
        (Join-Path $env:windir 'System32\DriverStore'), (Join-Path $env:windir 'SoftwareDistribution')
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
                if ($isDir -and $script:ProfileDirs -contains $fi.FullName) { $stack.Push($fi.FullName); continue }   # an account called "adobe..."
                if ($fi.Name -match $SweepRx) { $hits.Add([pscustomobject]@{ Path = $fi.FullName; IsDir = $isDir }); continue }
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
    Write-Host "`nAdobe removal" -ForegroundColor Yellow
    if ($ScanOnly) { Write-Host 'SCAN ONLY - nothing will be changed.' -ForegroundColor Green }
    Write-Host "Log: $LogFile" -ForegroundColor Gray

    $Profiles = @(Get-UserProfiles)
    $script:ProfileDirs = @($Profiles | ForEach-Object { $_.Dir })
    $odd = @($Profiles | Where-Object { (Split-Path $_.Dir -Leaf) -match $AdobeText } | ForEach-Object { [regex]::Escape($_.Dir) })
    if ($odd.Count) { $script:AdobeProfileRx = '(?i)(' + ($odd -join '|') + ')(?=\\|$)' }
    $SoftwareRoots = @(Get-SoftwareRoots -Profiles $Profiles)

    # --------------------------------------------------------- inventory ----
    Write-Step 'Inventory'
    $entries = @(Get-AdobeUninstallEntries -Profiles $Profiles | Sort-Object @{ Expression = { Get-UninstallRank $_ } }, Name)
    $appx = @()
    try {
        $appx = @(Get-AppxPackage -AllUsers -PackageTypeFilter Main, Bundle -ErrorAction SilentlyContinue |
                  Where-Object { $_.Name -match $AdobeText -or "$($_.Publisher)" -match 'O="?Adobe' } |
                  Sort-Object PackageFullName -Unique)
    } catch { }
    $services = @()
    foreach ($class in 'Win32_Service', 'Win32_SystemDriver') {
        $services += @(Get-CimInstance -ClassName $class -ErrorAction SilentlyContinue | Where-Object {
            $_.Name -match $AdobeSvcRx -or "$($_.DisplayName)" -match $AdobeText -or (Test-AdobePath ([string]$_.PathName))
        })
    }
    $tasks = @(Get-ScheduledTask -ErrorAction SilentlyContinue | Where-Object {
        $t = $_
        "$($t.TaskName) $($t.TaskPath)" -match $AdobeText -or
        @($t.Actions | Where-Object { (Test-AdobePath ([string]$_.Execute)) -or "$($_.Execute)" -match $AdobeText }).Count -gt 0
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
        Write-Host "`nThis removes ALL Adobe software and deletes its files, settings and registry entries" -ForegroundColor Yellow
        Write-Host 'for every user on this PC. Save your work and close Adobe apps first.' -ForegroundColor Yellow
        if ($IncludePersonalFiles) { Write-Host '-IncludePersonalFiles: Adobe-named files in Documents, Desktop, other drives etc. will be DELETED too.' -ForegroundColor Red }
        $confirm = Read-Host 'Type YES to continue'
        if ($confirm -cne 'YES') { Write-Host 'Aborted - nothing was changed.' -ForegroundColor Green; return }
    }

    # ---------------------------------------------- 1) close Adobe apps ----
    Write-Step 'Closing Adobe apps'
    Stop-AdobeProcesses -ExceptServices   # services stay up for the uninstallers

    # ------------------------------------------------- 2) uninstallers ----
    Write-Step 'Running Adobe uninstallers'
    if (-not $entries.Count) { Write-Info 'none registered' }
    foreach ($e in $entries) {
        if ($ScanOnly) { Write-Would "uninstall $($e.Name)"; continue }
        if (-not (Test-RegKey $e.Key)) { Write-Info "$($e.Name) - already gone"; continue }
        Write-Host "  $($e.Name)" -ForegroundColor White
        Invoke-AdobeUninstaller -Entry $e
        Start-Sleep -Seconds 2
    }

    # ------------------------------------------------- 3) cleaner tool ----
    if (-not $SkipCleanerTool) {
        Write-Step "Adobe Creative Cloud Cleaner Tool"
        Invoke-CleanerTool -Profiles $Profiles
    }

    # ---------------------------------------- 4) services and processes ----
    Write-Step 'Removing Adobe services and drivers'
    $services = @()
    foreach ($class in 'Win32_Service', 'Win32_SystemDriver') {
        $services += @(Get-CimInstance -ClassName $class -ErrorAction SilentlyContinue | Where-Object {
            $_.Name -match $AdobeSvcRx -or "$($_.DisplayName)" -match $AdobeText -or (Test-AdobePath ([string]$_.PathName))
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

    Write-Step 'Closing anything Adobe still running'
    Stop-AdobeProcesses

    # ------------------------------------------------ 5) scheduled tasks ----
    Write-Step 'Removing Adobe scheduled tasks'
    $tasks = @(Get-ScheduledTask -ErrorAction SilentlyContinue | Where-Object {
        $t = $_
        "$($t.TaskName) $($t.TaskPath)" -match $AdobeText -or
        @($t.Actions | Where-Object { (Test-AdobePath ([string]$_.Execute)) -or "$($_.Execute)" -match $AdobeText }).Count -gt 0
    })
    if (-not $tasks.Count) { Write-Info 'none left' }
    foreach ($t in $tasks) {
        if ($ScanOnly) { Write-Would "delete task $($t.TaskPath)$($t.TaskName)"; continue }
        try { Unregister-ScheduledTask -TaskName $t.TaskName -TaskPath $t.TaskPath -Confirm:$false -ErrorAction Stop; Write-Ok "Deleted task $($t.TaskPath)$($t.TaskName)" }
        catch { $script:Resistant.Add("task: $($t.TaskPath)$($t.TaskName)"); Write-Bad "Could not delete task $($t.TaskName): $($_.Exception.Message)" }
    }
    # Empty task folders named after Adobe
    try {
        $sched = New-Object -ComObject Schedule.Service
        $sched.Connect()
        $rootFolder = $sched.GetFolder('\')
        foreach ($f in @($rootFolder.GetFolders(0))) {
            if ($f.Name -match $AdobeText -and $f.GetTasks(1).Count -eq 0 -and $f.GetFolders(0).Count -eq 0) {
                if ($ScanOnly) { Write-Would "delete task folder $($f.Path)" }
                else { try { $rootFolder.DeleteFolder($f.Name, 0); Write-Ok "Deleted task folder $($f.Path)" } catch { } }
            }
        }
    } catch { }

    # -------------------------------------------------- 6) Store apps ----
    Write-Step 'Removing Adobe Store packages'
    try {
        $appx = @(Get-AppxPackage -AllUsers -PackageTypeFilter Main, Bundle -ErrorAction SilentlyContinue |
                  Where-Object { $_.Name -match $AdobeText -or "$($_.Publisher)" -match 'O="?Adobe' } |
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
        foreach ($pp in @(Get-AppxProvisionedPackage -Online -ErrorAction SilentlyContinue | Where-Object { "$($_.DisplayName) $($_.PackageName)" -match $AdobeText })) {
            if ($ScanOnly) { Write-Would "deprovision $($pp.DisplayName)"; continue }
            try { Remove-AppxProvisionedPackage -Online -PackageName $pp.PackageName -ErrorAction Stop | Out-Null; Write-Ok "Deprovisioned $($pp.DisplayName)" }
            catch { Write-Bad "Could not deprovision $($pp.DisplayName): $($_.Exception.Message)" }
        }
    } catch { Write-Bad "Store package cleanup failed: $($_.Exception.Message)" }

    # ----------------------------------------------- 7) Adobe PDF printer ----
    Write-Step 'Removing the Adobe PDF printer'
    if (Get-Command Get-Printer -ErrorAction SilentlyContinue) {
        $printers = @(Get-Printer -ErrorAction SilentlyContinue | Where-Object { "$($_.Name) $($_.DriverName) $($_.PortName)" -match $AdobeText })
        $ports    = @(Get-PrinterPort -ErrorAction SilentlyContinue | Where-Object { $_.Name -match $AdobeText })
        $drivers  = @(Get-PrinterDriver -ErrorAction SilentlyContinue | Where-Object { $_.Name -match $AdobeText -or "$($_.Manufacturer)" -match $AdobeText })
        if (-not ($printers.Count + $ports.Count + $drivers.Count)) { Write-Info 'none' }
        foreach ($p in $printers) {
            if ($ScanOnly) { Write-Would "remove printer $($p.Name)"; continue }
            try { Remove-Printer -Name $p.Name -ErrorAction Stop; Write-Ok "Removed printer $($p.Name)" } catch { Write-Bad "Printer $($p.Name): $($_.Exception.Message)" }
        }
        if (-not $ScanOnly -and ($ports.Count -or $drivers.Count)) {
            Restart-Service -Name Spooler -Force -ErrorAction SilentlyContinue   # releases the port monitor and driver files
            Start-Sleep -Seconds 2
        }
        foreach ($p in $ports) {
            if ($ScanOnly) { Write-Would "remove printer port $($p.Name)"; continue }
            try { Remove-PrinterPort -Name $p.Name -ErrorAction Stop; Write-Ok "Removed port $($p.Name)" } catch { Write-Bad "Port $($p.Name): $($_.Exception.Message)" }
        }
        foreach ($d in $drivers) {
            if ($ScanOnly) { Write-Would "remove printer driver $($d.Name)"; continue }
            try { Remove-PrinterDriver -Name $d.Name -RemoveFromDriverStore -ErrorAction Stop; Write-Ok "Removed driver $($d.Name)" }
            catch { try { Remove-PrinterDriver -Name $d.Name -ErrorAction Stop; Write-Ok "Removed driver $($d.Name)" } catch { Write-Bad "Driver $($d.Name): $($_.Exception.Message)" } }
        }
    } else { Write-Info 'print management cmdlets not available; skipped' }

    # ------------------------------------------------ 8) firewall rules ----
    Write-Step 'Removing Adobe firewall rules'
    try {
        $rules = @(Get-NetFirewallRule -ErrorAction SilentlyContinue | Where-Object { "$($_.DisplayName) $($_.Group) $($_.Description)" -match $AdobeText })
        $filters = @(Get-NetFirewallApplicationFilter -All -ErrorAction SilentlyContinue | Where-Object { Test-AdobePath ([string]$_.Program) })
        if ($filters.Count) { $rules += @($filters | Get-NetFirewallRule -ErrorAction SilentlyContinue) }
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
    Write-Step 'Deleting Adobe program folders and user data'
    $folders = New-Object System.Collections.Generic.List[string]
    foreach ($root in @($env:ProgramFiles, ${env:ProgramFiles(x86)}, $env:ProgramW6432, $env:CommonProgramFiles,
                        ${env:CommonProgramFiles(x86)}, $env:CommonProgramW6432, $env:ProgramData)) {
        if ($root) { foreach ($n in 'Adobe', 'Macromed', 'Macromedia') { $folders.Add((Join-Path $root $n)) } }
    }
    foreach ($sys in 'System32', 'SysWOW64') {
        $folders.Add((Join-Path $env:windir "$sys\Macromed"))
        foreach ($sub in 'Local\Adobe', 'Roaming\Adobe', 'LocalLow\Adobe', 'Roaming\Macromedia') {
            $folders.Add((Join-Path $env:windir "$sys\config\systemprofile\AppData\$sub"))
        }
    }
    foreach ($p in $Profiles) {
        foreach ($sub in 'Adobe', 'Macromedia') {
            $folders.Add((Join-Path $p.Local $sub)); $folders.Add((Join-Path $p.Roaming $sub)); $folders.Add((Join-Path $p.LocalLow $sub))
        }
    }
    $any = $false
    foreach ($f in ($folders | Select-Object -Unique)) {
        if (Test-Path -LiteralPath $f) { $any = $true; Remove-ItemForcefully -Path $f }
    }
    if (-not $any) { Write-Info 'none present' }

    Write-Step 'Deleting Adobe shortcuts'
    $shell = $null
    try { $shell = New-Object -ComObject WScript.Shell } catch { }
    $places = @((Join-Path $env:ProgramData 'Microsoft\Windows\Start Menu\Programs'), (Join-Path $env:PUBLIC 'Desktop'))
    foreach ($p in $Profiles) {
        $places += (Join-Path $p.Roaming 'Microsoft\Windows\Start Menu\Programs')
        $places += (Join-Path $p.Roaming 'Microsoft\Internet Explorer\Quick Launch')
        $places += (Join-Path $p.Dir 'Desktop')
        $places += (Join-Path $p.Dir 'OneDrive\Desktop')
    }
    $any = $false
    foreach ($place in $places) {
        if (-not (Test-Path -LiteralPath $place)) { continue }
        foreach ($lnk in @(Get-ChildItem -LiteralPath $place -Filter '*.lnk' -Recurse -Force -ErrorAction SilentlyContinue)) {
            $target = ''
            if ($shell) { try { $target = $shell.CreateShortcut($lnk.FullName).TargetPath } catch { } }
            if ($lnk.Name -match $SweepRx -or (Test-AdobePath $target)) { $any = $true; Remove-ItemForcefully -Path $lnk.FullName }
        }
        foreach ($d in @(Get-ChildItem -LiteralPath $place -Directory -Recurse -Force -ErrorAction SilentlyContinue | Where-Object { $_.Name -match $SweepRx })) {
            if (Test-Path -LiteralPath $d.FullName) { $any = $true; Remove-ItemForcefully -Path $d.FullName }
        }
    }
    if (-not $any) { Write-Info 'none' }

    # --------------------------------------------------- 11) registry ----
    Write-Step 'Registry: Adobe keys and uninstall entries'
    foreach ($b in $SoftwareRoots) {
        foreach ($n in 'Adobe', 'Macromedia', 'Policies\Adobe', 'Policies\Macromedia',
                       'Google\Chrome\Extensions\efaidnbmnnnibpcajpcglclefindmkaj',
                       'Microsoft\Edge\Extensions\elhekieabhbkpmcefcoobjddigjcaadp') {
            Remove-RegKey "$b\$n"
        }
    }
    foreach ($e in @(Get-AdobeUninstallEntries -Profiles $Profiles)) { Remove-RegKey $e.Key }

    Write-Step 'Registry: startup entries and App Paths'
    foreach ($b in $SoftwareRoots) {
        foreach ($rk in 'Run', 'RunOnce', 'Explorer\StartupApproved\Run', 'Explorer\StartupApproved\Run32') {
            $path = "$b\Microsoft\Windows\CurrentVersion\$rk"
            $k = Open-RegKey $path
            if (-not $k) { continue }
            $hits = @($k.GetValueNames() | Where-Object { $_ -and ($_ -match $AdobeText -or (Test-AdobePath ([string]$k.GetValue($_)))) })
            $k.Close()
            foreach ($h in $hits) { Remove-RegValue $path $h }
        }
        $ap = "$b\Microsoft\Windows\CurrentVersion\App Paths"
        $k = Open-RegKey $ap
        if ($k) {
            $del = @($k.GetSubKeyNames() | Where-Object { $_ -match $AdobeExeRx -or (Test-AdobePath (Get-SubValue $k $_)) })
            $k.Close()
            foreach ($x in $del) { Remove-RegKey "$ap\$x" }
        }
    }

    Write-Step 'Registry: COM classes, file types, context menus, shell extensions'
    $classRoots = @(Get-ClassesRoots -Profiles $Profiles)
    $del = @()
    foreach ($r in $classRoots) { $del += @(Find-AdobeClsids -Root $r) }
    foreach ($r in $classRoots) { $del += @(Find-AdobeProgIds -Root $r) }
    Write-Info "$($script:RemovedClsids.Count) COM class(es) and $($script:RemovedProgIds.Count) ProgID(s) belong to Adobe"
    foreach ($x in $del) { Remove-RegKey $x }
    foreach ($r in $classRoots) { Clear-ClassReferences -Root $r }
    Clear-ClsidLists -SoftwareRoots $SoftwareRoots

    Write-Step 'Registry: PATH entries'
    Clear-PathVariable 'HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\Session Manager\Environment'
    foreach ($p in $Profiles) { if ($p.HasHive) { Clear-PathVariable "HKEY_USERS\$($p.Sid)\Environment" } }

    if (-not $SkipDeepScan) {
        Write-Step 'Registry: full sweep for anything else Adobe left (takes a few minutes)'
        $hklmSkip = @(
            'HKEY_LOCAL_MACHINE\SOFTWARE\Classes', 'HKEY_LOCAL_MACHINE\SOFTWARE\WOW6432Node\Classes',
            'HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Installer\UserData',
            'HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing',
            'HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\SideBySide',
            'HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows Defender',
            'HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows Defender'
        )
        Invoke-RegistrySweep -Root 'HKEY_LOCAL_MACHINE\SOFTWARE' -Skip $hklmSkip
        Invoke-RegistrySweep -Root 'HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\EventLog' -Skip @()
        foreach ($b in @($SoftwareRoots | Where-Object { $_ -like 'HKEY_USERS\*' })) {
            Invoke-RegistrySweep -Root $b -Skip @("$b\Classes")
        }
    }

    # ------------------------------------------------ 12) credentials ----
    Write-Step 'Credential Manager (this account)'
    $creds = @()
    foreach ($line in @(cmdkey.exe /list 2>$null)) {
        if ($line -match '^\s*Target:\s*(.+)$') { $tgt = $Matches[1].Trim(); if ($tgt -match $AdobeText) { $creds += $tgt } }
    }
    if (-not $creds.Count) { Write-Info 'none' }
    foreach ($c in $creds) {
        if ($ScanOnly) { Write-Would "delete saved credential $c"; continue }
        cmdkey.exe "/delete:$c" 2>&1 | Out-Null
        if ($LASTEXITCODE -eq 0) { Write-Ok "Deleted credential $c" } else { Write-Bad "Could not delete credential $c" }
    }

    # ------------------------------------------------ 13) drive sweep ----
    if (-not $SkipDeepScan) {
        Write-Step 'Sweeping every drive for Adobe files and folders (this can take a while)'
        $hits = @(Find-AdobeFiles)
        Write-Info "$($hits.Count) match(es)"
        $selfDir = ''; if ($PSScriptRoot) { $selfDir = $PSScriptRoot.TrimEnd('\') }
        $ordered = @($hits | Where-Object { $_.IsDir } | Sort-Object { $_.Path.Length }) + @($hits | Where-Object { -not $_.IsDir })
        foreach ($h in $ordered) {
            $full = $h.Path
            if (-not (Test-Path -LiteralPath $full)) { continue }   # went with its parent
            if ($full -ieq $PSCommandPath -or $full -like "$env:TEMP\AppPurge-*") { continue }
            if ($selfDir -and ($selfDir -ieq $full -or $selfDir.StartsWith("$full\", [StringComparison]::OrdinalIgnoreCase) -or
                               $full.StartsWith("$selfDir\", [StringComparison]::OrdinalIgnoreCase))) { continue }   # this script and its folder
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

    # ---------------------------------------------- 14) hosts file ----
    $hostsFile = Join-Path $env:windir 'System32\drivers\etc\hosts'
    if (Test-Path -LiteralPath $hostsFile) {
        foreach ($line in @(Get-Content -LiteralPath $hostsFile -ErrorAction SilentlyContinue)) {
            if ($line -notmatch '^\s*#' -and $line -match $AdobeText) { $script:HostsLines.Add($line.Trim()) }
        }
    }

    # ------------------------------------------------------- summary ----
    Write-Step 'Summary'
    $report = New-Object System.Collections.Generic.List[string]
    $report.Add("Adobe removal report - $(Get-Date)")
    $report.Add("Computer: $env:COMPUTERNAME   Mode: $(if ($ScanOnly) { 'scan only' } else { 'removal' })")
    $report.Add('')
    if ($ScanOnly) { $report.Add("Would remove: $($script:Would) item(s)") } else { $report.Add("Removed: $($script:Removed) item(s)") }
    if ($script:Resistant.Count) {
        $report.Add(''); $report.Add('COULD NOT BE REMOVED:')
        foreach ($x in $script:Resistant) { $report.Add("  $x") }
    }
    if ($script:Review.Count) {
        $report.Add(''); $report.Add('Adobe-named items in personal locations (NOT deleted - may be your own work;')
        $report.Add('rerun with -IncludePersonalFiles to delete them, or delete by hand):')
        foreach ($x in $script:Review) { $report.Add("  $x") }
    }
    if ($script:WinSkipped.Count) {
        $report.Add(''); $report.Add('Adobe-named items inside the Windows folder (left alone):')
        foreach ($x in $script:WinSkipped) { $report.Add("  $x") }
    }
    if ($script:HostsLines.Count) {
        $report.Add(''); $report.Add("hosts file lines mentioning Adobe (left alone - edit $hostsFile if you want them gone):")
        foreach ($x in $script:HostsLines) { $report.Add("  $x") }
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
