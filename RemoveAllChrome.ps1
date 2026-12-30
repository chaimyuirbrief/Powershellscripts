#Requires -Version 5.1
#Requires -RunAsAdministrator

<#
.SYNOPSIS
    Removes Google Chrome from a Windows PC for every user, then hunts down and
    deletes what it left behind: caches, profiles, folders, registry keys,
    services, tasks, file associations, firewall rules and installer records.

.DESCRIPTION
    Covers Chrome Stable, Beta, Dev and Canary, machine-wide and per-user
    installs, setup.exe and enterprise MSI installs, and web apps (PWAs)
    installed through Chrome.

    In this order:

      1. Closes Chrome.
      2. Runs Chrome's own uninstallers silently (MSI first, then setup.exe).
      3. Force-removes what survived: services, scheduled tasks, processes,
         firewall rules, Windows Installer records.
      4. Deletes the program folders and every user's Chrome data, for every
         account on the PC (signed-out accounts too) and the service accounts.
      5. Clears the caches and traces Chrome leaves OUTSIDE its own folders:
         download/unpack folders in Temp, SystemTemp and Program Files,
         relocated cache/profile folders (set by policy or by a shortcut),
         prefetch files, jump lists, Windows Search icons, crash dumps, error
         reports and the DNS cache.
      6. Registry: Chrome keys and policies in HKLM and every user hive,
         uninstall and startup entries, App Paths, default-browser choices,
         file types, COM classes; then a walk of the Software keys for the rest.
      7. Sweeps every fixed drive for Chrome installers, portable copies and
         Chrome folders of deleted accounts.

    THIS DELETES bookmarks, history, saved passwords, passkeys, cookies and
    extensions of every user. Anything not synced to a Google account is gone.
    Files people downloaded with Chrome are not touched.

    Left alone on purpose:
      - Other Google programs (Drive, Earth, Chrome Remote Desktop, ...). They
        share Google Update with Chrome, so the updater is removed only when no
        other Google program is installed.
      - Edge, Brave and other Chromium browsers, and apps built on Electron.
        Nothing is matched on the bare word "chrome", which they all contain.
      - Native messaging registrations under Google\Chrome. They belong to
        other programs (password managers, ...) and other browsers read them.

    Locked files are queued for deletion at the next reboot. A transcript and a
    report are written to %TEMP% (the paths are printed at the end).

.PARAMETER ScanOnly
    Find and list everything that would be removed. Changes nothing.
    Run this first.

.PARAMETER IncludePersonalFiles
    Also delete Chrome installers and Chrome Portable folders found in personal
    locations (Downloads, Desktop, other drives, ...). Otherwise only listed.

.PARAMETER SkipDeepScan
    Skip the slow parts: the whole-drive sweep and the full registry walk.
    The known locations are still cleaned.

.PARAMETER Force
    No confirmation and no reboot prompt (for unattended use).

.EXAMPLE
    .\RemoveAllChrome.ps1 -ScanOnly
    See everything it found, change nothing.

.EXAMPLE
    .\RemoveAllChrome.ps1
    Remove Chrome and all of its data, after typing YES.

.EXAMPLE
    .\RemoveAllChrome.ps1 -IncludePersonalFiles -Force
    Same, plus leftover installers in Downloads etc., no prompts.
#>

[CmdletBinding()]
param(
    [switch]$ScanOnly,
    [switch]$IncludePersonalFiles,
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
# Log names deliberately do not contain "chrome", so the cleanup never eats them.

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
$script:CustomDirs   = New-Object System.Collections.Generic.List[string]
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
# "chrome" alone is never a match: Electron apps ship chrome_100_percent.pak,
# Firefox profiles have a "chrome" folder, Chrome Remote Desktop is a separate
# product. Everything here is anchored to Google's own names and folders.

$Channels = @('Chrome', 'Chrome Beta', 'Chrome Dev', 'Chrome SxS')
$ChromePathRx  = '(?i)\\Google\\Chrome( Beta| Dev| SxS)?(\\|"|\s*$)'
$UpdaterPathRx = '(?i)\\Google\\(Update|GoogleUpdater|CrashReports)(\\|"|\s*$)'
# Names of uninstall entries, startup values, shortcuts, firewall rules
$NameRx = '(?i)^(Google Chrome( Beta| Dev| Canary| SxS)?|GoogleChromeAutoLaunch.*)$'
# A string that looks like a file path (for registry value names)
$LooksLikePath = '(?i)^("?[a-z]:\\|\\\\|%[a-z_]+%)'
# Per-user installs add a suffix: ChromeHTML.ABCDEFGHIJ..., Google Chrome.ABCDEFGHIJ...
$ProgIdRx = '(?i)^Chrome(B|D|SS)?(HTML?|PDF)(\.[A-Z0-9]+)?$'
$ExeRx    = '(?i)^chrome(_proxy)?\.exe$'
$ClientRx = '(?i)^Google Chrome( Beta| Dev| Canary| SxS)?(\.[A-Z0-9]+)?$'
$KeyRx    = '(?i)^(chrome(_proxy)?\.exe|Google Chrome( Beta| Dev| Canary| SxS)?(\.[A-Z0-9]+)?|Chrome(B|D|SS)?(HTML?|PDF)(\.[A-Z0-9]+)?)$'
# Application IDs Windows files notifications, jump lists and icons under
$AumidRx  = '(?i)^Chrome(Beta|Dev|Canary)?([._].+)?$'
# Folders Chrome unpacks downloads and updates into
$UnpackRx = '(?i)^(chrome_(BITS|url_fetcher|drag|(\w*)Unpacker)(_.*|\d.*)?|chrome_installer.*\.log|GoogleChrome.*|ChromeSetup.*)$'
# Chrome installers and portable copies, for the drive sweep
$InstallerRx = '(?i)^(ChromeSetup|ChromeStandaloneSetup|GoogleChromeStandaloneEnterprise|GoogleChromeEnterpriseBundle|GoogleChrome(Beta|Dev)?StandaloneEnterprise|GoogleChromePortable)[^\\]*\.(exe|msi|zip)$'
$PortableRx  = '(?i)^GoogleChromePortable(Beta|Dev|64)?$'

# Google Update's IDs for Chrome's channels and for itself
$ChromeAppGuids = @(
    '{8A69D345-D564-463C-AFF1-A69D9E530F96}',   # Stable
    '{8237E44A-0054-442C-B6B6-EA0509993955}',   # Beta
    '{401C381F-E0DE-4B85-8BD8-3F3F14FBDA57}',   # Dev
    '{4EA16AC7-FD5A-47C3-875B-DBF4A2008C20}',   # Canary
    '{4DC8B4CA-1BDA-483E-B5FA-D3C12E15B62D}',   # old shared binaries
    '{FDA71E6F-AC4C-4A00-8B70-9958A68906BF}'    # old app launcher
)
$UpdaterAppGuids = @('{430FD4D0-B729-4F61-AA34-91526481799D}', '{44FC7FE2-65CE-487C-93F4-EDEE46EEAAAB}')

# These widen to include Google Update once it is known nothing else needs it.
$script:RemoveUpdater = $false
$script:SvcRx = '(?i)^GoogleChrome(Beta|Dev|Canary)?ElevationService'
$script:MsiRx = '(?i)^Google Chrome( Beta| Dev)?$'

function Enable-UpdaterRemoval {
    $script:RemoveUpdater = $true
    $script:SvcRx = '(?i)^(GoogleChrome(Beta|Dev|Canary)?ElevationService|gupdatem?$|GoogleUpdater(Internal)?Service)'
    $script:MsiRx = '(?i)^Google (Chrome( Beta| Dev)?|Update Helper)$'
}

function Test-ChromePath {
    param([string]$Text)
    if (-not $Text) { return $false }
    if ($Text -match $ChromePathRx) { return $true }
    return ($script:RemoveUpdater -and $Text -match $UpdaterPathRx)
}

# ------------------------------------------------------------ safety net ----

$ProtectedPaths = @(
    $env:SystemDrive, $env:windir, $env:ProgramFiles, ${env:ProgramFiles(x86)}, $env:ProgramW6432,
    $env:CommonProgramFiles, ${env:CommonProgramFiles(x86)}, $env:CommonProgramW6432, $env:ProgramData,
    (Join-Path $env:SystemDrive 'Users'), $env:PUBLIC
) | Where-Object { $_ } | ForEach-Object { $_.TrimEnd('\') }
$script:ProfileDirs = @()

$w = [regex]::Escape($env:windir)
$WinAllowedRx = @(
    "^$w\\(Temp|SystemTemp|Prefetch|Installer)\\.+",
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
# the Windows folder except the few spots where Chrome leaves things.
function Test-Protected {
    param([string]$Path)
    if (-not $Path) { return $true }
    $p = $Path.Trim().Trim('"').TrimEnd('\')
    if (-not [IO.Path]::IsPathRooted($p)) { return $true }
    if ($p -match '^[A-Za-z]:$' -or $p -match '^\\\\[^\\]+\\[^\\]+$') { return $true }
    if ($ProtectedPaths -contains $p) { return $true }
    # Google's own folder is shared with Drive, Earth, ...: only ever removed
    # when empty (Remove-EmptyFolder), never as a tree.
    if ($p -match '(?i)\\Google$') { return $true }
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
# the service accounts (the updater runs as SYSTEM).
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

function Get-ChromeProcesses {
    param([switch]$ExceptServices)
    $svcPids = @{}
    if ($ExceptServices) {
        foreach ($s in @(Get-CimInstance Win32_Service -ErrorAction SilentlyContinue)) { if ($s.ProcessId) { $svcPids[[int]$s.ProcessId] = $true } }
    }
    foreach ($p in @(Get-CimInstance Win32_Process -ErrorAction SilentlyContinue)) {
        if ($p.ProcessId -eq $PID -or $p.ProcessId -le 4 -or $svcPids.ContainsKey([int]$p.ProcessId)) { continue }
        if (Test-ChromePath ([string]$p.ExecutablePath)) { $p }
    }
}

function Stop-ChromeProcesses {
    param([switch]$ExceptServices)
    $procs = @(Get-ChromeProcesses -ExceptServices:$ExceptServices)
    if (-not $procs.Count) { Write-Info 'none running'; return }
    foreach ($p in $procs) {
        if ($ScanOnly) { Write-Would "close $($p.Name) (PID $($p.ProcessId))"; continue }
        try { Stop-Process -Id $p.ProcessId -Force -ErrorAction Stop; Write-Ok "Closed $($p.Name) (PID $($p.ProcessId))" }
        catch {
            # Chrome's child processes exit by themselves once the parent is gone.
            if (Get-Process -Id $p.ProcessId -ErrorAction SilentlyContinue) { Write-Bad "Could not close $($p.Name): $($_.Exception.Message)" }
        }
    }
    if (-not $ScanOnly) { Start-Sleep -Seconds 1 }
}

# ------------------------------------------------------ uninstall entries ----

function Get-AllUninstallEntries {
    param($Profiles)
    $roots = @(@{ Path = 'HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall'; Sid = '' },
               @{ Path = 'HKEY_LOCAL_MACHINE\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall'; Sid = '' })
    foreach ($p in @($Profiles)) { if ($p.HasHive) { $roots += @{ Path = "HKEY_USERS\$($p.Sid)\Software\Microsoft\Windows\CurrentVersion\Uninstall"; Sid = $p.Sid } } }
    foreach ($root in $roots) {
        $rk = Open-RegKey $root.Path
        if (-not $rk) { continue }
        foreach ($name in @($rk.GetSubKeyNames())) {
            $k = $null
            try { $k = $rk.OpenSubKey($name) } catch { }
            if (-not $k) { continue }
            $dn = [string]$k.GetValue('DisplayName'); $us = [string]$k.GetValue('UninstallString')
            $e = [pscustomobject]@{
                Name = $(if ($dn) { $dn } else { $name }); Publisher = [string]$k.GetValue('Publisher')
                Key = "$($root.Path)\$name"; KeyName = $name; Sid = $root.Sid
                Uninstall = $us; Quiet = [string]$k.GetValue('QuietUninstallString')
                IsWebApp = ($us -match '(?i)--uninstall-app-id=')
            }
            $k.Close()
            if ($dn -or $us) { $e }
        }
        $rk.Close()
    }
}

function Test-ChromeEntry {
    param($Entry)
    return ($Entry.Name -match $script:MsiRx -or $Entry.Name -match $NameRx -or
            (Test-ChromePath $Entry.Uninstall) -or (Test-ChromePath $Entry.Quiet))
}

function Get-ChromeUninstallEntries {
    param($Profiles)
    foreach ($e in @(Get-AllUninstallEntries -Profiles $Profiles)) { if (Test-ChromeEntry $e) { $e } }
}

# Other Google programs on this PC. They share Google Update with Chrome.
function Get-OtherGoogleProducts {
    param($Profiles, [string[]]$SoftwareRoots)
    $found = @()
    foreach ($e in @(Get-AllUninstallEntries -Profiles $Profiles)) {
        if ($e.Publisher -match '(?i)^Google( LLC| Inc\.?|, Inc\.?)?$' -and $e.Name -ne 'Google Update Helper' -and -not (Test-ChromeEntry $e)) { $found += $e.Name }
    }
    foreach ($b in $SoftwareRoots) {
        $k = Open-RegKey "$b\Google\Update\Clients"
        if (-not $k) { continue }
        foreach ($g in @($k.GetSubKeyNames())) {
            if ($ChromeAppGuids -contains $g -or $UpdaterAppGuids -contains $g) { continue }
            $ver = Get-SubValue $k $g 'pv'
            if (-not $ver -or $ver -eq '0.0.0.0') { continue }   # stale registration
            $n = Get-SubValue $k $g 'name'
            $found += $(if ($n) { $n } else { "Google app $g" })
        }
        $k.Close()
    }
    return @($found | Sort-Object -Unique)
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

function Invoke-ChromeUninstaller {
    param($Entry, [string]$MySid)
    if ($Entry.IsWebApp) { Write-Info "$($Entry.Name) is a Chrome web app; it goes with Chrome."; return }
    if ($Entry.Sid -and $Entry.Sid -ne $MySid) {
        # A per-user uninstaller only knows the account it runs as.
        Write-Info "$($Entry.Name) belongs to another account; cleaning up directly."
        return
    }
    $cmd = $Entry.Uninstall
    if ($Entry.Quiet) { $cmd = $Entry.Quiet }
    $guid = Get-MsiGuid "$cmd $($Entry.KeyName)"
    if ($guid -and ($cmd -match '(?i)msiexec' -or $Entry.KeyName -ieq $guid)) {
        $code = Invoke-MsiUninstall -Guid $guid
        if ($code -in 0, 1605, 1614, 3010, 1641) { Write-Ok "Uninstalled $($Entry.Name)" }
        elseif ($null -ne $code) { Write-Bad "msiexec returned $code for $($Entry.Name); the forced cleanup will handle it." }
        return
    }
    if (-not $cmd) { Write-Info "No uninstaller registered for $($Entry.Name); cleaning up directly."; return }

    $parts = Split-Command $cmd
    $exe = $parts[0]; $argLine = [string]$parts[1]
    # Only Chrome's own setup.exe is run. Anything else is cleaned up directly.
    if ([IO.Path]::GetFileName($exe) -ine 'setup.exe' -or $argLine -notmatch '(?i)--uninstall') {
        Write-Info "Unexpected uninstall command ($cmd); cleaning up directly."
        return
    }
    if (-not (Test-Path -LiteralPath $exe)) { Write-Info 'Its uninstaller is already gone; cleaning up directly.'; return }
    if ($argLine -notmatch '(?i)--force-uninstall') { $argLine += ' --force-uninstall' }   # no dialogs, no survey page
    # setup.exe returns 19 for success, so the uninstall entry is the real test.
    $code = Start-AndWait -Exe $exe -Arguments $argLine.Trim() -TimeoutSec 300
    for ($i = 0; $i -lt 30 -and (Test-RegKey $Entry.Key); $i++) { Start-Sleep -Seconds 1 }
    if (-not (Test-RegKey $Entry.Key)) { Write-Ok "Uninstalled $($Entry.Name)" }
    elseif ($null -ne $code) { Write-Bad "$($Entry.Name) is still registered (exit $code); the forced cleanup will handle it." }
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
        if ($pn -match $script:MsiRx) { $left += [pscustomobject]@{ Packed = $packed; Name = $pn; Guid = (Format-Guid (Convert-PackedGuid $packed)) } }
    }
    $pk.Close()
    if (-not $left.Count) { Write-Info 'none - Windows Installer has no Chrome products left'; return }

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
# Windows' own base classes: never deleted, only their Chrome handlers are.
$ShellBase = @('*', 'AllFilesystemObjects', 'Directory', 'Directory\Background', 'Folder', 'Drive', 'DesktopBackground',
               'Unknown', 'exefile', 'lnkfile', 'batfile', 'cmdfile', 'comfile', 'htmlfile', 'txtfile', 'InternetShortcut',
               'http', 'https', 'ftp', 'mailto', 'file', 'Network', 'Printers', 'LibraryFolder', 'UserLibraryFolder')

function Get-ClassesRoots {
    param($Profiles)
    $roots = @('HKEY_LOCAL_MACHINE\SOFTWARE\Classes', 'HKEY_LOCAL_MACHINE\SOFTWARE\WOW6432Node\Classes')
    foreach ($p in @($Profiles)) { if ($p.HasClasses) { $roots += "HKEY_USERS\$($p.Sid)_Classes" } }
    return @($roots | Where-Object { Test-RegKey $_ })
}

# 0) AppIDs that belong to Chrome's (or the updater's) services.
function Find-ChromeAppIds {
    param([string]$Root)
    $k = Open-RegKey "$Root\AppID"
    if (-not $k) { return }
    foreach ($g in @($k.GetSubKeyNames())) {
        $svc = Get-SubValue $k $g 'LocalService'
        if ($svc -and $svc -match $script:SvcRx) { [void]$script:RemovedAppIds.Add($g) }
    }
    $k.Close()
}

# 1) COM classes whose server lives in a Chrome folder.
function Find-ChromeClsids {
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
                if (Test-ChromePath (Get-SubValue $k $srv)) { $hit = $true; break }
            }
            # Chrome's elevation service class names no path, only a service AppID.
            $ref = [string]$k.GetValue('AppID')
            if (-not $hit -and $ref -and $script:RemovedAppIds.Contains($ref)) { $hit = $true }
            if ($hit) {
                [void]$script:RemovedClsids.Add($g)
                if ($ref) { [void]$script:RemovedAppIds.Add($ref) }
                $found += "$Root\CLSID\$g"
            }
        } finally { $k.Close() }
    }
    $ck.Close()
    return $found
}

# 2) ProgIDs / protocols / Applications entries that belong to Chrome.
function Find-ChromeProgIds {
    param([string]$Root)
    $found = @()
    $rk = Open-RegKey $Root
    if (-not $rk) { return $found }
    foreach ($n in @($rk.GetSubKeyNames())) {
        if ($n.StartsWith('.') -or $ClassSkip -contains $n) { continue }
        $isChrome = $n -match $ProgIdRx
        if (-not $isChrome) {
            $k = $null
            try { $k = $rk.OpenSubKey($n) } catch { }
            if (-not $k) { continue }
            try {
                $c = Get-SubValue $k 'CLSID'
                if ($c -and $script:RemovedClsids.Contains($c)) { $isChrome = $true }
                elseif ($ShellBase -notcontains $n -and (Test-ChromePath (Get-SubValue $k 'shell\open\command'))) { $isChrome = $true }
            } finally { $k.Close() }
        }
        if ($isChrome -and $ShellBase -notcontains $n) {
            [void]$script:RemovedProgIds.Add($n)
            $found += "$Root\$n"
        }
    }
    $rk.Close()
    $ak = Open-RegKey "$Root\Applications"
    if ($ak) {
        foreach ($n in @($ak.GetSubKeyNames())) {
            if ($n -match $ExeRx -or (Test-ChromePath (Get-SubValue $ak "$n\shell\open\command"))) { $found += "$Root\Applications\$n" }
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
        if ($script:RemovedClsids.Contains($s) -or ($d -and $script:RemovedClsids.Contains($d)) -or $s -match $KeyRx) { $del += "$Path\$s" }
        elseif ($Depth -lt 2) { $recurse += "$Path\$s" }
    }
    $k.Close()
    foreach ($x in $del) { Remove-RegKey $x }
    foreach ($x in $recurse) { Clear-Shellex -Path $x -Depth ($Depth + 1) }
}

# Right-click verbs that run Chrome.
function Clear-ShellVerbs {
    param([string]$Path)
    $k = Open-RegKey "$Path\shell"
    if (-not $k) { return }
    $del = @()
    foreach ($v in @($k.GetSubKeyNames())) {
        $cmd = Get-SubValue $k "$v\command"
        $de  = Get-SubValue $k "$v\command" 'DelegateExecute'
        $ech = Get-SubValue $k $v 'ExplorerCommandHandler'
        if ($v -match $KeyRx -or (Test-ChromePath $cmd) -or ($de -and $script:RemovedClsids.Contains($de)) -or ($ech -and $script:RemovedClsids.Contains($ech))) {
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
            $hits = @($ol.GetSubKeyNames() | Where-Object { $_ -match $ExeRx }); $ol.Close()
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
    # Type libraries that live in Chrome folders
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
                    foreach ($plat in 'win32', 'win64') { if (Test-ChromePath (Get-SubValue $vk "$lcid\$plat")) { $hit = $true } }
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
    # AppIDs of removed classes, or named after Chrome
    $ai = Open-RegKey "$Root\AppID"
    if ($ai) {
        $del = @($ai.GetSubKeyNames() | Where-Object { $script:RemovedAppIds.Contains($_) -or $script:RemovedClsids.Contains($_) -or $_ -match $ExeRx })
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
                    ($ext -and $script:RemovedClsids.Contains($ext)) -or (Test-ChromePath $exe) -or $s -match $KeyRx) { $del += "$keyList\$s" }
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
                $del = @($ak.GetSubKeyNames() | Where-Object { $_ -match $KeyRx -or $script:RemovedProgIds.Contains($_) }); $ak.Close()
                foreach ($x in $del) { Remove-RegKey "$b\Microsoft\Office\$a\Addins\$x" }
            }
        }
    }
}

# ------------------------------------------------- full registry sweep ----
# Walks a whole tree. Deletes keys named after Chrome or after a removed COM
# class, values whose NAME is a Chrome path (SharedDLLs, Installer\Folders,
# MUICache, compatibility stores, ...), and startup values that run Chrome.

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
                if ($script:RemovedClsids.Contains($vn) -or ($vn -match $LooksLikePath -and (Test-ChromePath $vn))) { $vals.Add(@($path, $vn)); continue }
                if ($isRun -and ($vn -match $NameRx -or (Test-ChromePath ([string]$k.GetValue($vn))))) { $vals.Add(@($path, $vn)) }
            }
            $isAppPaths = $path -match '(?i)\\App Paths$'
            foreach ($sn in @($k.GetSubKeyNames())) {
                $child = "$path\$sn"
                if ($sn -match $KeyRx -or $script:RemovedClsids.Contains($sn)) { $keys.Add($child); continue }
                if ($isAppPaths) {
                    if ($sn -match $ExeRx -or (Test-ChromePath (Get-SubValue $k $sn))) { $keys.Add($child) }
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

# -------------------------------------------- Chrome-specific registry ----

# Deletes a Google\Chrome key but keeps NativeMessagingHosts: those entries
# belong to other programs, and Edge, Brave and Vivaldi read them too.
function Remove-ChromeProductKey {
    param([string]$Path)
    $k = Open-RegKey $Path
    if (-not $k) { return }
    $subs = @($k.GetSubKeyNames()); $vals = @($k.GetValueNames()); $k.Close()
    if ($subs -notcontains 'NativeMessagingHosts') { Remove-RegKey $Path; return }
    foreach ($s in $subs) { if ($s -ne 'NativeMessagingHosts') { Remove-RegKey "$Path\$s" } }
    foreach ($v in $vals) { Remove-RegValue $Path $v }
    $h = Open-RegKey "$Path\NativeMessagingHosts"
    $hosts = @()
    if ($h) { $hosts = @($h.GetSubKeyNames()); $h.Close() }
    if ($hosts.Count) { Write-Info "Kept $Path\NativeMessagingHosts (other programs: $($hosts -join ', '))" }
    else { Remove-RegKey $Path }
}

function Remove-EmptyRegKey {
    param([string]$Path)
    if ($ScanOnly) { return }
    $k = Open-RegKey $Path
    if (-not $k) { return }
    $empty = ($k.SubKeyCount -eq 0 -and $k.ValueCount -eq 0); $k.Close()
    if ($empty) { Remove-RegKey $Path }
}

# "Chrome is my default browser" choices. Windows guards these keys (a Deny
# entry, and a driver for http/https/pdf), so a refusal is normal: Windows
# itself drops a choice whose program no longer exists.
function Clear-DefaultChoices {
    param([string]$SoftwareRoot)
    $lists = @("$SoftwareRoot\Microsoft\Windows\CurrentVersion\Explorer\FileExts",
               "$SoftwareRoot\Microsoft\Windows\Shell\Associations\UrlAssociations")
    foreach ($list in $lists) {
        $lk = Open-RegKey $list
        if (-not $lk) { continue }
        $names = @($lk.GetSubKeyNames()); $lk.Close()
        foreach ($n in $names) {
            $owp = Open-RegKey "$list\$n\OpenWithProgids"
            if ($owp) {
                $hits = @($owp.GetValueNames() | Where-Object { $_ -match $ProgIdRx }); $owp.Close()
                foreach ($h in $hits) { Remove-RegValue "$list\$n\OpenWithProgids" $h }
            }
            foreach ($choice in 'UserChoice', 'UserChoiceLatest') {
                $progId = [string](Get-RegValue "$list\$n\$choice" 'ProgId')
                if (-not $progId) { $progId = [string](Get-RegValue "$list\$n\$choice\ProgId" 'ProgId') }
                if ($progId -notmatch $ProgIdRx) { continue }
                if ($ScanOnly) { Write-Would "reset the default app for $n (now Chrome)"; continue }
                # DeleteSubKey asks only for DELETE, which the Deny entry leaves open.
                $parent = $null
                try {
                    $parent = Open-RegKey "$list\$n" $true
                    if ($choice -eq 'UserChoiceLatest') {
                        $ck = $parent.OpenSubKey($choice, $true)
                        if ($ck) { try { $ck.DeleteSubKey('ProgId', $false) } finally { $ck.Close() } }
                    }
                    $parent.DeleteSubKey($choice, $false)
                    Write-Ok "Reset the default app for $n"
                } catch { Write-Info "Windows protects the default-app choice for $n; it resets itself once Chrome is gone." }
                finally { if ($parent) { $parent.Close() } }
            }
        }
    }
}

# --------------------------------------------------------- file helpers ----

function Remove-EmptyFolder {
    param([string]$Path)
    if ($ScanOnly -or -not (Test-Path -LiteralPath $Path -PathType Container) -or (Test-IsReparsePoint $Path)) { return }
    if (@(Get-ChildItem -LiteralPath $Path -Force -ErrorAction SilentlyContinue).Count) { return }
    try { [IO.Directory]::Delete($Path, $false); Write-Ok "Deleted empty folder $Path" } catch { }
}

# Delete the direct children of a folder whose name matches.
function Remove-Matching {
    param([string]$Dir, [string]$Pattern)
    if (-not $Dir -or -not (Test-Path -LiteralPath $Dir -PathType Container)) { return }
    foreach ($i in @(Get-ChildItem -LiteralPath $Dir -Force -ErrorAction SilentlyContinue | Where-Object { $_.Name -match $Pattern })) {
        Remove-ItemForcefully -Path $i.FullName
    }
}

# Chrome's UserDataDir / DiskCacheDir policies can hold ${variables}.
function Expand-ChromeVariables {
    param([string]$Text, $UserProfile)
    $t = $Text.Trim().Trim('"')
    foreach ($pair in @(
        @('${local_app_data}', $UserProfile.Local), @('${roaming_app_data}', $UserProfile.Roaming), @('${profile}', $UserProfile.Dir),
        @('${user_name}', (Split-Path $UserProfile.Dir -Leaf)), @('${machine_name}', $env:COMPUTERNAME),
        @('${documents}', (Join-Path $UserProfile.Dir 'Documents')), @('${windows}', $env:windir), @('${global_app_data}', $env:ProgramData),
        @('%LOCALAPPDATA%', $UserProfile.Local), @('%APPDATA%', $UserProfile.Roaming), @('%USERPROFILE%', $UserProfile.Dir),
        @('%USERNAME%', (Split-Path $UserProfile.Dir -Leaf)))) {
        $t = $t -ireplace [regex]::Escape($pair[0]), ([string]$pair[1]).Replace('$', '$$')
    }
    return [Environment]::ExpandEnvironmentVariables($t)
}

function Add-CustomDir {
    param([string]$Raw, $UserProfile)
    $d = Expand-ChromeVariables $Raw $UserProfile
    if ($d -and -not ($script:CustomDirs -contains $d)) { $script:CustomDirs.Add($d) }
}

# A cache or profile folder somebody moved elsewhere. Only things Chrome itself
# made are deleted; the folder may be shared with other files.
function Clear-CustomDir {
    param([string]$Path)
    if ($Path -match '\$\{|%') { $script:Review.Add("$Path   (relocated Chrome folder; could not resolve the variable)"); return }
    if ($Path -match $ChromePathRx) { return }   # inside the normal folders: already covered
    if (-not (Test-Path -LiteralPath $Path -PathType Container)) { return }
    Write-Info "Relocated Chrome folder: $Path"
    $isUserData = Test-Path -LiteralPath (Join-Path $Path 'Local State') -PathType Leaf
    foreach ($sub in @(Get-ChildItem -LiteralPath $Path -Directory -Force -ErrorAction SilentlyContinue | Where-Object { $_.Name -match '^(Default|Profile \d+|Guest Profile|System Profile)$' })) {
        $isProfile = $isUserData -and (Test-Path -LiteralPath (Join-Path $sub.FullName 'Preferences') -PathType Leaf)
        if ($isProfile) { Remove-ItemForcefully -Path $sub.FullName; continue }
        foreach ($c in 'Cache', 'Code Cache', 'GPUCache', 'Media Cache') { Remove-ItemForcefully -Path (Join-Path $sub.FullName $c) }
        Remove-EmptyFolder $sub.FullName
    }
    if ($isUserData) {
        foreach ($n in 'Local State', 'Last Version', 'Last Browser', 'First Run', 'Variations', 'chrome_debug.log', 'Crashpad', 'ShaderCache', 'GrShaderCache',
                       'GraphiteDawnCache', 'BrowserMetrics', 'component_crx_cache', 'extensions_crx_cache', 'Safe Browsing', 'Webstore Downloads') {
            Remove-ItemForcefully -Path (Join-Path $Path $n)
        }
    }
    if (-not (Test-Protected $Path)) { Remove-EmptyFolder $Path }
    if (Test-Path -LiteralPath $Path) { $script:Review.Add("$Path   (relocated Chrome folder; Chrome's profiles and caches in it are handled, look at the rest)") }
}

# ------------------------------------------------------ drive sweep ----
# Installers, portable copies, and Chrome folders outside the known places
# (deleted accounts, Windows.old, a second Windows disk).

function Find-ChromeFiles {
    $hits = New-Object System.Collections.Generic.List[object]
    $drives = @(Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=3' -ErrorAction SilentlyContinue | ForEach-Object { $_.DeviceID + '\' })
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
            $inGoogle = $dir -match '(?i)\\Google$'
            foreach ($fi in $infos) {
                $isDir = ($fi.Attributes -band [IO.FileAttributes]::Directory) -ne 0
                if (-not $isDir) {
                    if ($fi.Name -match $InstallerRx) { $hits.Add([pscustomobject]@{ Path = $fi.FullName; Kind = 'installer' }) }
                    continue
                }
                if ($fi.Name -match $PortableRx) { $hits.Add([pscustomobject]@{ Path = $fi.FullName; Kind = 'portable' }); continue }
                if ($inGoogle -and $Channels -contains $fi.Name) { $hits.Add([pscustomobject]@{ Path = $fi.FullName; Kind = 'folder' }); continue }
                if ($fi.Attributes -band [IO.FileAttributes]::ReparsePoint) { continue }
                if ($fi.Name -eq '$Recycle.Bin' -or $fi.Name -eq 'System Volume Information') { continue }
                if ($fi.FullName -ieq $env:windir) { continue }   # its Chrome spots are cleaned by name above
                $stack.Push($fi.FullName)
            }
        }
        Write-Info "$root - $dirs folders checked"
    }
    return $hits
}

# ----------------------------------------------- services, tasks, rules ----

function Get-ChromeServices {
    foreach ($class in 'Win32_Service', 'Win32_SystemDriver') {
        Get-CimInstance -ClassName $class -ErrorAction SilentlyContinue | Where-Object {
            $_.Name -match $script:SvcRx -or (Test-ChromePath ([string]$_.PathName))
        }
    }
}

function Get-ChromeTasks {
    Get-ScheduledTask -ErrorAction SilentlyContinue | Where-Object {
        $t = $_
        ($script:RemoveUpdater -and $t.TaskName -match '(?i)^Google(Update|Updater)Task') -or
        @($t.Actions | Where-Object { Test-ChromePath ([string]$_.Execute) }).Count -gt 0
    }
}

# ============================================================== main ====

try {
    Write-Host "`nGoogle Chrome removal" -ForegroundColor Yellow
    if ($ScanOnly) { Write-Host 'SCAN ONLY - nothing will be changed.' -ForegroundColor Green }
    Write-Host "Log: $LogFile" -ForegroundColor Gray

    $MySid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    $Profiles = @(Get-UserProfiles)
    $script:ProfileDirs = @($Profiles | ForEach-Object { $_.Dir })
    $SoftwareRoots = @(Get-SoftwareRoots -Profiles $Profiles)

    # --------------------------------------------------------- inventory ----
    Write-Step 'Inventory'
    $otherGoogle = @(Get-OtherGoogleProducts -Profiles $Profiles -SoftwareRoots $SoftwareRoots)
    if (-not $otherGoogle.Count) { Enable-UpdaterRemoval }

    # MSI first: it runs setup.exe itself. The updater's helper goes last.
    $entries = @(Get-ChromeUninstallEntries -Profiles $Profiles | Sort-Object @{ Expression = {
        if ($_.Name -match 'Update Helper') { 3 } elseif ($_.IsWebApp) { 2 } elseif ("$($_.Uninstall)" -match '(?i)msiexec') { 0 } else { 1 } } }, Name)
    $services = @(Get-ChromeServices)
    $tasks = @(Get-ChromeTasks)

    $folders = New-Object System.Collections.Generic.List[string]
    $googleDirs = New-Object System.Collections.Generic.List[string]
    foreach ($root in @($env:ProgramFiles, ${env:ProgramFiles(x86)}, $env:ProgramW6432, $env:ProgramData)) { if ($root) { $googleDirs.Add((Join-Path $root 'Google')) } }
    foreach ($p in $Profiles) { foreach ($a in $p.Local, $p.Roaming, $p.LocalLow) { $googleDirs.Add((Join-Path $a 'Google')) } }
    foreach ($svcProfile in 'System32\config\systemprofile', 'SysWOW64\config\systemprofile', 'ServiceProfiles\LocalService', 'ServiceProfiles\NetworkService') {
        foreach ($a in 'Local', 'Roaming', 'LocalLow') { $googleDirs.Add((Join-Path $env:windir "$svcProfile\AppData\$a\Google")) }
    }
    $googleDirs = @($googleDirs | Select-Object -Unique)
    $wanted = @($Channels)
    if ($script:RemoveUpdater) { $wanted += 'Update', 'GoogleUpdater', 'CrashReports', 'Temp' }
    foreach ($g in $googleDirs) { foreach ($n in $wanted) { $f = Join-Path $g $n; if (Test-Path -LiteralPath $f) { $folders.Add($f) } } }

    # Relocated cache/profile folders: read now, the policy keys go later.
    foreach ($b in $SoftwareRoots) {
        foreach ($v in 'UserDataDir', 'DiskCacheDir') {
            $raw = [string](Get-RegValue "$b\Policies\Google\Chrome" $v)
            if (-not $raw) { continue }
            $owner = @($Profiles | Where-Object { $b -like "HKEY_USERS\$($_.Sid)\*" })
            if (-not $owner.Count) { $owner = $Profiles }
            foreach ($p in $owner) { Add-CustomDir $raw $p }
        }
    }

    Write-Host "  Installed ($($entries.Count)):" -ForegroundColor White
    foreach ($e in $entries) { Write-Host "    $($e.Name)$(if ($e.IsWebApp) { ' (web app)' })  [$($e.KeyName)]" }
    Write-Host "  Services ($($services.Count)):" -ForegroundColor White
    foreach ($s in $services) { Write-Host "    $($s.Name)  ($($s.DisplayName))" }
    Write-Host "  Scheduled tasks ($($tasks.Count)):" -ForegroundColor White
    foreach ($t in $tasks) { Write-Host "    $($t.TaskPath)$($t.TaskName)" }
    Write-Host "  Folders ($($folders.Count)):" -ForegroundColor White
    foreach ($f in $folders) { Write-Host "    $f" }
    if ($script:RemoveUpdater) { Write-Host '  Google Update: removed too (nothing else on this PC uses it)' -ForegroundColor White }
    else { Write-Host "  Google Update: KEPT, still used by: $($otherGoogle -join ', ')" -ForegroundColor White }

    if (-not $ScanOnly -and -not $Force) {
        Write-Host "`nThis removes Google Chrome and ALL of its data for EVERY user on this PC:" -ForegroundColor Yellow
        Write-Host 'bookmarks, history, SAVED PASSWORDS, passkeys, cookies, extensions and caches.' -ForegroundColor Yellow
        Write-Host 'Anything not synced to a Google account is gone for good. There is no undo.' -ForegroundColor Red
        $confirm = Read-Host 'Type YES to continue'
        if ($confirm -cne 'YES') { Write-Host 'Aborted - nothing was changed.' -ForegroundColor Green; return }
    }

    # ------------------------------------------- 1) close, 2) uninstall ----
    Write-Step 'Closing Chrome'
    Stop-ChromeProcesses -ExceptServices

    Write-Step "Running Chrome's uninstallers"
    if (-not $entries.Count) { Write-Info 'none registered' }
    foreach ($e in $entries) {
        if ($ScanOnly) { Write-Would "uninstall $($e.Name)"; continue }
        if (-not (Test-RegKey $e.Key)) { Write-Info "$($e.Name) - already gone"; continue }
        Write-Host "  $($e.Name)" -ForegroundColor White
        Invoke-ChromeUninstaller -Entry $e -MySid $MySid
    }

    # ---------------------------------------- 3) services and processes ----
    Write-Step 'Removing Chrome services'
    $services = @(Get-ChromeServices)
    if (-not $services.Count) { Write-Info 'none left' }
    foreach ($svc in $services) {
        if ($ScanOnly) { Write-Would "stop and delete service $($svc.Name)"; continue }
        sc.exe config "$($svc.Name)" start= disabled 2>&1 | Out-Null
        Stop-Service -Name $svc.Name -Force -ErrorAction SilentlyContinue
        sc.exe delete "$($svc.Name)" 2>&1 | Out-Null
        $rc = $LASTEXITCODE
        sc.exe query "$($svc.Name)" 2>&1 | Out-Null
        if ($LASTEXITCODE -eq 1060) { Write-Ok "Deleted service $($svc.Name)" }
        elseif ($rc -in 0, 1072) { $script:RebootNeeded = $true; Write-Ok "Service $($svc.Name) marked for deletion at reboot" }
        else { $script:Resistant.Add("service: $($svc.Name)"); Write-Bad "Could not delete service $($svc.Name) (sc.exe exit $rc)" }
    }

    Write-Step 'Removing Chrome scheduled tasks'
    $tasks = @(Get-ChromeTasks)
    if (-not $tasks.Count) { Write-Info 'none left' }
    foreach ($t in $tasks) {
        if ($ScanOnly) { Write-Would "delete task $($t.TaskPath)$($t.TaskName)"; continue }
        try { Unregister-ScheduledTask -TaskName $t.TaskName -TaskPath $t.TaskPath -Confirm:$false -ErrorAction Stop; Write-Ok "Deleted task $($t.TaskPath)$($t.TaskName)" }
        catch { $script:Resistant.Add("task: $($t.TaskPath)$($t.TaskName)"); Write-Bad "Could not delete task $($t.TaskName): $($_.Exception.Message)" }
    }

    Write-Step 'Closing anything still running'
    Stop-ChromeProcesses

    Write-Step 'Removing Chrome firewall rules'
    try {
        $rules = @(Get-NetFirewallRule -ErrorAction SilentlyContinue | Where-Object { "$($_.DisplayName)" -match '(?i)^Google Chrome\b' -or "$($_.Group)" -match $NameRx })
        $filters = @(Get-NetFirewallApplicationFilter -All -ErrorAction SilentlyContinue | Where-Object { Test-ChromePath ([string]$_.Program) })
        if ($filters.Count) { $rules += @($filters | Get-NetFirewallRule -ErrorAction SilentlyContinue) }
        $rules = @($rules | Sort-Object Name -Unique)
        if (-not $rules.Count) { Write-Info 'none' }
        foreach ($r in $rules) {
            if ($ScanOnly) { Write-Would "delete firewall rule $($r.DisplayName)"; continue }
            try { Remove-NetFirewallRule -Name $r.Name -ErrorAction Stop; Write-Ok "Deleted firewall rule $($r.DisplayName)" }
            catch { Write-Bad "Firewall rule $($r.DisplayName): $($_.Exception.Message)" }
        }
    } catch { Write-Bad "Firewall cleanup failed: $($_.Exception.Message)" }

    Write-Step 'Windows Installer leftovers'
    Clear-MsiLeftovers

    # --------------------------------------------------- 4) shortcuts ----
    # Before the folders: shortcuts can name a relocated profile or cache.
    Write-Step 'Deleting Chrome shortcuts'
    $shell = $null
    try { $shell = New-Object -ComObject WScript.Shell } catch { }
    $places = @(@{ Dir = (Join-Path $env:ProgramData 'Microsoft\Windows\Start Menu\Programs'); User = $null }, @{ Dir = (Join-Path $env:PUBLIC 'Desktop'); User = $null })
    foreach ($p in $Profiles) {
        $places += @{ Dir = (Join-Path $p.Roaming 'Microsoft\Windows\Start Menu\Programs'); User = $p }
        $places += @{ Dir = (Join-Path $p.Roaming 'Microsoft\Internet Explorer\Quick Launch'); User = $p }
        $places += @{ Dir = (Join-Path $p.Dir 'Desktop'); User = $p }
        foreach ($od in @(Get-ChildItem -LiteralPath $p.Dir -Directory -Filter 'OneDrive*' -Force -ErrorAction SilentlyContinue)) {
            $places += @{ Dir = (Join-Path $od.FullName 'Desktop'); User = $p }
        }
    }
    $any = $false
    foreach ($place in $places) {
        if (-not (Test-Path -LiteralPath $place.Dir)) { continue }
        foreach ($lnk in @(Get-ChildItem -LiteralPath $place.Dir -Filter '*.lnk' -Recurse -Force -ErrorAction SilentlyContinue)) {
            $target = ''; $lnkArgs = ''
            if ($shell) { try { $sc = $shell.CreateShortcut($lnk.FullName); $target = [string]$sc.TargetPath; $lnkArgs = [string]$sc.Arguments } catch { } }
            $isOurs = $target -match $ChromePathRx
            if (-not $isOurs -and -not ($lnk.BaseName -match $NameRx -and -not $target)) { continue }
            $any = $true
            if ($isOurs) {
                foreach ($m in [regex]::Matches($lnkArgs, '(?i)--(?:user-data-dir|disk-cache-dir)=(?:"([^"]+)"|(\S+))')) {
                    $dirArg = $m.Groups[1].Value; if (-not $dirArg) { $dirArg = $m.Groups[2].Value }
                    $who = $place.User; if (-not $who) { $who = $Profiles | Select-Object -First 1 }
                    if ($who) { Add-CustomDir $dirArg $who }
                }
            }
            Remove-ItemForcefully -Path $lnk.FullName
        }
        foreach ($d in @(Get-ChildItem -LiteralPath $place.Dir -Directory -Force -ErrorAction SilentlyContinue | Where-Object { $_.Name -match '(?i)^(Google Chrome|Chrome Apps|Chrome-Apps)$' })) {
            Remove-EmptyFolder $d.FullName
        }
    }
    if (-not $any) { Write-Info 'none' }

    # ------------------------------------- 5) folders, data and caches ----
    Write-Step 'Deleting Chrome program folders, profiles and caches'
    if (-not $folders.Count) { Write-Info 'none present' }
    foreach ($f in $folders) { Remove-ItemForcefully -Path $f }
    foreach ($g in $googleDirs) { Remove-EmptyFolder $g }

    if ($script:CustomDirs.Count) {
        Write-Step 'Relocated cache and profile folders'
        foreach ($d in $script:CustomDirs) { Clear-CustomDir $d }
    }

    Write-Step 'Clearing caches Chrome leaves outside its own folders'
    foreach ($d in @((Join-Path $env:windir 'Temp'), (Join-Path $env:windir 'SystemTemp'), $env:ProgramFiles, ${env:ProgramFiles(x86)})) { Remove-Matching $d $UnpackRx }
    Remove-Matching (Join-Path $env:windir 'Prefetch') '(?i)^CHROME(_PROXY|SETUP)?\.EXE-.*\.pf$'
    foreach ($q in 'ReportArchive', 'ReportQueue') { Remove-Matching (Join-Path $env:ProgramData "Microsoft\Windows\WER\$q") '(?i)^[a-z]+_chrome\.exe_' }
    foreach ($p in $Profiles) {
        Remove-Matching (Join-Path $p.Local 'Temp') $UnpackRx
        Remove-Matching (Join-Path $p.Local 'CrashDumps') '(?i)^chrome\.exe\.'
        foreach ($q in 'ReportArchive', 'ReportQueue') { Remove-Matching (Join-Path $p.Local "Microsoft\Windows\WER\$q") '(?i)^[a-z]+_chrome\.exe_' }
        # Jump lists: the file name is Windows' hash of Chrome's application ID.
        foreach ($j in 'AutomaticDestinations', 'CustomDestinations') { Remove-Matching (Join-Path $p.Roaming "Microsoft\Windows\Recent\$j") '(?i)^5d696d521de238c3\.' }
        foreach ($s in @(Get-ChildItem -LiteralPath (Join-Path $p.Local 'Packages') -Directory -Filter 'Microsoft.Windows.Search_*' -Force -ErrorAction SilentlyContinue)) {
            foreach ($size in @(Get-ChildItem -LiteralPath (Join-Path $s.FullName 'LocalState\AppIconCache') -Directory -Force -ErrorAction SilentlyContinue)) { Remove-Matching $size.FullName $AumidRx }
        }
    }
    if ($ScanOnly) { Write-Would 'flush the DNS cache' }
    else { ipconfig.exe /flushdns 2>&1 | Out-Null; if ($LASTEXITCODE -eq 0) { Write-Ok 'Flushed the DNS cache' } }

    # --------------------------------------------------- 6) registry ----
    Write-Step 'Registry: Chrome keys, policies and uninstall entries'
    foreach ($b in $SoftwareRoots) {
        foreach ($c in $Channels) { Remove-ChromeProductKey "$b\Google\$c" }
        Remove-RegKey "$b\Policies\Google\Chrome"
        foreach ($g in $ChromeAppGuids) {
            foreach ($s in 'Clients', 'ClientState', 'ClientStateMedium') { Remove-RegKey "$b\Google\Update\$s\$g" }
            Remove-RegKey "$b\Microsoft\Active Setup\Installed Components\$g"
        }
        if ($script:RemoveUpdater) {
            foreach ($n in 'Google\Update', 'Google\GoogleUpdater', 'Google\CrashReports', 'Policies\Google\Update') { Remove-RegKey "$b\$n" }
        }
        Remove-EmptyRegKey "$b\Google"
        Remove-EmptyRegKey "$b\Policies\Google"
    }
    foreach ($e in @(Get-ChromeUninstallEntries -Profiles $Profiles)) { Remove-RegKey $e.Key }

    Write-Step 'Registry: startup, App Paths, browser registration, notifications'
    foreach ($b in $SoftwareRoots) {
        $cv = "$b\Microsoft\Windows\CurrentVersion"
        # A disabled startup entry keeps only its name in StartupApproved.
        $gone = @()
        foreach ($rk in 'Run', 'RunOnce') {
            $k = Open-RegKey "$cv\$rk"
            if (-not $k) { continue }
            $hits = @($k.GetValueNames() | Where-Object { $_ -and ($_ -match $NameRx -or (Test-ChromePath ([string]$k.GetValue($_)))) }); $k.Close()
            foreach ($h in $hits) { $gone += $h; Remove-RegValue "$cv\$rk" $h }
        }
        foreach ($rk in 'Run', 'Run32') {
            $k = Open-RegKey "$cv\Explorer\StartupApproved\$rk"
            if (-not $k) { continue }
            $hits = @($k.GetValueNames() | Where-Object { $_ -and ($_ -match $NameRx -or $gone -contains $_) }); $k.Close()
            foreach ($h in $hits) { Remove-RegValue "$cv\Explorer\StartupApproved\$rk" $h }
        }
        $k = Open-RegKey "$cv\App Paths"
        if ($k) {
            $del = @($k.GetSubKeyNames() | Where-Object { Test-ChromePath (Get-SubValue $k $_) }); $k.Close()
            foreach ($x in $del) { Remove-RegKey "$cv\App Paths\$x" }
        }
        $k = Open-RegKey "$b\Clients\StartMenuInternet"
        if ($k) {
            $def = [string]$k.GetValue('')
            $del = @($k.GetSubKeyNames() | Where-Object { $_ -match $ClientRx }); $k.Close()
            foreach ($x in $del) { Remove-RegKey "$b\Clients\StartMenuInternet\$x" }
            if ($def -match $ClientRx) { Remove-RegValue "$b\Clients\StartMenuInternet" '' }
        }
        $k = Open-RegKey "$b\RegisteredApplications"
        if ($k) {
            $hits = @($k.GetValueNames() | Where-Object { $_ -match $ClientRx }); $k.Close()
            foreach ($h in $hits) { Remove-RegValue "$b\RegisteredApplications" $h }
        }
        foreach ($list in "$cv\Notifications\Settings", "$cv\PushNotifications\Backup", "$b\Classes\AppUserModelId") {
            if ($b -like 'HKEY_USERS\*' -and $list -like '*\Classes\*') { continue }   # handled through the class hives below
            $k = Open-RegKey $list
            if (-not $k) { continue }
            $del = @($k.GetSubKeyNames() | Where-Object { $_ -match $AumidRx }); $k.Close()
            foreach ($x in $del) { Remove-RegKey "$list\$x" }
        }
    }

    Write-Step 'Registry: default-browser choices, file types, COM classes'
    foreach ($p in $Profiles) { if ($p.HasHive) { Clear-DefaultChoices "HKEY_USERS\$($p.Sid)\Software" } }
    $classRoots = @(Get-ClassesRoots -Profiles $Profiles)
    $del = @()
    foreach ($r in $classRoots) { Find-ChromeAppIds -Root $r }
    foreach ($r in $classRoots) { $del += @(Find-ChromeClsids -Root $r) }
    foreach ($r in $classRoots) { $del += @(Find-ChromeProgIds -Root $r) }
    Write-Info "$($script:RemovedClsids.Count) COM class(es) and $($script:RemovedProgIds.Count) file type(s) belong to Chrome"
    foreach ($x in $del) { Remove-RegKey $x }
    foreach ($r in $classRoots) { Clear-ClassReferences -Root $r }
    foreach ($r in @($classRoots | Where-Object { $_ -like 'HKEY_USERS\*' })) {
        $k = Open-RegKey "$r\AppUserModelId"
        if (-not $k) { continue }
        $names = @($k.GetSubKeyNames() | Where-Object { $_ -match $AumidRx }); $k.Close()
        foreach ($x in $names) { Remove-RegKey "$r\AppUserModelId\$x" }
    }
    Clear-ClsidLists -SoftwareRoots $SoftwareRoots

    if (-not $SkipDeepScan) {
        Write-Step 'Registry: full sweep for anything else Chrome left (takes a few minutes)'
        $hklmSkip = @(
            'HKEY_LOCAL_MACHINE\SOFTWARE\Classes', 'HKEY_LOCAL_MACHINE\SOFTWARE\WOW6432Node\Classes',
            'HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Installer\UserData',
            'HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing',
            'HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\SideBySide',
            'HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows Defender',
            'HKEY_LOCAL_MACHINE\SOFTWARE\Policies'
        )
        Invoke-RegistrySweep -Root 'HKEY_LOCAL_MACHINE\SOFTWARE' -Skip $hklmSkip
        Invoke-RegistrySweep -Root 'HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\EventLog\Application' -Skip @()
        foreach ($b in @($SoftwareRoots | Where-Object { $_ -like 'HKEY_USERS\*' })) {
            # FileExts holds the guarded default-app keys, handled above.
            Invoke-RegistrySweep -Root $b -Skip @("$b\Classes", "$b\Policies", "$b\Microsoft\Windows\CurrentVersion\Explorer\FileExts")
        }
        foreach ($p in $Profiles) {
            $mui = "HKEY_USERS\$($p.Sid)_Classes\Local Settings\Software\Microsoft\Windows\Shell"
            if ($p.HasClasses -and (Test-RegKey $mui)) { Invoke-RegistrySweep -Root $mui -Skip @() }
        }
    }

    # ------------------------------------------------- 7) drive sweep ----
    if (-not $SkipDeepScan) {
        Write-Step 'Sweeping every drive for installers and stray Chrome folders (this can take a while)'
        foreach ($h in @(Find-ChromeFiles)) {
            $full = $h.Path
            if (-not (Test-Path -LiteralPath $full)) { continue }
            if ($ScanOnly -and $folders -contains $full) { continue }   # already listed above
            $appData = $full -match '(?i)^[a-z]:\\Users\\[^\\]+\\AppData\\'
            if (($h.Kind -eq 'folder' -and $appData) -or $IncludePersonalFiles) { Remove-ItemForcefully -Path $full }
            else { $script:Review.Add("$full   ($($h.Kind))") }
        }
    } else {
        Write-Step 'Drive sweep skipped (-SkipDeepScan)'
    }

    # --------------------------------------------------- verification ----
    if (-not $ScanOnly) {
        Write-Step 'Checking'
        $left = @($folders | Where-Object { Test-Path -LiteralPath $_ })
        $left += @(Get-ChromeUninstallEntries -Profiles $Profiles | ForEach-Object { "uninstall entry: $($_.Name)" })
        $left += @(Get-ChromeProcesses | ForEach-Object { "running: $($_.ExecutablePath)" })
        if ($left.Count) { foreach ($x in $left) { Write-Bad "Still there: $x" } }
        else { Write-Host '  Chrome is gone.' -ForegroundColor Green }
    }

    # ------------------------------------------------------- summary ----
    Write-Step 'Summary'
    $report = New-Object System.Collections.Generic.List[string]
    $report.Add("Chrome removal report - $(Get-Date)")
    $report.Add("Computer: $env:COMPUTERNAME   Mode: $(if ($ScanOnly) { 'scan only' } else { 'removal' })")
    $report.Add('')
    if ($ScanOnly) { $report.Add("Would remove: $($script:Would) item(s)") } else { $report.Add("Removed: $($script:Removed) item(s)") }
    if ($otherGoogle.Count) { $report.Add("Google Update was kept for: $($otherGoogle -join ', ')") }
    if ($script:Resistant.Count) {
        $report.Add(''); $report.Add('COULD NOT BE REMOVED:')
        foreach ($x in $script:Resistant) { $report.Add("  $x") }
    }
    if ($script:Review.Count) {
        $report.Add(''); $report.Add('Found but NOT deleted (-IncludePersonalFiles deletes installers, portable copies')
        $report.Add('and stray folders; relocated folders are yours to check by hand):')
        foreach ($x in $script:Review) { $report.Add("  $x") }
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
