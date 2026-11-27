#Requires -Version 5.1
#Requires -RunAsAdministrator

<#
.SYNOPSIS
    Removes every web browser it can find from a Windows 11 PC - Chrome,
    Firefox, Brave, Opera, Vivaldi, Edge and two dozen more - for every user
    account on the machine.

.DESCRIPTION
    For each browser it finds, in this order:

      1. Closes it, then runs the browser's own uninstaller silently (MSI,
         Chromium setup.exe, Mozilla helper.exe, Opera launcher, NSIS and Inno
         uninstallers).
      2. Removes Microsoft Store versions (AppX/MSIX) for all users, and stops
         them being installed for new accounts.
      3. Deletes whatever the uninstaller left behind: services, scheduled
         tasks, startup entries, program folders, shortcuts and registry entries
         (uninstall entry, App Paths, "Start Menu Internet" registration). This
         covers every profile on the PC, including accounts that are not signed in.
      4. Deletes each user's browser data (bookmarks, history, saved passwords,
         extensions) unless -KeepUserData is given.

    Microsoft Edge is removed with UninstallEdge.ps1 from the same repository
    (downloaded fresh; the copy next to this script is the fallback). That
    script uses Edge's own uninstaller and keeps WebView2, Windows Search, the
    Start menu and Widgets working. -KeepEdge leaves Edge alone. Internet
    Explorer 11 is switched off as a Windows feature where it still exists.

    Afterwards the PC may have NO web browser at all. Download anything you
    need before you run this.

    Programs whose name contains "browser" but which are not in the catalogue
    (a database browser, a file browser) are listed, never removed.

    A transcript is written to %TEMP% (the path is printed at the end).

.PARAMETER ScanOnly
    List the browsers found and what would be removed. Changes nothing.

.PARAMETER KeepUserData
    Remove the browsers but keep every user's bookmarks, history, passwords
    and profiles on disk.

.PARAMETER KeepEdge
    Leave Microsoft Edge (Stable) installed. Edge Beta, Dev and Canary are
    still removed.

.PARAMETER Force
    No confirmation prompt (for unattended use).

.EXAMPLE
    .\RemoveAllBrowsers.ps1 -ScanOnly
    See what is installed first.

.EXAMPLE
    .\RemoveAllBrowsers.ps1
    Remove every browser and its data, after a confirmation.

.EXAMPLE
    .\RemoveAllBrowsers.ps1 -KeepEdge -KeepUserData -Force
    Remove every browser except Edge, keep users' data, no prompt.
#>

[CmdletBinding()]
param(
    [switch]$ScanOnly,
    [switch]$KeepUserData,
    [switch]$KeepEdge,
    [switch]$Force
)

$ErrorActionPreference = 'Continue'

# ------------------------------------------------------------------ setup ----

$LogFile = Join-Path $env:TEMP ("BrowserRemoval-{0:yyyyMMdd-HHmmss}.log" -f (Get-Date))
try { Start-Transcript -Path $LogFile -Force | Out-Null } catch { }

function Write-Step { param([string]$Text) Write-Host "`n=== $Text ===" -ForegroundColor Cyan }
function Write-Ok   { param([string]$Text) Write-Host "  [+] $Text" -ForegroundColor Green }
function Write-Bad  { param([string]$Text) Write-Host "  [!] $Text" -ForegroundColor Yellow }
function Write-Info { param([string]$Text) Write-Host "  [-] $Text" }

$script:Leftovers = New-Object System.Collections.Generic.List[string]

# ------------------------------------------------------------- catalogue ----
# Match     regex on the uninstall entry's DisplayName. Anchored, so "Microsoft
#           Edge WebView2 Runtime" and "Google Update" never match.
# Lnk       regex on shortcut names (defaults to Match). Shortcuts that point
#           into the browser's folders are removed whatever they are called.
# Programs  install folders under Program Files and Program Files (x86)
# UserProg  per-user install folders under each user's %LOCALAPPDATA%.
#           Chromium browsers put the program in <x>\Application and the
#           profiles in <x>\User Data, so only the Application folder counts.
# InProfile folders under each user's profile that are the whole browser,
#           program and data together (Tor Browser on the desktop)
# Local     user data under each user's %LOCALAPPDATA%
# Roaming   user data under each user's %APPDATA%
# Exes      executable names, used for App Paths entries
# Services  service names to stop and delete
# Tasks     regex on scheduled task names
# Appx      Store package name patterns
# Clients   regex on "Start Menu Internet" / RegisteredApplications names

$Catalogue = @(
    @{ Name = 'Google Chrome'; Match = '^Google Chrome( Beta| Dev| Canary| for Testing)?$'
       Programs = @('Google\Chrome', 'Google\Chrome Beta', 'Google\Chrome Dev')
       UserProg = @('Google\Chrome\Application', 'Google\Chrome Beta\Application', 'Google\Chrome Dev\Application', 'Google\Chrome SxS\Application')
       Local = @('Google\Chrome', 'Google\Chrome Beta', 'Google\Chrome Dev', 'Google\Chrome SxS')
       Exes = @('chrome.exe')
       Services = @('GoogleChromeElevationService', 'GoogleChromeBetaElevationService', 'GoogleChromeDevElevationService', 'GoogleChromeCanaryElevationService')
       Clients = '^Google Chrome' }
    @{ Name = 'Mozilla Firefox'; Match = '^(Mozilla Firefox|Firefox Developer Edition|Firefox Nightly)\b'
       Lnk = '^(Mozilla )?Firefox( Developer Edition| Nightly| Private Browsing)?$'
       Programs = @('Mozilla Firefox', 'Firefox Developer Edition', 'Firefox Nightly')
       UserProg = @('Mozilla Firefox')
       Local = @('Mozilla\Firefox'); Roaming = @('Mozilla\Firefox')
       Exes = @('firefox.exe')
       Tasks = '^Firefox (Default Browser Agent|Background Update)'
       Appx = @('Mozilla.Firefox*'); Clients = '^Firefox' }
    @{ Name = 'Brave'; Match = '^Brave( Beta| Nightly)?$'
       Programs = @('BraveSoftware')
       UserProg = @('BraveSoftware\Brave-Browser\Application', 'BraveSoftware\Brave-Browser-Beta\Application', 'BraveSoftware\Brave-Browser-Nightly\Application')
       Local = @('BraveSoftware')
       Exes = @('brave.exe')
       Services = @('brave', 'bravem', 'BraveElevationService', 'BraveVpnService', 'BraveVpnWireguardService')
       Tasks = '^BraveSoftwareUpdate'; Clients = '^Brave' }
    @{ Name = 'Opera / Opera GX / Opera Air'; Match = '^Opera( GX| Air| Crypto| beta| developer)?( Stable| Browser)?(\s+[\d.]+)?$'
       Lnk = '^Opera( GX| Air| Crypto)?( Browser)?$'
       Programs = @('Opera', 'Opera GX', 'Opera Air')
       UserProg = @('Programs\Opera', 'Programs\Opera GX', 'Programs\Opera Air', 'Programs\Opera beta', 'Programs\Opera developer')
       Local = @('Opera Software'); Roaming = @('Opera Software')
       Exes = @('opera.exe')
       Tasks = '^Opera( GX| Air)? (scheduled )?(Autoupdate|assistant)'; Clients = '^Opera' }
    @{ Name = 'Vivaldi'; Match = '^Vivaldi$'
       Programs = @('Vivaldi'); UserProg = @('Vivaldi\Application'); Local = @('Vivaldi')
       Exes = @('vivaldi.exe'); Tasks = '^Vivaldi'; Clients = '^Vivaldi' }
    @{ Name = 'Microsoft Edge Beta, Dev and Canary'; Match = '^Microsoft Edge (Beta|Dev|Canary)$'
       Programs = @('Microsoft\Edge Beta', 'Microsoft\Edge Dev')
       UserProg = @('Microsoft\Edge SxS\Application')
       Local = @('Microsoft\Edge Beta', 'Microsoft\Edge Dev', 'Microsoft\Edge SxS')
       Clients = '^Microsoft Edge (Beta|Dev|Canary)' }
    @{ Name = 'Yandex Browser'; Match = '^Yandex$'
       Programs = @('Yandex\YandexBrowser'); UserProg = @('Yandex\YandexBrowser\Application'); Local = @('Yandex\YandexBrowser')
       Exes = @('browser.exe'); Services = @('YandexBrowserService'); Tasks = '^(Yandex|Update for Yandex)'; Clients = '^Yandex' }
    @{ Name = 'Chromium / Thorium'; Match = '^(Chromium|Thorium|Ungoogled Chromium)\b'
       Programs = @('Chromium', 'Thorium'); UserProg = @('Chromium\Application', 'Thorium\Application'); Local = @('Chromium', 'Thorium')
       Exes = @('thorium.exe'); Clients = '^(Chromium|Thorium)' }
    @{ Name = 'LibreWolf'; Match = '^LibreWolf\b'
       Programs = @('LibreWolf'); Local = @('librewolf'); Roaming = @('librewolf')
       Exes = @('librewolf.exe'); Clients = '^LibreWolf' }
    @{ Name = 'Waterfox'; Match = '^Waterfox\b'
       Programs = @('Waterfox'); Local = @('Waterfox'); Roaming = @('Waterfox')
       Exes = @('waterfox.exe'); Clients = '^Waterfox' }
    @{ Name = 'Floorp'; Match = '^Floorp\b'
       Programs = @('Ablaze Floorp', 'Floorp'); Local = @('Floorp'); Roaming = @('Floorp')
       Exes = @('floorp.exe'); Clients = '^Floorp' }
    @{ Name = 'Zen Browser'; Match = '^Zen Browser\b'; Lnk = '^Zen( Browser)?$'
       Programs = @('Zen Browser'); Local = @('zen'); Roaming = @('zen')
       Exes = @('zen.exe'); Clients = '^Zen' }
    @{ Name = 'Pale Moon'; Match = '^Pale Moon\b'
       Programs = @('Pale Moon'); Local = @('Moonchild Productions'); Roaming = @('Moonchild Productions')
       Exes = @('palemoon.exe'); Clients = '^Pale Moon' }
    @{ Name = 'SeaMonkey'; Match = '^SeaMonkey\b'
       Programs = @('SeaMonkey'); Roaming = @('Mozilla\SeaMonkey')
       Exes = @('seamonkey.exe'); Clients = '^SeaMonkey' }
    @{ Name = 'Tor Browser'; Match = '^Tor Browser\b'; Lnk = '^(Start )?Tor Browser$'
       InProfile = @('Desktop\Tor Browser', 'OneDrive\Desktop\Tor Browser') }
    @{ Name = 'Mullvad Browser'; Match = '^Mullvad Browser\b'
       UserProg = @('Mullvad\MullvadBrowser'); Clients = '^Mullvad Browser' }
    @{ Name = 'Avast Secure Browser'; Match = '^Avast Secure Browser\b'
       Programs = @('AVAST Software\Browser'); Local = @('AVAST Software\Browser')
       Exes = @('AvastBrowser.exe')
       Services = @('AvastSecureBrowserElevationService', 'AvastBrowserUpdate', 'AvastBrowserUpdatem')
       Tasks = '^AvastBrowser'; Clients = '^Avast' }
    @{ Name = 'AVG Secure Browser'; Match = '^AVG Secure Browser\b'
       Programs = @('AVG\Browser'); Local = @('AVG\Browser')
       Exes = @('AVGBrowser.exe')
       Services = @('AVGSecureBrowserElevationService', 'AVGBrowserUpdate', 'AVGBrowserUpdatem')
       Tasks = '^AVGBrowser'; Clients = '^AVG' }
    @{ Name = 'CCleaner Browser'; Match = '^CCleaner Browser\b'
       Programs = @('CCleaner Browser'); Local = @('CCleaner Browser')
       Exes = @('CCleanerBrowser.exe')
       Services = @('CCleanerBrowserElevationService', 'CCleanerBrowserUpdate', 'CCleanerBrowserUpdatem')
       Tasks = '^CCleanerBrowser'; Clients = '^CCleaner' }
    @{ Name = 'Epic Privacy Browser'; Match = '^Epic Privacy Browser\b'
       Programs = @('Epic Privacy Browser'); UserProg = @('Epic Privacy Browser\Application'); Local = @('Epic Privacy Browser')
       Exes = @('epic.exe'); Clients = '^Epic' }
    @{ Name = 'Comodo Dragon / IceDragon'; Match = '^Comodo (Dragon|IceDragon)\b'
       Programs = @('Comodo\Dragon', 'Comodo\IceDragon'); Local = @('Comodo\Dragon')
       Exes = @('dragon.exe', 'icedragon.exe'); Clients = '^(Dragon|IceDragon)' }
    @{ Name = 'SRWare Iron'; Match = '^SRWare Iron\b'
       Programs = @('SRWare Iron'); Exes = @('iron.exe'); Clients = '^Iron' }
    @{ Name = 'Maxthon'; Match = '^Maxthon\b'
       Programs = @('Maxthon', 'Maxthon5', 'Maxthon6'); UserProg = @('Maxthon\Application'); Local = @('Maxthon', 'Maxthon5', 'Maxthon6')
       Exes = @('maxthon.exe'); Tasks = '^Maxthon'; Clients = '^Maxthon' }
    @{ Name = 'UC Browser'; Match = '^UC ?Browser\b'
       Programs = @('UCBrowser'); Local = @('UCBrowser')
       Exes = @('UCBrowser.exe'); Tasks = '^UCBrowser'; Clients = '^UCBrowser' }
    @{ Name = 'Wavebox'; Match = '^Wavebox\b'
       Programs = @('WaveboxApp'); UserProg = @('WaveboxApp\Application'); Local = @('WaveboxApp')
       Exes = @('wavebox.exe'); Tasks = '^Wavebox'; Clients = '^Wavebox' }
    @{ Name = 'Sidekick'; Match = '^Sidekick$'
       UserProg = @('Sidekick\Application'); Local = @('Sidekick')
       Exes = @('sidekick.exe'); Tasks = '^Sidekick'; Clients = '^Sidekick' }
    @{ Name = 'Arc'; Match = '^Arc$'; Appx = @('TheBrowserCompany.Arc*') }
    @{ Name = 'DuckDuckGo'; Match = '^DuckDuckGo\b'; Appx = @('DuckDuckGo.DesktopBrowser*') }
)

# Microsoft Edge (Stable) is handled by UninstallEdge.ps1, never by the
# generic code below. A plain uninstall is refused on consumer Windows, and
# deleting its folders is what breaks Search and the Start menu.
$EdgeDisplay = '^Microsoft Edge$'
$EdgeExe = Join-Path ${env:ProgramFiles(x86)} 'Microsoft\Edge\Application\msedge.exe'

# Never touched, whatever their names say.
$NeverRemove = '(?i)WebView2|^Microsoft Edge Update|^Google Update|^Microsoft Edge$'

# ------------------------------------------------------------ safety net ----

$ProtectedPaths = @(
    $env:SystemDrive, $env:windir, $env:ProgramFiles, ${env:ProgramFiles(x86)}, $env:ProgramData,
    (Join-Path $env:SystemDrive 'Users'), $env:PUBLIC
) | Where-Object { $_ } | ForEach-Object { $_.TrimEnd('\') }
$script:ProfileDirs = @()

# True for any path this script must never delete or treat as "the
# browser's folder": drive roots, system folders, a whole user profile, an
# AppData root, a personal folder, or a vendor folder shared with other software.
function Test-Protected {
    param([string]$Path)
    if (-not $Path) { return $true }
    $p = $Path.Trim().Trim('"').TrimEnd('\')
    if (-not [IO.Path]::IsPathRooted($p)) { return $true }
    if (($p -split '\\').Count -lt 3) { return $true }                      # C:\ or C:\Something
    if ($ProtectedPaths -contains $p) { return $true }
    if ($script:ProfileDirs -contains $p) { return $true }
    if ($env:windir -and $p.StartsWith($env:windir + '\', [StringComparison]::OrdinalIgnoreCase)) { return $true }
    if ($p -match '(?i)\\AppData(\\(Local|Roaming|LocalLow))?$') { return $true }
    if ($p -match '(?i)\\(AppData\\(Local|Roaming)|Program Files( \(x86\))?)\\(Google|Microsoft|Mozilla|Programs|Packages|Comodo|AVG|AVAST Software|Yandex|Mullvad|CCleaner|Piriform)$') { return $true }
    if ($p -match '(?i)\\(Desktop|Documents|Downloads|OneDrive|OneDrive\\Desktop)$') { return $true }
    return $false
}

# ------------------------------------------------------- user profiles ----

# Every real user profile on the PC, with its registry hive mounted under HKU.
# Accounts that are signed out are loaded for the run and unloaded at the end.
$script:LoadedHives = New-Object System.Collections.Generic.List[string]

function Get-UserProfiles {
    $out = @()
    $list = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList'
    foreach ($k in @(Get-ChildItem -LiteralPath $list -ErrorAction SilentlyContinue)) {
        $sid = $k.PSChildName
        if ($sid -notmatch '^S-1-5-21-') { continue }
        $dir = (Get-ItemProperty -LiteralPath $k.PSPath -ErrorAction SilentlyContinue).ProfileImagePath
        if (-not $dir -or -not (Test-Path -LiteralPath $dir)) { continue }
        $hive = "Registry::HKEY_USERS\$sid"
        if (-not (Test-Path -LiteralPath $hive)) {
            $dat = Join-Path $dir 'NTUSER.DAT'
            $hive = $null
            if (Test-Path -LiteralPath $dat) {
                & reg.exe load "HKU\$sid" "$dat" 2>&1 | Out-Null
                if ($LASTEXITCODE -eq 0) { $script:LoadedHives.Add($sid); $hive = "Registry::HKEY_USERS\$sid" }
            }
        }
        $out += [pscustomobject]@{
            Sid = $sid; Dir = $dir.TrimEnd('\'); Hive = $hive
            Local = Join-Path $dir 'AppData\Local'; Roaming = Join-Path $dir 'AppData\Roaming'
        }
    }
    return $out
}

function Dismount-UserHives {
    if (-not $script:LoadedHives.Count) { return }
    [GC]::Collect(); [GC]::WaitForPendingFinalizers()
    Start-Sleep -Milliseconds 500
    foreach ($sid in $script:LoadedHives) { & reg.exe unload "HKU\$sid" 2>&1 | Out-Null }
    $script:LoadedHives.Clear()
}

function Stop-Run {
    Dismount-UserHives
    try { Stop-Transcript | Out-Null } catch { }
    Write-Host "Log: $LogFile"
}

# ---------------------------------------------------------------- finders ----

function Get-UninstallEntries {
    param($Profiles)
    $roots = @(
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall',
        'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall'
    )
    foreach ($p in @($Profiles)) { if ($p.Hive) { $roots += "$($p.Hive)\Software\Microsoft\Windows\CurrentVersion\Uninstall" } }
    foreach ($root in $roots) {
        $owner = $null
        foreach ($p in @($Profiles)) { if ($p.Hive -and $root.StartsWith($p.Hive)) { $owner = $p } }
        foreach ($k in @(Get-ChildItem -LiteralPath $root -ErrorAction SilentlyContinue)) {
            $v = Get-ItemProperty -LiteralPath $k.PSPath -ErrorAction SilentlyContinue
            if (-not $v -or -not $v.DisplayName) { continue }
            [pscustomobject]@{
                Name = [string]$v.DisplayName; Key = $k.PSPath; KeyName = $k.PSChildName
                Uninstall = [string]$v.UninstallString; Quiet = [string]$v.QuietUninstallString
                Location = ([string]$v.InstallLocation).Trim().Trim('"')
                Owner = $owner
            }
        }
    }
}

function Get-ProgramDirs {
    param($Entry, $Profiles)
    $dirs = @()
    foreach ($rel in @($Entry.Programs)) {
        if (-not $rel) { continue }
        foreach ($b in @($env:ProgramFiles, ${env:ProgramFiles(x86)})) { if ($b) { $dirs += (Join-Path $b $rel) } }
    }
    foreach ($p in @($Profiles)) {
        foreach ($rel in @($Entry.UserProg))  { if ($rel) { $dirs += (Join-Path $p.Local $rel) } }
        foreach ($rel in @($Entry.InProfile)) { if ($rel) { $dirs += (Join-Path $p.Dir $rel) } }
    }
    return @($dirs | Where-Object { (Test-Path -LiteralPath $_) -and -not (Test-Protected $_) } | Select-Object -Unique)
}

function Get-DataDirs {
    param($Entry, $Profiles)
    $dirs = @()
    foreach ($p in @($Profiles)) {
        foreach ($rel in @($Entry.Local))   { if ($rel) { $dirs += (Join-Path $p.Local $rel) } }
        foreach ($rel in @($Entry.Roaming)) { if ($rel) { $dirs += (Join-Path $p.Roaming $rel) } }
    }
    return @($dirs | Where-Object { (Test-Path -LiteralPath $_) -and -not (Test-Protected $_) } | Select-Object -Unique)
}

function Get-AppxMatches {
    param($Entry)
    $found = @()
    foreach ($pat in @($Entry.Appx)) {
        if (-not $pat) { continue }
        $found += @(Get-AppxPackage -AllUsers -Name $pat -ErrorAction SilentlyContinue)
    }
    return @($found | Sort-Object PackageFullName -Unique)
}

# A folder an uninstall entry calls its install location, if it is safe to
# treat as the browser's own. With -KeepUserData, one that holds profiles is not.
function Test-UsableLocation {
    param([string]$Dir)
    if (-not $Dir -or (Test-Protected $Dir) -or -not (Test-Path -LiteralPath $Dir)) { return $false }
    if ($KeepUserData -and ((Test-Path -LiteralPath (Join-Path $Dir 'User Data')) -or (Test-Path -LiteralPath (Join-Path $Dir 'Profiles')))) { return $false }
    return $true
}

# --------------------------------------------------------------- removal ----

function Remove-PathHard {
    param([string]$Path)
    if (-not $Path -or -not (Test-Path -LiteralPath $Path)) { return }
    $item = Get-Item -LiteralPath $Path -Force -ErrorAction SilentlyContinue
    if (-not $item) { return }
    $full = $item.FullName.TrimEnd('\')
    if (Test-Protected $full) { Write-Bad "Refusing to delete: $full"; return }
    Remove-Item -LiteralPath $full -Recurse -Force -ErrorAction SilentlyContinue
    if (Test-Path -LiteralPath $full) {
        & takeown.exe /f "$full" /r /d y 2>&1 | Out-Null
        & icacls.exe "$full" /grant '*S-1-5-32-544:F' /t /c /q 2>&1 | Out-Null
        & cmd.exe /d /c "rd /s /q `"$full`"" 2>&1 | Out-Null
    }
    if (Test-Path -LiteralPath $full) { $script:Leftovers.Add($full); Write-Bad "Still there (in use?): $full" }
    else { Write-Ok "Deleted $full" }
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

function Invoke-Uninstaller {
    param($Item)
    $cmd = if ($Item.Quiet) { $Item.Quiet } else { $Item.Uninstall }
    if (-not $cmd) { Write-Info "No uninstaller registered for $($Item.Name)"; return }

    $guid = [regex]::Match($cmd + ' ' + $Item.KeyName, '\{[0-9A-Fa-f-]{36}\}').Value
    if ($cmd -match '(?i)msiexec' -and $guid) {
        $exe = 'msiexec.exe'; $argLine = "/x $guid /qn /norestart"
    } else {
        $parts = Split-Command $cmd
        $exe = $parts[0]; $argLine = [string]$parts[1]
        $leaf = [IO.Path]::GetFileName($exe).ToLowerInvariant()
        if (-not $Item.Quiet) {
            if ($leaf -eq 'setup.exe' -and $argLine -match '--uninstall') {          # Chromium family
                if ($argLine -notmatch '--force-uninstall') { $argLine += ' --force-uninstall' }
            } elseif ($leaf -eq 'helper.exe') {                                         # Mozilla family
                if ($argLine -notmatch '(^|\s)/S(\s|$)') { $argLine += ' /S' }
            } elseif ($leaf -eq 'launcher.exe' -and $argLine -match '--uninstall') {    # Opera family
                $argLine += ' --runimmediately --deleteuserprofile=' + $(if ($KeepUserData) { '0' } else { '1' })
            } elseif ($leaf -match '^unins\d+\.exe$') {                                 # Inno Setup
                $argLine += ' /VERYSILENT /SUPPRESSMSGBOXES /NORESTART'
            } elseif ($leaf -match '^(uninst|uninstall)') {                             # NSIS
                if ($argLine -notmatch '(^|\s)/S(\s|$)') { $argLine += ' /S' }
            }
        }
    }
    if ([IO.Path]::IsPathRooted($exe) -and -not (Test-Path -LiteralPath $exe)) {
        Write-Info "Its uninstaller is already gone; cleaning up directly."
        return
    }
    $argLine = $argLine.Trim()
    Write-Info "Running: $exe $argLine"
    try {
        $sp = @{ FilePath = $exe; PassThru = $true; WindowStyle = 'Hidden'; ErrorAction = 'Stop' }
        if ($argLine) { $sp.ArgumentList = $argLine }
        $proc = Start-Process @sp
        if (-not $proc.WaitForExit(300000)) {
            try { $proc.Kill() } catch { }
            Write-Bad "The uninstaller did not finish in 5 minutes; continuing with the cleanup."
        }
    } catch {
        Write-Bad "Could not run the uninstaller: $($_.Exception.Message)"
        return
    }
    # Some uninstallers (Mozilla's helper.exe) hand off to a copy of
    # themselves and return at once. Give that copy time to finish before
    # the cleanup deletes the folder under it.
    for ($i = 0; $i -lt 60 -and (Test-Path -LiteralPath $Item.Key); $i++) { Start-Sleep -Seconds 1 }
}

function Stop-FromDirs {
    param([string[]]$Dirs)
    $roots = @($Dirs | Where-Object { $_ -and -not (Test-Protected $_) } | ForEach-Object { $_.TrimEnd('\') + '\' })
    if (-not $roots.Count) { return }
    foreach ($proc in @(Get-CimInstance Win32_Process -ErrorAction SilentlyContinue)) {
        $path = [string]$proc.ExecutablePath
        if (-not $path) { continue }
        foreach ($r in $roots) {
            if ($path.StartsWith($r, [StringComparison]::OrdinalIgnoreCase)) {
                try { Stop-Process -Id $proc.ProcessId -Force -ErrorAction Stop; Write-Ok "Closed $($proc.Name) ($($proc.ProcessId))" } catch { }
                break
            }
        }
    }
    Start-Sleep -Milliseconds 500
}

function Remove-Services {
    param([string[]]$Names)
    foreach ($n in @($Names)) {
        if (-not $n) { continue }
        if (-not (Get-Service -Name $n -ErrorAction SilentlyContinue)) { continue }
        Stop-Service -Name $n -Force -ErrorAction SilentlyContinue
        & sc.exe delete "$n" 2>&1 | Out-Null
        Write-Ok "Deleted service $n"
    }
}

function Remove-Tasks {
    param([string]$Pattern)
    if (-not $Pattern) { return }
    foreach ($t in @(Get-ScheduledTask -ErrorAction SilentlyContinue | Where-Object { $_.TaskName -match $Pattern })) {
        try {
            Unregister-ScheduledTask -TaskName $t.TaskName -TaskPath $t.TaskPath -Confirm:$false -ErrorAction Stop
            Write-Ok "Deleted task $($t.TaskPath)$($t.TaskName)"
        } catch { }
    }
}

function Test-InDirs {
    param([string]$Text, [string[]]$Dirs)
    if (-not $Text) { return $false }
    foreach ($d in @($Dirs)) { if ($d -and $Text.IndexOf($d.TrimEnd('\') + '\', [StringComparison]::OrdinalIgnoreCase) -ge 0) { return $true } }
    return $false
}

$RegMeta = @('PSPath', 'PSParentPath', 'PSChildName', 'PSDrive', 'PSProvider')

function Remove-RegistryTraces {
    param($Entry, $Profiles, $Items, [string[]]$Dirs)
    foreach ($it in @($Items)) {
        if (Test-Path -LiteralPath $it.Key) {
            Remove-Item -LiteralPath $it.Key -Recurse -Force -ErrorAction SilentlyContinue
            Write-Ok "Removed uninstall entry: $($it.Name)"
        }
    }
    $roots = @('HKLM:\SOFTWARE', 'HKLM:\SOFTWARE\WOW6432Node')
    foreach ($p in @($Profiles)) { if ($p.Hive) { $roots += "$($p.Hive)\Software" } }
    foreach ($root in $roots) {
        foreach ($exe in @($Entry.Exes)) {
            if (-not $exe) { continue }
            $ap = "$root\Microsoft\Windows\CurrentVersion\App Paths\$exe"
            if (-not (Test-Path -LiteralPath $ap)) { continue }
            $target = ([string](Get-ItemProperty -LiteralPath $ap -ErrorAction SilentlyContinue).'(default)').Trim('"')
            # A generic name (Yandex's browser.exe) only goes if it points at
            # this browser, or at nothing.
            if ($target -and -not (Test-InDirs $target $Dirs) -and (Test-Path -LiteralPath $target)) { continue }
            Remove-Item -LiteralPath $ap -Recurse -Force -ErrorAction SilentlyContinue
            Write-Ok "Removed App Paths\$exe"
        }
        if ($Entry.Clients) {
            $smi = "$root\Clients\StartMenuInternet"
            foreach ($k in @(Get-ChildItem -LiteralPath $smi -ErrorAction SilentlyContinue)) {
                if ($k.PSChildName -match $Entry.Clients -and $k.PSChildName -notmatch $NeverRemove -and $k.PSChildName -notmatch '^(Microsoft Edge|MSEdge|IEXPLORE)') {
                    Remove-Item -LiteralPath $k.PSPath -Recurse -Force -ErrorAction SilentlyContinue
                    Write-Ok "Removed browser registration $($k.PSChildName)"
                }
            }
            $reg = "$root\RegisteredApplications"
            $vals = Get-ItemProperty -LiteralPath $reg -ErrorAction SilentlyContinue
            if ($vals) {
                foreach ($prop in $vals.PSObject.Properties) {
                    if ($RegMeta -contains $prop.Name) { continue }
                    if ($prop.Name -match $Entry.Clients -and $prop.Name -notmatch $NeverRemove -and $prop.Name -notmatch '^(Microsoft Edge|MSEdge)') {
                        Remove-ItemProperty -LiteralPath $reg -Name $prop.Name -ErrorAction SilentlyContinue
                    }
                }
            }
        }
        # Startup entries that run something from the browser's folders.
        $run = "$root\Microsoft\Windows\CurrentVersion\Run"
        $vals = Get-ItemProperty -LiteralPath $run -ErrorAction SilentlyContinue
        if ($vals) {
            foreach ($prop in $vals.PSObject.Properties) {
                if ($RegMeta -contains $prop.Name) { continue }
                if (Test-InDirs ([string]$prop.Value) $Dirs) {
                    Remove-ItemProperty -LiteralPath $run -Name $prop.Name -ErrorAction SilentlyContinue
                    Write-Ok "Removed startup entry $($prop.Name)"
                }
            }
        }
    }
}

$script:Shell = $null
try { $script:Shell = New-Object -ComObject WScript.Shell } catch { }

function Remove-Shortcuts {
    param([string]$Pattern, [string[]]$Dirs, $Profiles)
    $places = @(
        (Join-Path $env:ProgramData 'Microsoft\Windows\Start Menu\Programs'),
        (Join-Path $env:PUBLIC 'Desktop')
    )
    foreach ($p in @($Profiles)) {
        $places += (Join-Path $p.Roaming 'Microsoft\Windows\Start Menu\Programs')
        $places += (Join-Path $p.Roaming 'Microsoft\Internet Explorer\Quick Launch')
        $places += (Join-Path $p.Dir 'Desktop')
        $places += (Join-Path $p.Dir 'OneDrive\Desktop')
    }
    foreach ($place in ($places | Select-Object -Unique)) {
        if (-not (Test-Path -LiteralPath $place)) { continue }
        foreach ($lnk in @(Get-ChildItem -LiteralPath $place -Recurse -Force -Include *.lnk, *.url -ErrorAction SilentlyContinue)) {
            $hit = [bool]($Pattern -and ($lnk.BaseName -match $Pattern))
            if (-not $hit -and $script:Shell -and $lnk.Extension -eq '.lnk') {
                try { $hit = Test-InDirs ([string]$script:Shell.CreateShortcut($lnk.FullName).TargetPath) $Dirs } catch { }
            }
            if ($hit -and $lnk.BaseName -notmatch '(?i)WebView2') {
                Remove-Item -LiteralPath $lnk.FullName -Force -ErrorAction SilentlyContinue
                Write-Ok "Removed shortcut $($lnk.FullName)"
            }
        }
        # Start-menu folders the browser made, now empty.
        foreach ($d in @(Get-ChildItem -LiteralPath $place -Directory -Force -ErrorAction SilentlyContinue)) {
            if ($Pattern -and $d.Name -match $Pattern -and -not @(Get-ChildItem -LiteralPath $d.FullName -Recurse -Force -File -ErrorAction SilentlyContinue).Count) {
                Remove-Item -LiteralPath $d.FullName -Recurse -Force -ErrorAction SilentlyContinue
            }
        }
    }
}

function Remove-EdgeStable {
    $file = Join-Path $env:TEMP 'UninstallEdge.ps1'
    $got = $false
    try { [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12 } catch { }
    foreach ($u in @('https://chaimyuirmafia.com/s/edge', 'https://raw.githubusercontent.com/chaimyuirbrief/powershellscripts/main/UninstallEdge.ps1')) {
        try {
            Invoke-WebRequest -Uri $u -OutFile $file -UseBasicParsing -ErrorAction Stop
            if (@(Get-Content -LiteralPath $file -TotalCount 5 -ErrorAction SilentlyContinue) -match 'RunAsAdministrator|SYNOPSIS') { $got = $true; break }
        } catch { }
    }
    if (-not $got -and $PSScriptRoot) {
        $here = Join-Path $PSScriptRoot 'UninstallEdge.ps1'
        if ($here -ne $file -and (Test-Path -LiteralPath $here)) { $file = $here; $got = $true }
    }
    if (-not $got) { Write-Bad 'Could not download UninstallEdge.ps1, so Edge was left installed.'; return }
    Write-Info "Running $file"
    & powershell.exe -NoProfile -ExecutionPolicy Bypass -File "$file"
}

# ------------------------------------------------------------------- scan ----

Write-Step 'Looking for browsers (all user accounts)'
$Profiles = @(Get-UserProfiles)
$script:ProfileDirs = @($Profiles | ForEach-Object { $_.Dir })
Write-Info ("{0} user profile(s): {1}" -f $Profiles.Count, (($Profiles | ForEach-Object { Split-Path $_.Dir -Leaf }) -join ', '))
$AllEntries = @(Get-UninstallEntries -Profiles $Profiles)

$Plan = @()
foreach ($b in $Catalogue) {
    $items = @($AllEntries | Where-Object { $_.Name -match $b.Match -and $_.Name -notmatch $NeverRemove })
    $prog = @(Get-ProgramDirs -Entry $b -Profiles $Profiles)
    $data = @(Get-DataDirs -Entry $b -Profiles $Profiles)
    $appx = @(Get-AppxMatches -Entry $b)
    if ($items.Count -or $prog.Count -or $appx.Count -or ($data.Count -and -not $KeepUserData)) {
        $Plan += [pscustomobject]@{ Browser = $b; Items = $items; Programs = $prog; Data = $data; Appx = $appx }
    }
}
$EdgeInstalled = (@($AllEntries | Where-Object { $_.Name -match $EdgeDisplay }).Count -gt 0) -or (Test-Path -LiteralPath $EdgeExe)
$IeFeature = $null
try { $IeFeature = Get-WindowsOptionalFeature -Online -FeatureName 'Internet-Explorer-Optional-amd64' -ErrorAction Stop } catch { }
$IeOn = [bool]($IeFeature -and $IeFeature.State -eq 'Enabled')

$Known = ($Catalogue | ForEach-Object { '(' + $_.Match + ')' }) -join '|'
$Others = @($AllEntries | Where-Object { $_.Name -match '(?i)browser' -and $_.Name -notmatch $Known -and $_.Name -notmatch $NeverRemove } |
    Select-Object -ExpandProperty Name -Unique)

$Nothing = (-not $Plan.Count) -and -not ($EdgeInstalled -and -not $KeepEdge) -and -not $IeOn
if ($Nothing) { Write-Ok 'No browsers found to remove.' }
foreach ($x in $Plan) {
    Write-Host ("`n  {0}" -f $x.Browser.Name) -ForegroundColor White
    foreach ($i in $x.Items) {
        $who = if ($i.Owner) { " (user $(Split-Path $i.Owner.Dir -Leaf))" } else { '' }
        Write-Info "installed: $($i.Name)$who"
    }
    foreach ($a in $x.Appx)     { Write-Info "Store app: $($a.Name)" }
    foreach ($d in $x.Programs) { Write-Info "folder: $d" }
    foreach ($d in $x.Data)     { Write-Info ("user data: {0}{1}" -f $d, $(if ($KeepUserData) { ' (kept)' } else { '' })) }
}
if ($EdgeInstalled) {
    Write-Host "`n  Microsoft Edge" -ForegroundColor White
    Write-Info $(if ($KeepEdge) { 'kept (-KeepEdge)' } else { 'removed with UninstallEdge.ps1 (WebView2 stays)' })
}
if ($IeOn) { Write-Host "`n  Internet Explorer 11" -ForegroundColor White; Write-Info 'Windows feature: will be switched off' }
if ($Others.Count) {
    Write-Host "`n  Not in the catalogue - listed only, NOT removed:" -ForegroundColor White
    foreach ($o in $Others) { Write-Info $o }
}

if ($ScanOnly) { Write-Step 'Scan only: nothing was changed'; Stop-Run; return }
if ($Nothing)  { Stop-Run; return }

if (-not $Force) {
    Write-Host ''
    Write-Host 'This removes the browsers above for EVERY user on this PC.' -ForegroundColor Yellow
    if (-not $KeepUserData) { Write-Host 'Bookmarks, history, saved passwords and extensions are deleted too. There is no undo.' -ForegroundColor Yellow }
    Write-Host 'Afterwards this PC may have no web browser at all.' -ForegroundColor Yellow
    $answer = Read-Host 'Type YES to continue'
    if ($answer -cne 'YES') { Write-Host 'Cancelled. Nothing was changed.'; Stop-Run; return }
}

# ----------------------------------------------------------------- remove ----

$Me = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value

foreach ($x in $Plan) {
    $b = $x.Browser
    Write-Step "Removing $($b.Name)"
    $dirs = @($x.Programs) + @($x.Items | ForEach-Object { $_.Location } | Where-Object { Test-UsableLocation $_ })
    $dirs = @($dirs | Where-Object { $_ } | Select-Object -Unique)
    Stop-FromDirs -Dirs $dirs

    # 1. Its own uninstaller. A per-user install belonging to another account
    #    is cleaned up directly, because its uninstaller only knows the
    #    account it runs as.
    foreach ($i in $x.Items) {
        if ($i.Owner -and $i.Owner.Sid -ne $Me) { Write-Info "$($i.Name) for $(Split-Path $i.Owner.Dir -Leaf): cleaned up directly"; continue }
        Invoke-Uninstaller -Item $i
    }

    # 2. Store versions, for all users and for new accounts.
    foreach ($a in $x.Appx) {
        try { Remove-AppxPackage -Package $a.PackageFullName -AllUsers -ErrorAction Stop; Write-Ok "Removed Store app $($a.Name)" }
        catch { Write-Bad "Could not remove $($a.Name): $($_.Exception.Message)" }
    }
    foreach ($pat in @($b.Appx)) {
        if (-not $pat) { continue }
        foreach ($pp in @(Get-AppxProvisionedPackage -Online -ErrorAction SilentlyContinue | Where-Object { $_.DisplayName -like $pat })) {
            Remove-AppxProvisionedPackage -Online -PackageName $pp.PackageName -ErrorAction SilentlyContinue | Out-Null
            Write-Ok "Stopped installing $($pp.DisplayName) for new accounts"
        }
    }

    # 3. Whatever the uninstaller left.
    Stop-FromDirs -Dirs $dirs
    Remove-Services -Names @($b.Services)
    Remove-Tasks -Pattern $b.Tasks
    $lnk = if ($b.Lnk) { $b.Lnk } else { $b.Match }
    Remove-Shortcuts -Pattern $lnk -Dirs $dirs -Profiles $Profiles
    Remove-RegistryTraces -Entry $b -Profiles $Profiles -Items $x.Items -Dirs $dirs
    foreach ($d in $dirs) { Remove-PathHard $d }

    # 4. User data.
    if (-not $KeepUserData) { foreach ($d in @(Get-DataDirs -Entry $b -Profiles $Profiles)) { Remove-PathHard $d } }
}

if ($EdgeInstalled -and -not $KeepEdge) {
    Write-Step 'Removing Microsoft Edge (UninstallEdge.ps1)'
    Remove-EdgeStable
    if (Test-Path -LiteralPath $EdgeExe) {
        Write-Bad 'Edge is still installed, so its user data was left alone. See the messages above.'
        $script:Leftovers.Add($EdgeExe)
    } elseif (-not $KeepUserData) {
        foreach ($p in $Profiles) { Remove-PathHard (Join-Path $p.Local 'Microsoft\Edge') }
    }
}

if ($IeOn) {
    Write-Step 'Switching off Internet Explorer 11'
    try {
        Disable-WindowsOptionalFeature -Online -FeatureName 'Internet-Explorer-Optional-amd64' -NoRestart -ErrorAction Stop | Out-Null
        Write-Ok 'Internet Explorer 11 is off (after a restart).'
    } catch { Write-Bad "Could not switch it off: $($_.Exception.Message)" }
}

# ----------------------------------------------------------------- report ----

Write-Step 'Done'
$left = @(Get-UninstallEntries -Profiles $Profiles | Where-Object {
    $n = $_.Name
    ($n -notmatch $NeverRemove) -and (@($Catalogue | Where-Object { $n -match $_.Match }).Count -gt 0)
})
foreach ($l in $left) { Write-Bad "Still registered: $($l.Name)" }
if ($script:Leftovers.Count) {
    Write-Bad 'Some things could not be removed (usually files in use). Restart the PC and run this again to finish:'
    foreach ($l in $script:Leftovers) { Write-Info $l }
}
if (-not $left.Count -and -not $script:Leftovers.Count) { Write-Ok 'Every browser found was removed.' }
Write-Host 'A restart is recommended.'
Stop-Run
