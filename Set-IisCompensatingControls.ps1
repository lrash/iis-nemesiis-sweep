#Requires -Version 3.0
<#
.SYNOPSIS
    Applies interim compensating controls for the December 2026 IIS / ASP.NET CVEs on hosts
    that cannot be patched yet (or at all), and as defence in depth on hosts that can.

.DESCRIPTION
    PREVIEW BY DEFAULT. Without -Apply it only prints what it would change.
    With -Apply it backs up first, changes only the controls you name, and writes a
    rollback note next to the backup.

    None of this replaces the updates. Microsoft says its interim mitigations "may not
    comprehensively protect against all exploit variants", and there is no workaround
    for CVE-2026-105519 short of the update or restricting who can reach the site.

    Controls (pick the ones you want)
      -LegacyPathHandlingOff   Vendor mitigation for NemesIIS. Machine-wide .NET 4.x switch
                               Switch.System.IO.UseLegacyPathHandling=false (both registry views).
                               Risk: apps relying on old path quirks (trailing dots/spaces, >259 char
                               tricks) may change behaviour. Does nothing for CLR 2.0 pools.
                               Takes effect when worker processes restart (iisreset).
      -UrlLinePragmasOff       Vendor mitigation. Sets <compilation urlLinePragmas="false"> in the
                               root web.config of each .NET 4 framework folder. App-level web.config
                               can still override; the sweep reports those.
      -RequestFiltering        Defence in depth (not vendor-stated). Server-level IIS request
                               filtering denies .../  ...\  winsxs in URLs and query strings, plus
                               externalsource in query strings.
      -BlockCookielessUrls     Defence in depth. Denies /(S( /(A( /(F( /(X( URL markers.
                               BREAKS any application that really uses cookieless sessions or
                               cookieless forms auth: run the sweep first, it lists them.
      -BlockHighBitCharacters  Defence in depth. allowHighBitCharacters=false rejects non-ASCII
                               in URLs (the Unicode-quote stage). BREAKS non-English URLs and file names.
      -DisableHttp2            Interim measure for IIS2Bleed (CVE-2026-145705) where the Windows update
                               is missing. Turns off HTTP/2 and HTTP/3 in http.sys for EVERY service on
                               the host. Breaks gRPC and anything needing HTTP/2. NEEDS A REBOOT.

.EXAMPLE
    .\Set-IisCompensatingControls.ps1 -LegacyPathHandlingOff -UrlLinePragmasOff -RequestFiltering
    # preview only
.EXAMPLE
    .\Set-IisCompensatingControls.ps1 -LegacyPathHandlingOff -UrlLinePragmasOff -RequestFiltering -Apply

.NOTES
    Exit codes: 0 done or nothing to do, 1 preview showed pending changes, 3 failure.
    Test on one representative host per application before rolling out.
#>
[CmdletBinding()]
param(
    [switch]$LegacyPathHandlingOff,
    [switch]$UrlLinePragmasOff,
    [switch]$RequestFiltering,
    [switch]$BlockCookielessUrls,
    [switch]$BlockHighBitCharacters,
    [switch]$DisableHttp2,
    [switch]$Apply,
    [string]$BackupRoot,
    # test hooks: point at copies of the files instead of the live ones
    [string]$ApplicationHostConfig,
    [string[]]$RootWebConfig
)

Set-StrictMode -Version 2
$ErrorActionPreference = 'Stop'
$IsWin = ([Environment]::OSVersion.Platform -eq 'Win32NT')
$TestMode = [bool]($ApplicationHostConfig -or $RootWebConfig)
$script:Pending = 0; $script:Done = 0; $script:Rollback = New-Object System.Collections.ArrayList
$mode = if ($Apply) { 'APPLY' } else { 'PREVIEW' }

function Say { param([string]$Tag, [string]$Text) Write-Host ("[{0,-7}] {1}" -f $Tag, $Text) }
function Get-Reg { param([string]$Path, [string]$Name) try { return (Get-ItemProperty -Path $Path -Name $Name -ErrorAction Stop).$Name } catch { return $null } }

if (-not ($LegacyPathHandlingOff -or $UrlLinePragmasOff -or $RequestFiltering -or $BlockCookielessUrls -or $BlockHighBitCharacters -or $DisableHttp2)) {
    Say 'NOTHING' 'No control selected. See Get-Help .\Set-IisCompensatingControls.ps1 -Full'; exit 0
}
if ($Apply -and -not $TestMode) {
    if (-not $IsWin) { Say 'STOP' 'Apply only works on Windows.'; exit 3 }
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    if (-not (New-Object Security.Principal.WindowsPrincipal($id)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { Say 'STOP' 'Run from an elevated PowerShell.'; exit 3 }
}
if ($Apply -and $TestMode -and ($LegacyPathHandlingOff -or $DisableHttp2 -or -not $RootWebConfig -and $UrlLinePragmasOff)) {
    # registry controls have no file to redirect to
    if ($LegacyPathHandlingOff -or $DisableHttp2) { Say 'STOP' 'Registry controls cannot be applied in test mode.'; exit 3 }
    if ($UrlLinePragmasOff -and -not $RootWebConfig) { Say 'STOP' 'Test mode: give -RootWebConfig to apply -UrlLinePragmasOff to a copy.'; exit 3 }
}

$stamp = (Get-Date).ToString('yyyyMMdd-HHmmss')
if (-not $BackupRoot) { $BackupRoot = if ($IsWin) { Join-Path $env:ProgramData 'IisCompensatingControls' } else { Join-Path ([IO.Path]::GetTempPath()) 'IisCompensatingControls' } }
$BackupDir = Join-Path $BackupRoot $stamp
function Backup-File { param([string]$Path)
    if (-not (Test-Path -LiteralPath $BackupDir)) { [void](New-Item -ItemType Directory -Path $BackupDir -Force) }
    $name = ($Path -replace '[:\\/]', '_')
    $dest = Join-Path $BackupDir $name
    Copy-Item -LiteralPath $Path -Destination $dest -Force
    [void]$script:Rollback.Add("Copy-Item -LiteralPath '$dest' -Destination '$Path' -Force")
}

Say $mode "host=$([Environment]::MachineName)  $(Get-Date -Format s)"

try {
    # ------------------------------------------------------------ registry: legacy path handling
    if ($LegacyPathHandlingOff) {
        $name = 'Switch.System.IO.UseLegacyPathHandling'
        foreach ($k in @('HKLM:\SOFTWARE\Microsoft\.NETFramework\AppContext', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\.NETFramework\AppContext')) {
            if (-not $IsWin) { Say 'SKIP' "$k (not Windows)"; continue }
            $cur = Get-Reg $k $name
            if ("$cur" -eq 'false') { Say 'OK' "$k already false"; continue }
            if (-not $Apply) { Say 'WOULD' "set $k\$name = 'false' (now: '$cur')"; $script:Pending++; continue }
            if (-not (Test-Path $k)) { [void](New-Item -Path $k -Force) }
            Set-ItemProperty -Path $k -Name $name -Value 'false' -Type String
            if ($null -eq $cur) { [void]$script:Rollback.Add("Remove-ItemProperty -Path '$k' -Name '$name'") } else { [void]$script:Rollback.Add("Set-ItemProperty -Path '$k' -Name '$name' -Value '$cur' -Type String") }
            Say 'SET' "$k\$name = 'false'  (run iisreset in a window to make it effective)"; $script:Done++
        }
    }

    # ------------------------------------------------------------ root web.config: urlLinePragmas
    if ($UrlLinePragmasOff) {
        $cfgs = @()
        if ($RootWebConfig) { $cfgs = @($RootWebConfig) }
        elseif ($IsWin) { $cfgs = @(Get-ChildItem "$env:windir\Microsoft.NET" -Directory -Filter 'Framework*' | ForEach-Object { Join-Path $_.FullName 'v4.0.30319\Config\web.config' } | Where-Object { Test-Path -LiteralPath $_ }) }
        if ($cfgs.Count -eq 0) { Say 'SKIP' 'No .NET 4 root web.config found.' }
        foreach ($c in $cfgs) {
            $x = New-Object xml; $x.PreserveWhitespace = $true; $x.Load((Resolve-Path -LiteralPath $c).ProviderPath)
            $sw = $x.SelectSingleNode('/configuration/system.web')
            if (-not $sw) { Say 'SKIP' "$c has no <system.web>; not touching it."; continue }
            $comp = $sw.SelectSingleNode('compilation')
            $cur = if ($comp -and $comp.Attributes['urlLinePragmas']) { $comp.Attributes['urlLinePragmas'].Value } else { $null }
            if ("$cur" -eq 'false') { Say 'OK' "$c already urlLinePragmas=false"; continue }
            if (-not $Apply) { Say 'WOULD' "set <compilation urlLinePragmas=`"false`"> in $c (now: '$cur')"; $script:Pending++; continue }
            Backup-File $c
            if (-not $comp) { $comp = $x.CreateElement('compilation'); [void]$sw.AppendChild($comp) }
            $comp.SetAttribute('urlLinePragmas', 'false')
            $x.Save((Resolve-Path -LiteralPath $c).ProviderPath)
            Say 'SET' "urlLinePragmas=false in $c"; $script:Done++
        }
    }

    # ------------------------------------------------------------ request filtering
    if ($RequestFiltering -or $BlockCookielessUrls -or $BlockHighBitCharacters) {
        $ah = $ApplicationHostConfig
        if (-not $ah -and $IsWin) { $ah = "$env:windir\System32\inetsrv\config\applicationHost.config" }
        if (-not $ah -or -not (Test-Path -LiteralPath $ah)) { throw "applicationHost.config not found: $ah" }
        $x = New-Object xml; $x.Load((Resolve-Path -LiteralPath $ah).ProviderPath)
        $hasModule = $x.SelectSingleNode("/configuration/system.webServer/globalModules/add[@name='RequestFilteringModule']")
        if (-not $hasModule) { throw 'The Request Filtering module is not installed. Add it first: Install-WindowsFeature Web-Filtering' }
        $rf = $x.SelectSingleNode('/configuration/system.webServer/security/requestFiltering')
        $haveUrl = @(); $haveQ = @(); $hb = $null
        if ($rf) {
            $haveUrl = @($rf.SelectNodes('denyUrlSequences/add') | ForEach-Object { $_.GetAttribute('sequence') })
            $haveQ = @($rf.SelectNodes('denyQueryStringSequences/add') | ForEach-Object { $_.GetAttribute('sequence') })
            if ($rf.Attributes['allowHighBitCharacters']) { $hb = $rf.Attributes['allowHighBitCharacters'].Value }
        }
        $wantUrl = @(); $wantQ = @()
        if ($RequestFiltering) { $wantUrl += '.../', '...\', 'winsxs'; $wantQ += '.../', '...\', 'winsxs', 'externalsource' }
        if ($BlockCookielessUrls) { $wantUrl += '(S(', '(A(', '(F(', '(X(' }
        $todo = @()
        foreach ($s in $wantUrl) { if ($haveUrl -notcontains $s) { $todo += @{ Coll = 'denyUrlSequences'; Seq = $s } } else { Say 'OK' "URL deny rule already present: $s" } }
        foreach ($s in $wantQ) { if ($haveQ -notcontains $s) { $todo += @{ Coll = 'denyQueryStringSequences'; Seq = $s } } else { Say 'OK' "query deny rule already present: $s" } }
        $setHighBit = ($BlockHighBitCharacters -and "$hb" -ne 'false')
        if ($BlockHighBitCharacters -and -not $setHighBit) { Say 'OK' 'allowHighBitCharacters already false' }

        if (-not $Apply) {
            foreach ($t in $todo) { Say 'WOULD' "add $($t.Coll): $($t.Seq)"; $script:Pending++ }
            if ($setHighBit) { Say 'WOULD' "set allowHighBitCharacters=false (now: '$hb')"; $script:Pending++ }
        } elseif ($todo.Count -or $setHighBit) {
            if ($TestMode) { throw 'Request filtering changes go through appcmd.exe and cannot be applied to a copy. Preview only in test mode.' }
            $appcmd = "$env:windir\System32\inetsrv\appcmd.exe"
            Backup-File $ah
            & $appcmd add backup "CompControls-$stamp" | Out-Null
            if ($LASTEXITCODE -ne 0) { throw "appcmd could not take an IIS config backup (exit $LASTEXITCODE). Nothing changed." }
            [void]$script:Rollback.Add("& '$appcmd' restore backup 'CompControls-$stamp'   # restores ALL IIS config to this point")
            $sec = 'system.webServer/security/requestFiltering'
            foreach ($t in $todo) {
                $out = & $appcmd set config "-section:$sec" "/+$($t.Coll).[sequence='$($t.Seq)']" /commit:apphost 2>&1
                if ($LASTEXITCODE -ne 0) { throw "appcmd failed adding $($t.Coll) '$($t.Seq)': $out" }
                Say 'SET' "$($t.Coll): $($t.Seq)"; $script:Done++
            }
            if ($setHighBit) {
                $out = & $appcmd set config "-section:$sec" /allowHighBitCharacters:false /commit:apphost 2>&1
                if ($LASTEXITCODE -ne 0) { throw "appcmd failed setting allowHighBitCharacters: $out" }
                Say 'SET' 'allowHighBitCharacters=false'; $script:Done++
            }
        }
    }

    # ------------------------------------------------------------ http.sys: HTTP/2 and HTTP/3 off
    if ($DisableHttp2) {
        $k = 'HKLM:\SYSTEM\CurrentControlSet\Services\HTTP\Parameters'
        if (-not $IsWin) { Say 'SKIP' "$k (not Windows)" }
        else {
            $build = [int](Get-Reg 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' 'CurrentBuildNumber')
            if ($build -lt 10240) { Say 'SKIP' "Build $build has no HTTP/2 in http.sys; nothing to disable." }
            else {
                foreach ($n in @('EnableHttp2Tls', 'EnableHttp2Cleartext', 'EnableHttp3')) {
                    $cur = Get-Reg $k $n
                    if ($cur -eq 0) { Say 'OK' "$n already 0"; continue }
                    if (-not $Apply) { Say 'WOULD' "set $k\$n = 0 (now: '$cur'), reboot required"; $script:Pending++; continue }
                    Set-ItemProperty -Path $k -Name $n -Value 0 -Type DWord
                    if ($null -eq $cur) { [void]$script:Rollback.Add("Remove-ItemProperty -Path '$k' -Name '$n'") } else { [void]$script:Rollback.Add("Set-ItemProperty -Path '$k' -Name '$n' -Value $cur -Type DWord") }
                    Say 'SET' "$n = 0  (REBOOT REQUIRED)"; $script:Done++
                }
            }
        }
    }
}
catch {
    Say 'FAILED' $_.Exception.Message
    if ($script:Rollback.Count) { Say 'NOTE' 'Some changes were made before the failure. Rollback commands follow.'; $script:Rollback | ForEach-Object { Write-Host "    $_" } }
    exit 3
}

if ($Apply) {
    if ($script:Rollback.Count) {
        if (-not (Test-Path -LiteralPath $BackupDir)) { [void](New-Item -ItemType Directory -Path $BackupDir -Force) }
        $note = Join-Path $BackupDir 'rollback.txt'
        @("# Rollback for changes made $stamp on $([Environment]::MachineName). Run elevated, newest first.") + $(if ($script:Rollback.Count) { $rb = @($script:Rollback); [array]::Reverse($rb); $rb }) | Set-Content -LiteralPath $note -Encoding UTF8
        Say 'BACKUP' "Backups and rollback commands: $BackupDir"
    }
    Say 'DONE' "$($script:Done) change(s) made. Next: restart worker processes (iisreset) or reboot as noted, test each application, then re-run Invoke-IisSweep.ps1."
    exit 0
} else {
    Say 'PREVIEW' "$($script:Pending) change(s) pending. Nothing was changed. Add -Apply to make them."
    if ($script:Pending) { exit 1 } else { exit 0 }
}
