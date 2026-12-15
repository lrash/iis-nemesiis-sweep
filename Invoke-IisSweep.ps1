#Requires -Version 3.0
<#
.SYNOPSIS
    Read-only vulnerability, mitigation and indicator-of-compromise sweep for IIS hosts
    (CVE-2026-142748 "NemesIIS", CVE-2026-105519, CVE-2026-145705 "IIS2Bleed").

.DESCRIPTION
    Changes nothing on the host. Reads registry, IIS and .NET config, web roots, web logs,
    the ASP.NET compile cache and event logs, then writes findings to -OutputPath.

    Sections
      INVENTORY   what the host is (OS, build, IIS, .NET Framework, hosted products)
      PATCH       patch state against baseline.json (edit that file, not this script)
      MITIGATION  whether the vendor's interim mitigations are in place
      CONFIG      per-site and per-application exposure
      IOC         indicators of compromise in logs, files, compile cache and events

    Severity
      CRITICAL  strong sign of compromise        HIGH  probable compromise or unpatched and exposed
      WARN      needs a person to look           GAP   could not be determined (missing data)
      OK        checked and fine                 INFO  context

    A clean sweep is NOT proof a host is uncompromised. CVE-2026-105519 leaves nothing on
    disk, logs roll over, and an attacker with code execution can edit logs.

.PARAMETER DaysBack
    How far back to look in logs, files and events. Default 21 (covers 24 Nov onward on 15 Dec 2026).

.PARAMETER ApplicationHostConfig / LogPath / WebRoot / TempAspNetPath
    Overrides. Use them to analyse evidence copied off a host (works on any OS with PowerShell).

.PARAMETER PassThru
    Return the result object instead of printing (used by Invoke-FleetSweep.ps1).
    -NoFiles also stops it writing result files on the host.

.EXAMPLE
    .\Invoke-IisSweep.ps1                      # run elevated on the IIS host
.EXAMPLE
    .\Invoke-IisSweep.ps1 -LogPath D:\evidence\W3SVC1 -SkipFiles -SkipEvents   # offline log triage

.NOTES
    Exit codes: 0 nothing above INFO/OK, 1 WARN or GAP, 2 HIGH or CRITICAL, 3 script failure.
    Runs on Windows PowerShell 3.0+ (Server 2012 and later) and PowerShell 7.
#>
[CmdletBinding()]
param(
    [string]$OutputPath,
    [string]$BaselinePath,
    [string]$BaselineJson,
    [ValidateRange(1, 365)][int]$DaysBack = 21,
    [string]$ApplicationHostConfig,
    [string[]]$LogPath,
    [string[]]$WebRoot,
    [string[]]$TempAspNetPath,
    [switch]$SkipLogs,
    [switch]$SkipFiles,
    [switch]$SkipEvents,
    [ValidateRange(100, 200000)][int]$MaxHitRows = 5000,
    [switch]$PassThru,
    [switch]$NoFiles
)

Set-StrictMode -Version 2
$ErrorActionPreference = 'Stop'

$script:IsWin      = ([Environment]::OSVersion.Platform -eq 'Win32NT')
$script:HostName   = [Environment]::MachineName
$script:Since      = (Get-Date).AddDays(-$DaysBack)
$script:Findings   = New-Object System.Collections.ArrayList
$script:LogHits    = New-Object System.Collections.ArrayList
$script:FileHits   = New-Object System.Collections.ArrayList
$script:SevRank    = @{ 'INFO' = 0; 'OK' = 0; 'GAP' = 1; 'WARN' = 1; 'HIGH' = 2; 'CRITICAL' = 3 }
$script:Offline    = [bool]($ApplicationHostConfig -or $LogPath -or $WebRoot -or $TempAspNetPath)
$script:RegLegacyPathOff = $false

function Add-Finding {
    param([string]$Section, [string]$Check, [string]$Severity, [string]$Detail, [string]$Evidence = '')
    [void]$script:Findings.Add((New-Object psobject -Property ([ordered]@{
        Host = $script:HostName; Section = $Section; Check = $Check
        Severity = $Severity; Detail = $Detail; Evidence = $Evidence
    })))
}

$script:Failed = @{}; $script:Elevated = $false; $script:EventGap = $false
function Invoke-Section {
    # One broken check must not stop the rest of the sweep.
    param([string]$Name, [scriptblock]$Body)
    Write-Verbose "Section: $Name"
    try { & $Body }
    catch { $script:Failed[$Name] = 1; Add-Finding $Name 'Section error' 'GAP' "This check failed and is incomplete: $($_.Exception.Message)" "$($_.InvocationInfo.ScriptLineNumber)" }
}

function Test-VendorType {
    # True when a managed type string looks like a Microsoft framework type: namespace, assembly and (when given) public key token all agree.
    param([string]$TypeName)
    if (-not $TypeName) { return $true }
    $parts = @($TypeName -split ',' | ForEach-Object { $_.Trim() })
    if ($parts[0] -notmatch '^(System|Microsoft)\.') { return $false }
    if ($parts.Count -gt 1 -and $parts[1] -notmatch '^(System|Microsoft|mscorlib)(\.|$)') { return $false }
    if ($TypeName -match '(?i)PublicKeyToken=([0-9a-f]{16})' -and (@('b03f5f7f11d50a3a', '31bf3856ad364e35', 'b77a5c561934e089', '71e9bce111e9429c') -notcontains $Matches[1].ToLower())) { return $false }
    return $true
}

function Get-Reg {
    param([string]$Path, [string]$Name)
    try { return (Get-ItemProperty -Path $Path -Name $Name -ErrorAction Stop).$Name } catch { return $null }
}

function Expand-Env { param([string]$s) if ($s) { [Environment]::ExpandEnvironmentVariables($s) } else { $s } }

function Get-Attr {
    param($Node, [string]$Name)
    if ($null -eq $Node) { return $null }
    if ($Node.Attributes -and $Node.Attributes[$Name]) { return $Node.Attributes[$Name].Value }
    return $null
}

function Get-Sha256 {
    param([string]$Path)
    try {
        $fs = [IO.File]::Open($Path, 'Open', 'Read', 'ReadWrite')
        try { $h = $null; try { $h = New-Object Security.Cryptography.SHA256CryptoServiceProvider } catch { $h = [Security.Cryptography.SHA256]::Create() }; return ([BitConverter]::ToString($h.ComputeHash($fs)) -replace '-', '') }
        finally { $fs.Dispose() }
    } catch { return '' }
}

function Read-TextShared {
    param([string]$Path)
    $fs = [IO.File]::Open($Path, 'Open', 'Read', 'ReadWrite')
    try { $sr = New-Object IO.StreamReader($fs, $true); return $sr.ReadToEnd() } finally { $fs.Dispose() }
}

function Join-Sample { param($Items, [int]$Max = 15)
    $a = @($Items); $s = (@($a | Select-Object -First $Max) -join '; ')
    if ($a.Count -gt $Max) { $s += " ... (+$($a.Count - $Max) more)" }
    return $s
}

# ---------------------------------------------------------------- baseline
$script:Baseline = $null
try {
    if ($BaselineJson) { $script:Baseline = $BaselineJson | ConvertFrom-Json }
    else {
        if (-not $BaselinePath -and $PSScriptRoot) { $BaselinePath = Join-Path $PSScriptRoot 'baseline.json' }
        if ($BaselinePath -and (Test-Path -LiteralPath $BaselinePath)) {
            $script:Baseline = (Get-Content -LiteralPath $BaselinePath -Raw) | ConvertFrom-Json
        }
    }
} catch { Add-Finding 'PATCH' 'Baseline' 'GAP' "baseline.json could not be read: $($_.Exception.Message)" }
if (-not $script:Baseline) { Add-Finding 'PATCH' 'Baseline' 'GAP' 'No baseline.json found. Patch state cannot be judged; everything else still runs.' }

function Get-BaselineProp { param($Obj, [string]$Name)
    if ($null -eq $Obj) { return $null }
    $p = $Obj.PSObject.Properties[$Name]; if ($p) { return $p.Value } ; return $null
}

# ---------------------------------------------------------------- INVENTORY + PATCH
$script:Build = 0; $script:Ubr = $null; $script:Boot = $null; $script:IsServer = $true; $script:IisPresent = $false; $script:AspNetEnabled = $null

Invoke-Section 'INVENTORY' {
    if (-not $script:IsWin) { Add-Finding 'INVENTORY' 'Platform' 'INFO' 'Not running on Windows: offline evidence mode. Registry, patch and event checks are skipped.'; return }
    $wid = [Security.Principal.WindowsIdentity]::GetCurrent()
    if (-not (New-Object Security.Principal.WindowsPrincipal($wid)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        Add-Finding 'INVENTORY' 'Not elevated' 'GAP' 'The sweep is not running as administrator. IIS config, the Security log, Defender exclusions and parts of web roots will be unreadable, and missing data can look like a clean result. Re-run elevated.'
    } else { $script:Elevated = $true }

    $cv = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
    $script:Build = [int](Get-Reg $cv 'CurrentBuildNumber')
    $ubr = Get-Reg $cv 'UBR'
    $product = Get-Reg $cv 'ProductName'
    $os = $null
    try { $os = Get-CimInstance Win32_OperatingSystem -ErrorAction Stop } catch { try { $os = Get-WmiObject Win32_OperatingSystem } catch { } }
    $boot = $null
    if ($os) {
        $script:IsServer = ($os.ProductType -ne 1)
        $boot = $os.LastBootUpTime
        if ($boot -is [string]) { $boot = [Management.ManagementDateTimeConverter]::ToDateTime($boot) }
    }
    $script:Ubr = $ubr; $script:Boot = $boot
    Add-Finding 'INVENTORY' 'Operating system' 'INFO' "$product, build $($script:Build).$ubr, last boot $boot" $(if ($script:IsServer) { 'server' } else { 'client' })

    $inet = 'HKLM:\SOFTWARE\Microsoft\InetStp'
    $iisVer = Get-Reg $inet 'VersionString'
    if ($iisVer) {
        $script:IisPresent = $true
        $svc = Get-Service W3SVC -ErrorAction SilentlyContinue
        $svcState = if ($svc) { "$($svc.Status)" } else { 'service not found' }
        Add-Finding 'INVENTORY' 'IIS' 'INFO' "IIS $iisVer installed, W3SVC $svcState"
        $comp = "$inet\Components"
        $a35 = Get-Reg $comp 'ASPNET'; $a45 = Get-Reg $comp 'ASPNET45'
        $script:AspNetEnabled = ($a35 -eq 1 -or $a45 -eq 1)
        if ($script:AspNetEnabled) { Add-Finding 'INVENTORY' 'ASP.NET in IIS' 'INFO' "ASP.NET (.NET Framework) is enabled in IIS (3.5: $([bool]($a35 -eq 1)), 4.x: $([bool]($a45 -eq 1))). This is the NemesIIS attack surface." }
        else { Add-Finding 'INVENTORY' 'ASP.NET in IIS' 'OK' 'ASP.NET (.NET Framework) feature is not enabled in IIS. NemesIIS (CVE-2026-142748) exposure is reduced; the IIS and http.sys CVEs still apply.' }
    } else {
        Add-Finding 'INVENTORY' 'IIS' 'INFO' 'IIS is not installed (no InetStp key). http.sys may still be used by other services (WinRM, WSUS clients, SQL RS).'
    }

    $rel = Get-Reg 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full' 'Release'
    $netVer = 'not installed'
    if ($rel) {
        $netVer = if ($rel -ge 533320) { '4.8.1' } elseif ($rel -ge 528040) { '4.8' } elseif ($rel -ge 461808) { '4.7.2' } elseif ($rel -ge 461308) { '4.7.1' } elseif ($rel -ge 460798) { '4.7' } elseif ($rel -ge 394802) { '4.6.2' } elseif ($rel -ge 394254) { '4.6.1' } elseif ($rel -ge 393295) { '4.6' } else { 'older than 4.6' }
    }
    $net35 = Get-Reg 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v3.5' 'Install'
    $dllInfo = @()
    foreach ($p in @("$env:windir\Microsoft.NET\Framework64\v4.0.30319\System.Web.dll", "$env:windir\Microsoft.NET\Framework64\v2.0.50727\System.Web.dll", "$env:windir\System32\drivers\http.sys")) {
        if (Test-Path -LiteralPath $p) { $dllInfo += ("{0}={1}" -f (Split-Path $p -Leaf), (Get-Item -LiteralPath $p).VersionInfo.FileVersion) }
    }
    Add-Finding 'INVENTORY' '.NET Framework' 'INFO' ".NET Framework 4.x: $netVer (release $rel); 3.5 installed: $([bool]($net35 -eq 1))" ($dllInfo -join '; ')
    if ($rel -and $rel -lt 394802) { Add-Finding 'PATCH' '.NET Framework version' 'WARN' ".NET Framework $netVer is out of support and gets no fix. Move to 4.8 / 4.8.1, then apply the 8 Dec update." }

    $roles = @()
    if (Test-Path 'HKLM:\SOFTWARE\Microsoft\ExchangeServer') { $roles += 'Exchange' }
    if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Shared Tools\Web Server Extensions') { $roles += 'SharePoint' }
    if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Update Services\Server\Setup') { $roles += 'WSUS' }
    if (Test-Path "$env:windir\Web\RDWeb") { $roles += 'RD Web Access' }
    if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Office Server') { $roles += 'Office Server / Office Online Server' }
    if ($roles.Count) { Add-Finding 'INVENTORY' 'Hosted products' 'INFO' "Detected: $($roles -join ', '). These ship their own ASP.NET sites; follow each product team's guidance as well." }

    foreach ($pf in @($env:ProgramFiles, ${env:ProgramFiles(x86)})) {
        if ($pf) { $ie = Join-Path $pf 'IIS Express\iisexpress.exe'
            if (Test-Path -LiteralPath $ie) {
                $fixed = (Get-BaselineProp $script:Baseline 'iisExpressFixedVisualStudio') -join ', '
                Add-Finding 'PATCH' 'IIS Express' 'WARN' "IIS Express found ($((Get-Item -LiteralPath $ie).VersionInfo.FileVersion)). It is fixed through Visual Studio, not Windows Update. Fixed Visual Studio versions: $fixed" $ie
            } }
    }
}

Invoke-Section 'PATCH' {
    if (-not $script:IsWin -or -not $script:Baseline) { return }
    $table = if ($script:IsServer) { Get-BaselineProp $script:Baseline 'server' } else { Get-BaselineProp $script:Baseline 'client' }
    $entry = Get-BaselineProp $table "$($script:Build)"
    $hotfix = @()
    try { $hotfix = @(Get-HotFix -ErrorAction Stop) } catch { Add-Finding 'PATCH' 'Hotfix list' 'GAP' "Get-HotFix failed: $($_.Exception.Message)" }
    $ids = @($hotfix | ForEach-Object { $_.HotFixID })
    # Windows Update history as a second source: Get-HotFix does not list every .NET Framework update
    $histKbs = @()
    try {
        $us = New-Object -ComObject Microsoft.Update.Session; $se = $us.CreateUpdateSearcher(); $n = $se.GetTotalHistoryCount()
        if ($n -gt 0) { foreach ($e in $se.QueryHistory(0, [Math]::Min($n, 400))) { if ($e.ResultCode -eq 2 -and $e.Operation -eq 1 -and "$($e.Title)" -match '(KB\d{6,8})') { $histKbs += $Matches[1] } } }
    } catch { }
    $histOnly = @($histKbs | Select-Object -Unique | Where-Object { $ids -notcontains $_ })
    # History survives an uninstall, so it never counts as "installed" by itself.

    if (-not $entry) {
        Add-Finding 'PATCH' 'OS fix availability' 'HIGH' "Build $($script:Build) is not in the baseline: treat as out of support with no fix. Isolate and apply compensating controls (runbook track B)."
    } elseif (Get-BaselineProp $entry 'noFix') {
        Add-Finding 'PATCH' 'OS fix availability' 'HIGH' "$($entry.name): no security update exists for these CVEs. Sources say IIS with ASP.NET on this OS is vulnerable to NemesIIS. Isolate, apply compensating controls, plan replacement (runbook track B)."
    } else {
        $oob = $entry.oobKb; $hp = Get-BaselineProp $entry 'hotpatchKb'; $fixedUbr = Get-BaselineProp $entry 'fixedUbr'
        $ubrOk = ($fixedUbr -and $script:Ubr -and ([int]$script:Ubr -ge [int]$fixedUbr))
        $kbOk = (($ids -contains $oob) -or ($hp -and ($ids -contains $hp)))
        if ($ubrOk -or $kbOk) {
            Add-Finding 'PATCH' 'Windows update (CVE-2026-105519, CVE-2026-145705)' 'OK' "$($entry.name) is at or past the 10 Dec out-of-band fix ($oob, build $($script:Build).$fixedUbr)." "current $($script:Build).$($script:Ubr); KB listed: $kbOk"
        } else {
            Add-Finding 'PATCH' 'Windows update (CVE-2026-105519, CVE-2026-145705)' 'HIGH' "$($entry.name) is missing the 10 Dec out-of-band update $oob (needs build $($script:Build).$fixedUbr or later)." "current $($script:Build).$($script:Ubr)"
        }
        $dn = @(Get-BaselineProp $entry 'dotnetKbs')
        $since8 = @($hotfix | Where-Object { $_.InstalledOn -and $_.InstalledOn -ge [datetime]$script:Baseline.patchReleaseDate } | ForEach-Object { "$($_.HotFixID) ($($_.Description), $("{0:yyyy-MM-dd}" -f $_.InstalledOn))" })
        if ($dn.Count -eq 0) {
            Add-Finding 'PATCH' '.NET Framework update (CVE-2026-142748)' 'GAP' 'UNCONFIRMED: baseline.json has no .NET Framework KB for this OS. Look up CVE-2026-142748 in the Microsoft Security Update Guide, add the KB numbers, and re-run. The Windows update alone does NOT fix NemesIIS.' ("Updates installed since 8 Dec: " + (Join-Sample $since8 20))
        } else {
            $have = @($dn | Where-Object { $ids -contains $_ })
            if ($have.Count) { Add-Finding 'PATCH' '.NET Framework update (CVE-2026-142748)' 'OK' "8 Dec .NET Framework update present: $($have -join ', ')" }
            elseif (@($dn | Where-Object { $histOnly -contains $_ }).Count) { Add-Finding 'PATCH' '.NET Framework update (CVE-2026-142748)' 'WARN' "Windows Update history says the 8 Dec .NET Framework update installed ($((@($dn | Where-Object { $histOnly -contains $_ })) -join ', ')), but the installed-updates list does not show it. Either this update type is not listed there, or it was removed afterwards. Confirm under Installed Updates (or DISM /Online /Get-Packages) before counting this host as patched." ("Updates installed since 8 Dec: " + (Join-Sample $since8 20)) }
            else { Add-Finding 'PATCH' '.NET Framework update (CVE-2026-142748)' 'HIGH' "None of the expected .NET Framework updates are installed ($($dn -join ', ')). NemesIIS is NOT fixed by the Windows update alone." ("Updates installed since 8 Dec: " + (Join-Sample $since8 20)) }
        }
    }

    $pending = @()
    if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') { $pending += 'CBS RebootPending' }
    if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired') { $pending += 'Windows Update RebootRequired' }
    if ($pending.Count) { Add-Finding 'PATCH' 'Reboot' 'HIGH' 'A reboot is pending. The fixes are not active until the host restarts; recycling app pools or restarting IIS is not enough.' ($pending -join '; ') }
    else {
        $newest = $hotfix | Where-Object { $_.InstalledOn } | Sort-Object InstalledOn -Descending | Select-Object -First 1
        if ($newest -and $script:Boot -and ($newest.InstalledOn.Date -gt $script:Boot.Date)) {
            Add-Finding 'PATCH' 'Reboot' 'WARN' "Newest update ($($newest.HotFixID), $("{0:yyyy-MM-dd}" -f $newest.InstalledOn)) is dated after the last boot ($($script:Boot)). Confirm the host restarted after patching."
        } else { Add-Finding 'PATCH' 'Reboot' 'OK' "No pending-reboot flag; last boot $($script:Boot)." }
    }
}

# ---------------------------------------------------------------- applicationHost.config
$script:Sites = @(); $script:Pools = @{}; $script:AppRoots = @(); $script:LogDirs = @(); $script:AppHostXml = $null; $script:WebPorts = @()

Invoke-Section 'CONFIG' {
    $ah = $ApplicationHostConfig
    if (-not $ah -and $script:IsWin) { $ah = "$env:windir\System32\inetsrv\config\applicationHost.config" }
    if (-not $ah -or -not (Test-Path -LiteralPath $ah)) {
        if ($script:IisPresent -or $ApplicationHostConfig) { Add-Finding 'CONFIG' 'applicationHost.config' 'GAP' "Not found or not readable: $ah (run elevated)." }
        return
    }
    $xml = New-Object xml; $xml.Load((Resolve-Path -LiteralPath $ah).ProviderPath); $script:AppHostXml = $xml

    $defClr = 'v4.0'
    $pd = $xml.SelectSingleNode('/configuration/system.applicationHost/applicationPools/applicationPoolDefaults')
    if (Get-Attr $pd 'managedRuntimeVersion') { $defClr = Get-Attr $pd 'managedRuntimeVersion' }
    foreach ($p in @($xml.SelectNodes('/configuration/system.applicationHost/applicationPools/add'))) {
        $clr = Get-Attr $p 'managedRuntimeVersion'; if ($null -eq $clr) { $clr = $defClr }
        $pm = $p.SelectSingleNode('processModel')
        $script:Pools[(Get-Attr $p 'name')] = New-Object psobject -Property @{ Clr = $clr; Pipeline = (Get-Attr $p 'managedPipelineMode'); Identity = (Get-Attr $pm 'identityType'); User = (Get-Attr $pm 'userName') }
    }

    $defLog = '%SystemDrive%\inetpub\logs\LogFiles'
    $sd = $xml.SelectSingleNode('/configuration/system.applicationHost/sites/siteDefaults/logFile')
    if (Get-Attr $sd 'directory') { $defLog = Get-Attr $sd 'directory' }
    $logDirs = @($defLog)
    $defPoolNode = $xml.SelectSingleNode('/configuration/system.applicationHost/sites/applicationDefaults')
    $defPool = Get-Attr $defPoolNode 'applicationPool'; if (-not $defPool) { $defPool = 'DefaultAppPool' }

    foreach ($s in @($xml.SelectNodes('/configuration/system.applicationHost/sites/site'))) {
        $sname = Get-Attr $s 'name'
        $binds = @($s.SelectNodes('bindings/binding') | ForEach-Object { "$(Get-Attr $_ 'protocol')/$(Get-Attr $_ 'bindingInformation')" })
        $lf = $s.SelectSingleNode('logFile'); if (Get-Attr $lf 'directory') { $logDirs += (Get-Attr $lf 'directory') }
        foreach ($b in $binds) { if ($b -match '^https?/[^:]*:(\d+):') { $script:WebPorts += $Matches[1] } }
        $pubBind = @($binds | Where-Object { $_ -match '^https?/' -and $_ -notmatch '/(127\.0\.0\.1|\[::1\]):' -and $_ -notmatch ':localhost$' })
        Add-Finding 'CONFIG' "Site: $sname" 'INFO' "Bindings: $($binds -join ', ')" $(if ($pubBind.Count) { 'listens beyond loopback: confirm whether it is reachable from the internet' } else { 'loopback only' })
        foreach ($a in @($s.SelectNodes('application'))) {
            $pool = Get-Attr $a 'applicationPool'; if (-not $pool) { $pool = $defPool }
            $clr = if ($script:Pools.ContainsKey($pool)) { $script:Pools[$pool].Clr } else { $defClr }
            foreach ($v in @($a.SelectNodes('virtualDirectory'))) {
                $phys = Expand-Env (Get-Attr $v 'physicalPath')
                $script:AppRoots += New-Object psobject -Property @{ Site = $sname; App = (Get-Attr $a 'path'); VDir = (Get-Attr $v 'path'); Path = $phys; Pool = $pool; Clr = $clr }
            }
        }
    }
    $script:LogDirs = @($logDirs | ForEach-Object { Expand-Env $_ } | Select-Object -Unique)

    $v2 = @($script:AppRoots | Where-Object { $_.Clr -like 'v2*' } | ForEach-Object { "$($_.Site)$($_.App) [$($_.Pool)]" } | Select-Object -Unique)
    if ($v2.Count) { Add-Finding 'MITIGATION' 'CLR 2.0 application pools' 'HIGH' 'These applications run on .NET 2.0-3.5. The UseLegacyPathHandling mitigation cannot be applied to them. Without the patch they need isolation or migration to a 4.x pool.' (Join-Sample $v2 30) }
    $noManaged = @($script:Pools.GetEnumerator() | Where-Object { $_.Value.Clr -eq '' } | ForEach-Object { $_.Key })
    if ($noManaged.Count) { Add-Finding 'CONFIG' 'No-managed-code pools' 'OK' 'These pools load no .NET Framework runtime (ASP.NET Core or static content): not exposed to NemesIIS.' (Join-Sample $noManaged 30) }
    $highPriv = @($script:Pools.GetEnumerator() | Where-Object { $_.Value.Identity -eq 'LocalSystem' } | ForEach-Object { $_.Key })
    if ($highPriv.Count) { Add-Finding 'CONFIG' 'App pools running as LocalSystem' 'WARN' 'Code execution in these pools is immediately SYSTEM. Move to ApplicationPoolIdentity or a gMSA with least privilege.' (Join-Sample $highPriv 30) }

    # request filtering (defence in depth, see runbook)
    $rf = $xml.SelectSingleNode('/configuration/system.webServer/security/requestFiltering')
    $deny = @(); $denyQ = @(); $highBit = $null
    if ($rf) {
        $deny = @($rf.SelectNodes('denyUrlSequences/add') | ForEach-Object { Get-Attr $_ 'sequence' })
        $denyQ = @($rf.SelectNodes('denyQueryStringSequences/add') | ForEach-Object { Get-Attr $_ 'sequence' })
        $highBit = Get-Attr $rf 'allowHighBitCharacters'
    }
    $want = @('.../', 'winsxs')
    $missing = @($want | Where-Object { $deny -notcontains $_ })
    if ($missing.Count -eq 0) { Add-Finding 'MITIGATION' 'Request filtering deny rules' 'OK' 'Server-level request filtering denies the exploit URL shapes.' "url: $($deny -join ' | '); query: $($denyQ -join ' | '); allowHighBitCharacters=$highBit" }
    else { Add-Finding 'MITIGATION' 'Request filtering deny rules' 'WARN' "Server-level request filtering does not deny: $($missing -join '  ') . Defence in depth only; see Set-IisCompensatingControls.ps1 -RequestFiltering." "url: $($deny -join ' | '); allowHighBitCharacters=$highBit" }

    # native modules loaded into every worker process: a favourite persistence spot
    $odd = @()
    foreach ($m in @($xml.SelectNodes('/configuration/system.webServer/globalModules/add'))) {
        $img = Expand-Env (Get-Attr $m 'image')
        if ($img -and ($img -notmatch '(?i)\\system32\\inetsrv\\|\\Microsoft\.NET\\Framework|\\Program Files( \(x86\))?\\(IIS|Microsoft)|\\SysWOW64\\inetsrv\\')) {
            $sig = ''
            if ($script:IsWin -and (Test-Path -LiteralPath $img)) { try { $sg = Get-AuthenticodeSignature -LiteralPath $img; $sig = "$($sg.Status)" ; if ($sg.SignerCertificate) { $sig += " / $($sg.SignerCertificate.Subject)" } } catch { } }
            $odd += "$(Get-Attr $m 'name') -> $img [$sig]"
        }
    }
    $winDir = if ($script:IsWin -and $env:windir) { [regex]::Escape($env:windir) } else { '(?:[a-z]:\\windows|%windir%|%systemroot%)' }
    $std = "(?i)^`"?(?:$winDir\\(?:system32|syswow64)\\inetsrv\\|$winDir\\Microsoft\.NET\\Framework(?:64)?\\|[a-z]:\\Program Files(?: \(x86\))?\\(?:IIS|Microsoft)[^\\]*\\)"
    $oddMan = @()
    foreach ($m in @($xml.SelectNodes('//system.webServer/modules/add[@type]'))) { $t = Get-Attr $m 'type'; if ($t -and -not (Test-VendorType $t)) { $oddMan += "$(Get-Attr $m 'name') -> $t" } }
    if ($oddMan.Count) { Add-Finding 'IOC' 'Managed modules outside Microsoft namespaces (server level)' 'WARN' 'Managed modules registered server-wide see every request and survive patching. Confirm each one is a product you installed.' (Join-Sample ($oddMan | Select-Object -Unique) 30) }
    $oddIsapi = @()
    foreach ($m in @($xml.SelectNodes('//system.webServer/isapiFilters/filter[@path]'))) { $pth = Expand-Env (Get-Attr $m 'path'); if ($pth -notmatch $std) { $oddIsapi += "filter $(Get-Attr $m 'name') -> $pth" } }
    foreach ($m in @($xml.SelectNodes('//system.webServer/security/isapiCgiRestriction/add[@path]'))) { $pth = Expand-Env (Get-Attr $m 'path'); if ((Get-Attr $m 'allowed') -match '^(?i)true$' -and $pth -notmatch $std) { $oddIsapi += "allowed extension -> $pth" } }
    if ($oddIsapi.Count) { Add-Finding 'IOC' 'ISAPI filters and extensions outside standard paths' 'WARN' 'ISAPI filters run inside the worker on every request. Confirm each one (older products such as URL rewriters and SSO agents are common and fine).' (Join-Sample ($oddIsapi | Select-Object -Unique) 30) }
    if ($odd.Count) { Add-Finding 'IOC' 'IIS native modules outside standard paths' 'WARN' 'Native modules load into every worker process and survive patching. Confirm each one is yours (monitoring agents and WAF modules are common and fine).' (Join-Sample $odd 30) }
}

# ---------------------------------------------------------------- inbound firewall exposure of web ports
Invoke-Section 'MITIGATION' {
    if (-not $script:IsWin -or -not $script:IisPresent) { return }
    if (-not (Get-Command Get-NetFirewallProfile -ErrorAction SilentlyContinue)) { Add-Finding 'MITIGATION' 'Windows Firewall: web ports' 'GAP' 'NetSecurity cmdlets not available on this host; inbound exposure of the web ports was not checked.'; return }
    $ports = @($script:WebPorts | Select-Object -Unique); if ($ports.Count -eq 0) { $ports = @('80', '443') }
    # ActiveStore = local rules plus Group Policy: what is actually enforced. The default store misses GPO rules.
    $fwArgs = @{ PolicyStore = 'ActiveStore'; ErrorAction = 'Stop' }
    $off = @(); $rules = @{}; $filters = @()
    try {
        $off = @(Get-NetFirewallProfile @fwArgs | Where-Object { "$($_.Enabled)" -ne 'True' } | ForEach-Object { "$($_.Name)" })
        foreach ($r in @(Get-NetFirewallRule @fwArgs | Where-Object { "$($_.Direction)" -eq 'Inbound' -and "$($_.Enabled)" -eq 'True' -and "$($_.Action)" -eq 'Allow' })) { $rules["$($r.InstanceID)"] = $r }
        $filters = @(Get-NetFirewallPortFilter @fwArgs)
    } catch { Add-Finding 'MITIGATION' 'Windows Firewall: web ports' 'GAP' "Could not read the active firewall policy, so inbound exposure of the web ports was not checked: $($_.Exception.Message)"; return }
    if ($off.Count) { Add-Finding 'MITIGATION' 'Windows Firewall profiles' 'WARN' 'Windows Firewall is off for these profiles, so the host relies entirely on network devices to limit who can reach it.' ($off -join ', ') }
    $anySrc = @(); $limited = @()
    foreach ($flt in $filters) {
        $id = "$($flt.InstanceID)"; if (-not $rules.ContainsKey($id)) { continue }
        if ("$($flt.Protocol)" -notmatch '^(TCP|6|Any)$') { continue }
        $hit = @(); $anyPort = $false
        foreach ($v in @($flt.LocalPort | ForEach-Object { "$_" })) {
            if ($v -eq 'Any') { $anyPort = $true; continue }
            foreach ($wp in $ports) {
                if ($v -eq $wp) { $hit += $wp }
                elseif ($wp -match '^\d+$' -and $v -match '^(\d+)-(\d+)$' -and [int]$wp -ge [int]$Matches[1] -and [int]$wp -le [int]$Matches[2]) { $hit += $wp }
            }
        }
        if ($hit.Count -eq 0 -and -not $anyPort) { continue }
        $rule = $rules[$id]
        if ($hit.Count -eq 0) {
            # an all-ports rule matters here only when it is not tied to some other program (http.sys listens as System)
            $prog = 'Any'; try { $prog = "$(($rule | Get-NetFirewallApplicationFilter -ErrorAction Stop).Program)" } catch { }
            if ($prog -and $prog -ne 'Any' -and $prog -ne 'System') { continue }
        }
        $ra = @('Any'); try { $ra = @(($rule | Get-NetFirewallAddressFilter -ErrorAction Stop).RemoteAddress | ForEach-Object { "$_" }) } catch { }
        $txt = "$($rule.DisplayName) [$(if ($hit.Count) { 'port ' + (($hit | Select-Object -Unique) -join ',') } else { 'all ports' })] from $($ra -join ',')"
        if ($ra -contains 'Any') { $anySrc += $txt } else { $limited += $txt }
    }
    if ($anySrc.Count) { Add-Finding 'MITIGATION' 'Windows Firewall: web ports' 'WARN' "The host firewall lets any source address reach web port(s) $($ports -join ', '). Fine when a perimeter device is the only path in. On a host that cannot be patched, allow only the load balancer / reverse proxy addresses here as well: it is the one control that covers all three CVEs, and it needs no restart." (Join-Sample $anySrc 8) }
    elseif ($limited.Count -and $off.Count -eq 0) { Add-Finding 'MITIGATION' 'Windows Firewall: web ports' 'OK' 'Inbound web ports are limited to named source addresses on the host firewall.' (Join-Sample $limited 8) }
    elseif ($limited.Count) { Add-Finding 'MITIGATION' 'Windows Firewall: web ports' 'INFO' 'Rules limit the web ports to named source addresses, but a firewall profile is off, so they may not be enforced.' (Join-Sample $limited 8) }
    else { Add-Finding 'MITIGATION' 'Windows Firewall: web ports' 'INFO' "No enabled inbound allow rule covers web port(s) $($ports -join ', ') (a disabled profile, or no access at all)." }
}

# ---------------------------------------------------------------- MITIGATION (machine-wide)
Invoke-Section 'MITIGATION' {
    if (-not $script:IsWin) { return }
    $vals = @()
    foreach ($k in @('HKLM:\SOFTWARE\Microsoft\.NETFramework\AppContext', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\.NETFramework\AppContext')) {
        $vals += ("{0}={1}" -f ($k -replace '^HKLM:\\SOFTWARE\\', ''), (Get-Reg $k 'Switch.System.IO.UseLegacyPathHandling'))
    }
    $v64 = Get-Reg 'HKLM:\SOFTWARE\Microsoft\.NETFramework\AppContext' 'Switch.System.IO.UseLegacyPathHandling'
    $script:RegLegacyPathOff = ("$v64" -eq 'false')
    if ($script:RegLegacyPathOff) { Add-Finding 'MITIGATION' 'UseLegacyPathHandling (machine-wide)' 'OK' 'Legacy path handling is switched off machine-wide for .NET 4.x (Microsoft interim mitigation for NemesIIS). Does not cover CLR 2.0 pools.' ($vals -join '; ') }
    else { Add-Finding 'MITIGATION' 'UseLegacyPathHandling (machine-wide)' 'WARN' 'Machine-wide switch is not set. Each 4.x application then depends on its own httpRuntime targetFramework (see CONFIG rows). Set-IisCompensatingControls.ps1 -LegacyPathHandlingOff sets it.' ($vals -join '; ') }

    $hp = 'HKLM:\SYSTEM\CurrentControlSet\Services\HTTP\Parameters'
    $h2t = Get-Reg $hp 'EnableHttp2Tls'; $h2c = Get-Reg $hp 'EnableHttp2Cleartext'; $h3 = Get-Reg $hp 'EnableHttp3'
    $h2off = ($h2t -eq 0 -and $h2c -eq 0)
    $msg = "EnableHttp2Tls=$h2t EnableHttp2Cleartext=$h2c EnableHttp3=$h3 (blank = OS default)"
    if ($script:Build -lt 10240) { Add-Finding 'MITIGATION' 'HTTP/2 in http.sys (IIS2Bleed)' 'INFO' 'This OS predates HTTP/2 in http.sys. Sources do not list it as affected by IIS2Bleed, but say unexamined versions should not be considered cleared.' $msg }
    elseif ($h2off) { Add-Finding 'MITIGATION' 'HTTP/2 in http.sys (IIS2Bleed)' 'OK' 'HTTP/2 is disabled in http.sys (interim mitigation for CVE-2026-145705 where the update is not installed).' $msg }
    else { Add-Finding 'MITIGATION' 'HTTP/2 in http.sys (IIS2Bleed)' 'INFO' 'HTTP/2 is enabled (normal). Only matters if the Windows update is missing: then disabling HTTP/2 and HTTP/3 is the stated interim measure.' $msg }

    $s83 = Get-Reg 'HKLM:\SYSTEM\CurrentControlSet\Control\FileSystem' 'NtfsDisable8dot3NameCreation'
    Add-Finding 'MITIGATION' '8.3 short names' 'INFO' "NtfsDisable8dot3NameCreation=$s83 (1 = off everywhere; 0 or 2 = short names may exist under web roots). Short-name probing is the web.config route used with IIS2Bleed. Disabling creation does not strip names that already exist."

    try {
        $mp = Get-MpPreference -ErrorAction Stop
        if ("$($mp.ExclusionPath)" -match '^N/A') { throw 'exclusions hidden (not elevated)' }
        $ex = @($mp.ExclusionPath | Where-Object { $_ -match '(?i)Temporary ASP\.NET Files|\\inetpub|\\Microsoft\.NET\\Framework' })
        if ($ex.Count) { Add-Finding 'MITIGATION' 'Defender exclusions' 'WARN' 'Defender Antivirus excludes paths the exploit compiles or writes into. Microsoft advises removing exclusions for the ASP.NET temporary compilation directory.' ($ex -join '; ') }
        else { Add-Finding 'MITIGATION' 'Defender exclusions' 'OK' 'No Defender exclusions on web roots or the ASP.NET compile cache.' }
    } catch { Add-Finding 'MITIGATION' 'Defender exclusions' 'GAP' 'Defender preferences not readable (Defender absent or another AV in use). Check your AV for exclusions on Temporary ASP.NET Files and web roots.' }
}

# ---------------------------------------------------------------- web.config analysis
function Test-WebConfig {
    param([string]$Path, [string]$Clr, [string]$Label, [bool]$IsAppRoot)
    $x = New-Object xml
    try { $x.Load($Path) } catch { Add-Finding 'CONFIG' "web.config unreadable" 'GAP' "Could not parse (encrypted sections still parse; this is malformed or locked): $($_.Exception.Message)" $Path; return }

    foreach ($n in @('sessionState', 'forms', 'anonymousIdentification')) {
        foreach ($node in @($x.SelectNodes("//*[local-name()='system.web']//*[local-name()='$n']"))) {
            $c = Get-Attr $node 'cookieless'
            if ($c -and $c -notmatch '^(?i)(UseCookies|false)$') {
                Add-Finding 'CONFIG' 'Cookieless URLs in use' 'WARN' "<$n cookieless=`"$c`"> : this application may put session or auth tokens in the URL as /(S(...))/. Tokens leak into logs and referrers, and a filter rule blocking cookieless markers would break it. Move to UseCookies." "$Label | $Path"
            }
        }
    }
    $changed = $false; try { $changed = ((Get-Item -LiteralPath $Path).LastWriteTime -ge $script:Since) } catch { }
    if ($changed) {
        $reg = @()
        foreach ($node in @($x.SelectNodes("//*[local-name()='modules' or local-name()='httpModules' or local-name()='handlers' or local-name()='httpHandlers']/*[local-name()='add'][@type]"))) {
            $t = Get-Attr $node 'type'; if ($t -and -not (Test-VendorType $t)) { $reg += "$($node.ParentNode.LocalName): $t" }
        }
        if ($reg.Count) { Add-Finding 'IOC' 'Modules or handlers registered in a recently changed web.config' 'WARN' 'This web.config changed inside the look-back window and registers non-Microsoft modules or handlers. Normal after a deployment; otherwise a persistence technique. The app owner confirms.' ("$Label | $Path | " + (Join-Sample ($reg | Select-Object -Unique) 10)) }
    }
    $mk = $x.SelectSingleNode("//*[local-name()='system.web']/*[local-name()='machineKey']")
    if ($mk) {
        $vk = Get-Attr $mk 'validationKey'; $enc = Get-Attr $mk 'configProtectionProvider'
        if ($enc) { Add-Finding 'CONFIG' 'machineKey' 'INFO' 'Explicit machineKey, encrypted at rest (value not recorded). Still rotate if compromise cannot be ruled out: the app pool identity can decrypt it.' "$Label | $Path" }
        elseif ($vk -and $vk -notmatch '(?i)AutoGenerate') { Add-Finding 'CONFIG' 'machineKey' 'WARN' 'Explicit machineKey in clear text (value not recorded). Anyone who read this file can forge ViewState after patching. Rotate after patch + reboot if this host was exposed; for farms rotate every node together.' "$Label | $Path" }
    }
    $comp = $x.SelectSingleNode("//*[local-name()='system.web']/*[local-name()='compilation']")
    if ((Get-Attr $comp 'urlLinePragmas') -match '^(?i)true$') { Add-Finding 'MITIGATION' 'urlLinePragmas' 'WARN' 'urlLinePragmas="true": Microsoft advises turning URL line pragmas off as an interim mitigation.' "$Label | $Path" }
    if ($IsAppRoot -and (Get-Attr $comp 'debug') -match '^(?i)true$') { Add-Finding 'CONFIG' 'compilation debug' 'INFO' 'debug="true" in production keeps generated source on disk and weakens the app generally.' "$Label | $Path" }

    if ($IsAppRoot -and $Clr -like 'v4*') {
        $rt = $x.SelectSingleNode("//*[local-name()='system.web']/*[local-name()='httpRuntime']")
        $tf = Get-Attr $rt 'targetFramework'
        $tfOk = $false
        if ($tf) { try { $tfOk = ([version]$tf -ge [version]'4.6.2') } catch { } }
        $ov = $x.SelectSingleNode("//*[local-name()='runtime']/*[local-name()='AppContextSwitchOverrides']")
        $ovVal = Get-Attr $ov 'value'
        $as = $x.SelectSingleNode("//*[local-name()='appSettings']/*[local-name()='add'][@key='AppContext.SetSwitch:Switch.System.IO.UseLegacyPathHandling']")
        $asVal = Get-Attr $as 'value'
        $forcedOn  = ("$ovVal" -match '(?i)UseLegacyPathHandling\s*=\s*true') -or ("$asVal" -match '^(?i)true$')
        $forcedOff = ("$ovVal" -match '(?i)UseLegacyPathHandling\s*=\s*false') -or ("$asVal" -match '^(?i)false$')
        $ev = "$Label | httpRuntime targetFramework='$tf' | $Path"
        if ($forcedOn) { Add-Finding 'MITIGATION' 'Legacy path handling (per app)' 'HIGH' 'This application explicitly turns legacy path handling ON, which overrides the machine-wide switch. Remove the override unless the app owner proves it is needed.' $ev }
        elseif ($forcedOff -or $tfOk) { Add-Finding 'MITIGATION' 'Legacy path handling (per app)' 'OK' 'Legacy path handling is off for this application (targetFramework 4.6.2+ or explicit switch).' $ev }
        elseif ($script:RegLegacyPathOff) { Add-Finding 'MITIGATION' 'Legacy path handling (per app)' 'OK' 'Covered by the machine-wide switch. httpRuntime targetFramework is missing or older than 4.6.2; fix it in the app when convenient.' $ev }
        else { Add-Finding 'MITIGATION' 'Legacy path handling (per app)' 'WARN' 'Legacy path handling is ON for this application (httpRuntime targetFramework missing or older than 4.6.2, no switch). This is the first stage of the NemesIIS chain.' $ev }
    }
}

# ---------------------------------------------------------------- files: web roots
$script:ScriptExt = @('.aspx', '.ashx', '.asmx', '.asax', '.ascx', '.cshtml', '.vbhtml', '.asp', '.asa', '.cer', '.soap', '.svc', '.php', '.jsp', '.config', '.master')
$script:ShellRx = @(
    @{ N = 'eval-request';   R = '(?i)\beval\s*\(\s*(Request|System\.Text|Encoding)' },
    @{ N = 'process-start';  R = '(?i)Process(StartInfo|\.Start)\b' },
    @{ N = 'cmd-shell';      R = '(?i)(cmd(\.exe)?\s*["'']?\s*,?\s*["'']?\s*/c\b|powershell(\.exe)?\s+-(e|enc|nop|w)\b|WScript\.Shell)' },
    @{ N = 'base64-load';    R = '(?i)(Assembly\.Load\s*\(|FromBase64String\s*\(\s*Request)' },
    @{ N = 'request-exec';   R = '(?i)(Execute(Global)?\s*\(?\s*Request|Request\.(Form|Item|QueryString|Headers|Cookies)\s*[\[\(][^\)\]]{1,40}[\]\)]\s*,\s*["'']unsafe)' },
    @{ N = 'jscript-unsafe'; R = '(?i)Language\s*=\s*["'']?JScript["'']?[^>]*%>[\s\S]{0,200}eval' },
    @{ N = 'file-write';     R = '(?i)(File\.WriteAll(Bytes|Text)|SaveAs)\s*\(\s*(Request|Server\.MapPath\s*\(\s*Request)' }
)

Invoke-Section 'CONFIG' {
    $roots = @()
    if ($WebRoot) { $roots = @($WebRoot | ForEach-Object { New-Object psobject -Property @{ Site = 'offline'; App = '/'; VDir = '/'; Path = $_; Pool = ''; Clr = 'v4.0' } }) }
    else { $roots = @($script:AppRoots) }
    if ($roots.Count -eq 0) { return }

    $seenRoot = @{}; $recent = 0; $webConfigs = 0; $scanned = 0; $gciErr = @()
    foreach ($r in $roots) {
        if (-not $r.Path) { continue }
        $key = $r.Path.ToLowerInvariant()
        if ($seenRoot.ContainsKey($key)) { continue } ; $seenRoot[$key] = $true
        if ($r.Path -match '^\\\\') { Add-Finding 'CONFIG' 'Web root on a share' 'WARN' 'Content is on a UNC path; not scanned from here. Sweep the file server copy too.' "$($r.Site)$($r.App) -> $($r.Path)"; continue }
        if (-not (Test-Path -LiteralPath $r.Path)) { Add-Finding 'CONFIG' 'Web root missing' 'GAP' 'Physical path does not exist or is not readable.' "$($r.Site)$($r.App) -> $($r.Path)"; continue }
        $label = "$($r.Site)$($r.App) [$($r.Pool) $($r.Clr)]"
        $rootFull = (Resolve-Path -LiteralPath $r.Path).ProviderPath
        $rootCfg = Join-Path $rootFull 'web.config'; $scanned++
        if (Test-Path -LiteralPath $rootCfg) { $webConfigs++; Test-WebConfig -Path $rootCfg -Clr $r.Clr -Label $label -IsAppRoot $true }
        elseif ($r.VDir -eq '/' -and $r.Clr -like 'v4*') {
            if ($script:RegLegacyPathOff) { Add-Finding 'MITIGATION' 'Legacy path handling (per app)' 'OK' 'No web.config; covered by the machine-wide switch.' "$label | $($r.Path)" }
            else { Add-Finding 'MITIGATION' 'Legacy path handling (per app)' 'WARN' 'No web.config, so no targetFramework: legacy path handling is ON by default for this application.' "$label | $($r.Path)" }
        }
        if ($SkipFiles) { continue }

        Get-ChildItem -LiteralPath $rootFull -Recurse -Force -ErrorAction SilentlyContinue -ErrorVariable +gciErr | Where-Object { -not $_.PSIsContainer } | ForEach-Object {
            $f = $_; $ext = $f.Extension.ToLowerInvariant(); $name = $f.Name
            if ($name -ieq 'web.config' -and $f.FullName -ine $rootCfg) { $webConfigs++; Test-WebConfig -Path $f.FullName -Clr $r.Clr -Label $label -IsAppRoot $false }
            $reasons = @(); $sev = $null
            if ($ext -eq '.sorry') { $reasons += 'ransomware extension .sorry'; $sev = 'CRITICAL' }
            if ($name -match '^(?i)o_[a-z0-9]{6}\.txt$') { $reasons += 'matches exploit read-back file o_XXXXXX.txt'; $sev = 'HIGH' }
            if ($name -match '^(?i)(sh\.aspx|srv\.exe)$') { $reasons += "file name reported in NemesIIS intrusions ($name)"; if (-not $sev) { $sev = 'HIGH' } }
            $isScript = ($script:ScriptExt -contains $ext)
            $isRecent = ($f.CreationTime -ge $script:Since -or $f.LastWriteTime -ge $script:Since)
            if ($isScript -and $ext -ne '.config' -and $f.Length -lt 1MB) {
                $txt = $null; try { $txt = Read-TextShared $f.FullName } catch { }
                if ($txt) {
                    $hit = @($script:ShellRx | Where-Object { $txt -match $_.R } | ForEach-Object { $_.N })
                    if ($hit.Count -ge 1 -and $isRecent) { $reasons += "web shell traits in a recently changed file: $($hit -join ',')"; if (-not $sev) { $sev = 'HIGH' } }
                    elseif ($hit.Count -ge 2) { $reasons += "web shell traits: $($hit -join ',')"; if (-not $sev) { $sev = 'WARN' } }
                }
            }
            if ($isScript -and $isRecent -and -not $sev) { $reasons += 'script or config file created or changed inside the look-back window'; $sev = 'INFO'; $recent++ }
            if ($ext -in @('.exe', '.dll', '.ps1', '.bat', '.cmd', '.vbs') -and $f.CreationTime -ge $script:Since -and $f.DirectoryName -notmatch '(?i)[\\/]bin([\\/]|$)' -and -not $sev) { $reasons += 'executable or script dropped outside \bin inside the window'; $sev = 'WARN' }
            if ($ext -eq '.dll' -and $f.CreationTime -ge $script:Since -and $f.DirectoryName -match '(?i)[\\/]bin([\\/]|$)' -and -not $sev) { $reasons += 'assembly added to \bin inside the window (confirm it was a deployment)'; $sev = 'INFO'; $recent++ }
            if ($sev) {
                [void]$script:FileHits.Add((New-Object psobject -Property ([ordered]@{
                    Host = $script:HostName; Severity = $sev; Reason = ($reasons -join ' + '); Path = $f.FullName; Size = $f.Length
                    Created = $f.CreationTime.ToString('s'); Modified = $f.LastWriteTime.ToString('s'); Sha256 = $(if ($sev -ne 'INFO') { Get-Sha256 $f.FullName } else { '' }); Site = $label
                })))
            }
        }
    }
    if (-not $SkipFiles) {
        if (@($gciErr).Count) { Add-Finding 'IOC' 'Web roots not fully scanned' 'GAP' "$(@($gciErr).Count) path(s) could not be read (access denied, or longer than 260 characters on Windows PowerShell). Files there were NOT checked." (Join-Sample (@($gciErr) | ForEach-Object { "$($_.TargetObject)" }) 5) }
        foreach ($lvl in @('CRITICAL', 'HIGH', 'WARN')) {
            $set = @($script:FileHits | Where-Object { $_.Severity -eq $lvl })
            if ($set.Count) { Add-Finding 'IOC' "Suspicious files in web roots ($lvl)" $lvl "$($set.Count) file(s). Preserve before touching: copy with hashes, do not just delete. Full list in file-hits.csv." (Join-Sample ($set | ForEach-Object { "$($_.Path) [$($_.Reason)]" }) 8) }
        }
        $bad = @($script:FileHits | Where-Object { $_.Severity -ne 'INFO' })
        if ($bad.Count -eq 0 -and $scanned -gt 0) { Add-Finding 'IOC' 'Suspicious files in web roots' 'OK' "No web shell traits or known-bad names across $scanned web root(s); $webConfigs web.config file(s) read. $recent script/config file(s) changed in the window are listed in file-hits.csv for the app owner to confirm as deployments." }
    }
}

# ---------------------------------------------------------------- compile cache
Invoke-Section 'IOC' {
    if ($SkipFiles) { return }
    $dirs = @()
    if ($TempAspNetPath) { $dirs = @($TempAspNetPath) }
    elseif ($script:IsWin) { $dirs = @(Get-ChildItem "$env:windir\Microsoft.NET" -Directory -Filter 'Framework*' -ErrorAction SilentlyContinue | ForEach-Object { Get-ChildItem $_.FullName -Directory -ErrorAction SilentlyContinue } | ForEach-Object { Join-Path $_.FullName 'Temporary ASP.NET Files' } | Where-Object { Test-Path -LiteralPath $_ }) }
    if ($dirs.Count -eq 0) { return }
    $inj = @(); $recentVb = @(); $recentDll = 0
    $rxInj = New-Object regex('(?im)^\s*(#ExternalSource\s*\(|#line\s+\d+\s+").*(winsxs|[\u201C\u201D\u2018\u2019]|\.\.\.[\\/])')
    foreach ($d in $dirs) {
        Get-ChildItem -LiteralPath $d -Recurse -Force -ErrorAction SilentlyContinue | Where-Object { -not $_.PSIsContainer -and $_.LastWriteTime -ge $script:Since } | ForEach-Object {
            $e = $_.Extension.ToLowerInvariant()
            if ($e -eq '.dll' -and $_.Name -like 'App_Web_*') { $recentDll++ }
            if ($e -in @('.vb', '.cs') -and $_.Length -lt 5MB) {
                if ($e -eq '.vb') { $recentVb += $_.FullName }
                try { if ($rxInj.IsMatch((Read-TextShared $_.FullName))) { $inj += $_.FullName } } catch { }
            }
        }
    }
    if ($inj.Count) { Add-Finding 'IOC' 'Injected compiler directive in ASP.NET compile cache' 'CRITICAL' 'Generated source contains a line directive pointing at WinSxS, a traversal, or Unicode quotes. This is the NemesIIS code-injection stage having run. Treat the host as compromised; preserve these files.' (Join-Sample $inj 10) }
    else { Add-Finding 'IOC' 'ASP.NET compile cache' 'OK' "No injected line directives in generated source changed since $($script:Since.ToString('yyyy-MM-dd')). Generated source is only kept in some configurations, so absence is weak evidence." "$recentDll App_Web_*.dll compiled in the window; $($recentVb.Count) VB source file(s)" }
    if ($recentVb.Count -and -not $inj.Count) { Add-Finding 'IOC' 'Recent Visual Basic compilation' 'INFO' 'VB source was compiled in the window. Expected only if a hosted application is written in VB.NET; the exploit forces a VB compile.' (Join-Sample $recentVb 8) }
}

# ---------------------------------------------------------------- logs
$script:RxLog = @{
    Cookieless  = New-Object regex('\((?:S|A|F|X)\(|%28[SAFX]%28', 'IgnoreCase')
    XMarker     = New-Object regex('\(X\(|%28X%28', 'IgnoreCase')
    TripleDot   = New-Object regex('(?:/|\\|%2f|%5c)\.{3,}(?:/|\\|%2f|%5c|\?|$)', 'IgnoreCase')
    DotDot      = New-Object regex('/\.\.\?|%2e%2e|/\.\./|\.\.(?:%2f|%5c)|(?:%2f|%5c)\.\.', 'IgnoreCase')
    WinSxS      = New-Object regex('winsxs', 'IgnoreCase')
    UniQuote    = New-Object regex('%E2%80%(?:9C|9D|98|99|A8|A9)|[\u201C\u201D\u2018\u2019\u2028\u2029]', 'IgnoreCase')
    VbInject    = New-Object regex('externalsource|Shared(?:\+|%20|\s)Sub(?:\+|%20|\s)New|/:(?:%22|"),1\)', 'IgnoreCase')
    ReadBack    = New-Object regex('/o_[a-z0-9]{6}\.txt', 'IgnoreCase')
    KnownShell  = New-Object regex('/sh\.aspx', 'IgnoreCase')
    ShortName   = New-Object regex('[a-z0-9_$!-]{1,6}~[1-9](?:[./?]|$)', 'IgnoreCase')
}
$script:RxPre = New-Object regex('\(|%28|\.\.|%2e%2e|winsxs|%E2%80|[\u2018-\u201D\u2028\u2029]|externalsource|Shared|/:|/o_|/sh\.aspx|~[1-9]', 'IgnoreCase')

function Search-LogFile {
    param([string]$Path, [hashtable]$Stats)
    $fs = [IO.File]::Open($Path, 'Open', 'Read', 'ReadWrite')
    try {
        $sr = New-Object IO.StreamReader($fs, [Text.Encoding]::UTF8, $true, 65536)
        $iStem = -1; $iQuery = -1; $iUri = -1; $iStatus = -1; $iIp = -1; $iDate = -1; $iTime = -1; $iMethod = -1
        $lineNo = 0
        $badIps = @(); if ($script:Baseline) { $badIps = @(Get-BaselineProp $script:Baseline 'knownBadIPs') }
        while ($null -ne ($line = $sr.ReadLine())) {
            $lineNo++
            if ($line.Length -eq 0) { continue }
            if ($line[0] -eq '#') {
                if ($line.StartsWith('#Fields:')) {
                    $names = $line.Substring(8).Trim().Split(' ')
                    $iStem = [array]::IndexOf($names, 'cs-uri-stem'); $iQuery = [array]::IndexOf($names, 'cs-uri-query'); $iUri = [array]::IndexOf($names, 'cs-uri')
                    $iStatus = [array]::IndexOf($names, 'sc-status'); $iIp = [array]::IndexOf($names, 'c-ip'); $iDate = [array]::IndexOf($names, 'date'); $iTime = [array]::IndexOf($names, 'time'); $iMethod = [array]::IndexOf($names, 'cs-method')
                }
                continue
            }
            $Stats.Lines++
            $p = $line.Split(' ')
            $stem = ''; $target = $line; $status = ''; $ip = ''; $when = ''; $method = ''
            if ($iStem -ge 0 -and $p.Length -gt $iStem) {
                $stem = $p[$iStem]; $q = if ($iQuery -ge 0 -and $p.Length -gt $iQuery -and $p[$iQuery] -ne '-') { $p[$iQuery] } else { '' }
                $target = if ($q) { "$stem`?$q" } else { $stem }
            } elseif ($iUri -ge 0 -and $p.Length -gt $iUri) { $target = $p[$iUri]; $stem = ($target -split '\?')[0] }
            if ($iStatus -ge 0 -and $p.Length -gt $iStatus) { $status = $p[$iStatus] }
            if ($iIp -ge 0 -and $p.Length -gt $iIp) { $ip = $p[$iIp] }
            if ($iMethod -ge 0 -and $p.Length -gt $iMethod) { $method = $p[$iMethod] }
            if ($iDate -ge 0 -and $iTime -ge 0 -and $p.Length -gt $iTime) { $when = "$($p[$iDate])T$($p[$iTime])Z" }

            if ($status -eq '206' -and $ip) { $Stats.Partial[$ip] = 1 + [int]$Stats.Partial[$ip] }
            if ($ip -and ($badIps -contains $ip)) { $Stats.BadIp[$ip] = 1 + [int]$Stats.BadIp[$ip] }
            $long = ($stem.Length -ge 260)
            if (-not $long -and -not $script:RxPre.IsMatch($target)) { continue }

            $cats = @()
            foreach ($k in @('WinSxS', 'UniQuote', 'VbInject', 'ReadBack', 'TripleDot', 'DotDot', 'XMarker', 'KnownShell', 'ShortName')) { if ($script:RxLog[$k].IsMatch($target)) { $cats += $k } }
            if ($cats -notcontains 'XMarker' -and $script:RxLog.Cookieless.IsMatch($target)) { $cats += 'Cookieless' }
            if ($long) { $cats += 'LongPath' }
            if ($cats.Count -eq 0) { continue }

            $traversal = (($cats -contains 'TripleDot') -or ($cats -contains 'DotDot'))
            $marker = (($cats -contains 'XMarker') -or ($cats -contains 'Cookieless'))
            $sev = 'LOW'
            if (($cats -contains 'WinSxS') -or ($cats -contains 'UniQuote') -or ($cats -contains 'VbInject') -or ($cats -contains 'ReadBack') -or ($marker -and $traversal) -or ($long -and ($marker -or $traversal))) { $sev = 'HIGH' }
            elseif ($traversal -or ($cats -contains 'XMarker') -or ($cats -contains 'KnownShell')) { $sev = 'MEDIUM' }
            if ($sev -eq 'MEDIUM' -and ($cats -contains 'KnownShell') -and $status -eq '200') { $sev = 'HIGH' }
            if (($cats -contains 'ShortName') -and $status -eq '404' -and $ip) { $Stats.Short404[$ip] = 1 + [int]$Stats.Short404[$ip] }

            $Stats.BySev[$sev]++
            foreach ($c in $cats) { $Stats.ByCat[$c] = 1 + [int]$Stats.ByCat[$c] }
            if ($sev -ne 'LOW' -and $ip) {
                if (-not $Stats.ByIp.ContainsKey($ip)) { $Stats.ByIp[$ip] = @{ N = 0; First = $when; Last = $when; S200 = 0; High = 0 } }
                $e = $Stats.ByIp[$ip]; $e.N++; if ($when -gt $e.Last) { $e.Last = $when }; if ($when -lt $e.First) { $e.First = $when }; if ($status -like '2*') { $e.S200++ }; if ($sev -eq 'HIGH') { $e.High++ }
            }
            if ($sev -eq 'HIGH' -and $status -like '2*') { $Stats.HighSuccess++ }
            if ($script:LogHits.Count -lt $MaxHitRows -and ($sev -ne 'LOW' -or $Stats.LowKept -lt 200)) {
                if ($sev -eq 'LOW') { $Stats.LowKept++ }
                $t = if ($target.Length -gt 600) { $target.Substring(0, 600) + '...[cut]' } else { $target }
                [void]$script:LogHits.Add((New-Object psobject -Property ([ordered]@{
                    Host = $script:HostName; Severity = $sev; Categories = ($cats -join '+'); TimeUtc = $when; ClientIp = $ip; Method = $method; Status = $status
                    UrlLength = $target.Length; Url = $t; File = $Path; Line = $lineNo
                })))
            } else { $Stats.Dropped++ }
        }
    } finally { $fs.Dispose() }
}

Invoke-Section 'IOC' {
    if ($SkipLogs) { return }
    $dirs = @()
    if ($LogPath) { $dirs = @($LogPath) }
    else {
        $dirs = @($script:LogDirs)
        if ($script:IsWin) { $dirs += "$env:windir\System32\LogFiles\HTTPERR"; if ($dirs.Count -eq 1) { $dirs += "$env:SystemDrive\inetpub\logs\LogFiles" } }
    }
    $files = @()
    foreach ($d in ($dirs | Select-Object -Unique)) {
        if (-not (Test-Path -LiteralPath $d)) { Add-Finding 'IOC' 'Log directory missing' 'GAP' 'Configured log location does not exist or is not readable. If logging is off there is no request evidence for this site.' $d; continue }
        if ((Get-Item -LiteralPath $d).PSIsContainer) { $files += @(Get-ChildItem -LiteralPath $d -Recurse -Filter *.log -ErrorAction SilentlyContinue | Where-Object { -not $_.PSIsContainer -and ($LogPath -or $_.LastWriteTime -ge $script:Since) }) }
        else { $files += Get-Item -LiteralPath $d }
    }
    if ($files.Count -eq 0) { Add-Finding 'IOC' 'Web logs' 'GAP' "No log files found for the last $DaysBack days. Check that IIS logging is enabled and that logs are not being purged or shipped off-box only." ($dirs -join '; '); return }

    $oldest = ($files | Sort-Object LastWriteTime | Select-Object -First 1).LastWriteTime
    $st = @{ Lines = 0; BySev = @{ HIGH = 0; MEDIUM = 0; LOW = 0 }; ByCat = @{}; ByIp = @{}; Partial = @{}; Short404 = @{}; BadIp = @{}; HighSuccess = 0; Dropped = 0; LowKept = 0 }
    $i = 0
    foreach ($f in $files) {
        $i++; Write-Progress -Activity 'Scanning web logs' -Status $f.Name -PercentComplete (100 * $i / $files.Count)
        try { Search-LogFile -Path $f.FullName -Stats $st } catch { Add-Finding 'IOC' 'Log file unreadable' 'GAP' $_.Exception.Message $f.FullName }
    }
    Write-Progress -Activity 'Scanning web logs' -Completed
    $cov = "$($files.Count) file(s), $($st.Lines) request line(s), oldest file written $($oldest.ToString('yyyy-MM-dd')). IIS log times are UTC."
    $catTxt = (@($st.ByCat.GetEnumerator() | Sort-Object Value -Descending | ForEach-Object { "$($_.Key)=$($_.Value)" }) -join ', ')
    $ipTxt = Join-Sample (@($st.ByIp.GetEnumerator() | Sort-Object { $_.Value.High }, { $_.Value.N } -Descending | ForEach-Object { "$($_.Key) x$($_.Value.N) (high $($_.Value.High), 2xx $($_.Value.S200), $($_.Value.First) to $($_.Value.Last))" })) 12

    if ($st.HighSuccess -gt 0) { Add-Finding 'IOC' 'Exploit-shaped requests answered with 2xx' 'CRITICAL' "$($st.HighSuccess) high-confidence exploit request(s) received a success status. Treat as probable compromise: isolate, preserve, investigate. Rows in log-hits.csv." "$catTxt | $ipTxt" }
    if ($st.BySev.HIGH -gt 0) { Add-Finding 'IOC' 'Exploit-shaped requests (high confidence)' 'HIGH' "$($st.BySev.HIGH) request(s) carry NemesIIS chain markers (WinSxS, Unicode quotes, VB injection text, read-back file, or cookieless marker plus traversal). The server was targeted; status codes alone do not prove failure." "$catTxt | $ipTxt" }
    if ($st.BySev.MEDIUM -gt 0) { Add-Finding 'IOC' 'Probing requests (medium confidence)' 'WARN' "$($st.BySev.MEDIUM) request(s) with traversal or (X( cookieless markers. Usually scanning; review alongside the high-confidence rows." "$catTxt | $ipTxt" }
    if ($st.BySev.HIGH -eq 0 -and $st.BySev.MEDIUM -eq 0) { Add-Finding 'IOC' 'Exploit-shaped requests' 'OK' "None found. $cov" "low-signal rows: $($st.BySev.LOW) ($catTxt)" }
    else { Add-Finding 'IOC' 'Log coverage' 'INFO' $cov "low-signal rows: $($st.BySev.LOW); rows not written to CSV (cap $MaxHitRows): $($st.Dropped)" }

    $bleed = @($st.Short404.Keys | Where-Object { $st.Partial.ContainsKey($_) } | ForEach-Object { "$_ (short-name 404 x$($st.Short404[$_]), 206 x$($st.Partial[$_]))" })
    if ($bleed.Count) { Add-Finding 'IOC' 'IIS2Bleed pattern: short-name 404s then 206 responses' 'WARN' 'Same client probed 8.3 short names and also received partial-content responses, the sequence reported for CVE-2026-145705. Short-name 404s alone are ordinary scanner noise. If the Windows update was missing at the time, treat machineKey and web.config secrets as exposed.' (Join-Sample $bleed 12) }
    if ($st.BadIp.Count) { Add-Finding 'IOC' 'Requests from a published attacker address' 'HIGH' 'Client address appears in baseline.json knownBadIPs.' (Join-Sample ($st.BadIp.GetEnumerator() | ForEach-Object { "$($_.Key) x$($_.Value)" }) 12) }
}

# ---------------------------------------------------------------- events and host artefacts
Invoke-Section 'IOC' {
    if (-not $script:IsWin) { return }
    $dh = @()
    $dh += @(Get-ChildItem "$env:ProgramData" -Filter 'DeviceHealth_*' -Force -ErrorAction SilentlyContinue | ForEach-Object { $_.FullName })
    $tk = "$env:windir\System32\Tasks\Microsoft\Windows\DeviceHealth"
    if (Test-Path -LiteralPath $tk) { $dh += $tk }
    if ($dh.Count) { Add-Finding 'IOC' 'Ransomware staging artefacts' 'CRITICAL' 'Paths match the DeviceHealth staging reported in NemesIIS ransomware intrusions (scheduled task running MSBuild as SYSTEM). Isolate the host now.' ($dh -join '; ') }
    $drops = @()
    foreach ($d in @("$env:ProgramData", "$env:windir\Temp", "$env:PUBLIC")) { foreach ($n in @('srv.exe', 'GodPotato*.exe', 'PrintSpoofer*.exe')) { $drops += @(Get-ChildItem -Path $d -Filter $n -Force -ErrorAction SilentlyContinue | ForEach-Object { $_.FullName }) } }
    if ($drops.Count) { Add-Finding 'IOC' 'Attacker tooling by file name' 'HIGH' 'File names match tools reported in these intrusions. Name-only match: hash and inspect.' ($drops -join '; ') }

    $taskFiles = @(Get-ChildItem "$env:windir\System32\Tasks" -Recurse -Force -ErrorAction SilentlyContinue | Where-Object { -not $_.PSIsContainer -and ($_.CreationTime -ge $script:Since -or $_.LastWriteTime -ge $script:Since) })
    $badTasks = @()
    foreach ($tf in $taskFiles) {
        try {
            $tx = [xml](Read-TextShared $tf.FullName)
            foreach ($ex in @($tx.SelectNodes("//*[local-name()='Exec']"))) {
                $c = $ex.SelectSingleNode("*[local-name()='Command']"); $a = $ex.SelectSingleNode("*[local-name()='Arguments']")
                $line = ("$(if ($c) { $c.InnerText }) $(if ($a) { $a.InnerText })").Trim()
                if ($line -match '(?i)msbuild|powershell[^|]*\s-(e|ec|en\w*)\s|\\ProgramData\\|\\Windows\\Temp\\|\\Users\\Public\\|\\AppData\\|mshta|rundll32|regsvr32|certutil|bitsadmin|\bcmd(\.exe)?\s+/c') { $badTasks += "$($tf.Name): $(if ($line.Length -gt 180) { $line.Substring(0,180) } else { $line })" }
            }
        } catch { }
    }
    if ($badTasks.Count) { Add-Finding 'IOC' 'Scheduled tasks with suspicious actions' 'HIGH' 'Tasks created or changed in the window that run build tools, encoded PowerShell, script hosts, or programs from user-writable folders. Reported persistence in these intrusions ran MSBuild from a task as SYSTEM.' (Join-Sample $badTasks 10) }

    $wmi = @()
    foreach ($cls in 'CommandLineEventConsumer', 'ActiveScriptEventConsumer') {
        $inst = @()
        try { $inst = @(Get-CimInstance -Namespace 'root\subscription' -ClassName $cls -ErrorAction Stop) } catch { try { $inst = @(Get-WmiObject -Namespace 'root\subscription' -Class $cls -ErrorAction Stop) } catch { } }
        foreach ($w in $inst) {
            $body = if ($cls -eq 'CommandLineEventConsumer') { "$($w.CommandLineTemplate)" } else { "$($w.ScriptText)" }
            $body = $body -replace '\s+', ' '; if ($body.Length -gt 160) { $body = $body.Substring(0, 160) }
            $wmi += "$cls '$($w.Name)': $body"
        }
    }
    if ($wmi.Count) { Add-Finding 'IOC' 'WMI event subscriptions that run commands or scripts' 'WARN' 'Permanent WMI subscriptions run code on a trigger and survive reboots and patching. Some management agents create them; confirm each one.' (Join-Sample $wmi 10) }

    $newTasks = @($taskFiles | ForEach-Object { "$($_.FullName.Substring(("$env:windir\System32\Tasks").Length)) ($($_.CreationTime.ToString('yyyy-MM-dd')))" })
    if ($newTasks.Count) { Add-Finding 'IOC' 'Scheduled tasks created in the window' 'INFO' 'Confirm each is expected (patching and AV create tasks too).' (Join-Sample $newTasks 25) }
}

Invoke-Section 'IOC' {
    if (-not $script:IsWin -or $SkipEvents) { return }
    $tf = "TimeCreated[@SystemTime >= '$($script:Since.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss.000Z'))']"
    # event XPath compares strings exactly: cover 32-bit pools and both common casings of the Windows folder
    $w3 = @(); foreach ($r in (@("$env:windir", 'C:\Windows', 'C:\WINDOWS') | Select-Object -Unique)) { $w3 += "$r\System32\inetsrv\w3wp.exe"; $w3 += "$r\SysWOW64\inetsrv\w3wp.exe" }
    $noisy = 'cmd.exe', 'powershell.exe', 'pwsh.exe', 'whoami.exe', 'nltest.exe', 'net.exe', 'net1.exe', 'rundll32.exe', 'regsvr32.exe', 'certutil.exe', 'bitsadmin.exe', 'mshta.exe', 'cscript.exe', 'wscript.exe', 'curl.exe', 'hostname.exe', 'ipconfig.exe', 'tasklist.exe', 'netstat.exe', 'route.exe', 'systeminfo.exe', 'quser.exe', 'sc.exe', 'schtasks.exe', 'reg.exe', 'wmic.exe', 'msbuild.exe', 'msiexec.exe', 'srv.exe'
    $children = @(); $sources = @()
    $queries = @(
        @{ Log = 'Security'; Id = 4688; Parent = 'ParentProcessName'; Image = 'NewProcessName'; Cmd = 'CommandLine' },
        @{ Log = 'Microsoft-Windows-Sysmon/Operational'; Id = 1; Parent = 'ParentImage'; Image = 'Image'; Cmd = 'CommandLine' }
    )
    foreach ($q in $queries) {
        $par = (@($w3 | ForEach-Object { "Data[@Name='$($q.Parent)']='$_'" }) -join ' or ')
        $xp = "*[System[EventID=$($q.Id) and $tf]] and *[EventData[$par]]"
        try {
            $evs = @(Get-WinEvent -LogName $q.Log -FilterXPath $xp -MaxEvents 5000 -ErrorAction Stop)
            $sources += "$($q.Log): $($evs.Count)"
            foreach ($e in $evs) {
                $x = [xml]$e.ToXml(); $img = ''; $cmd = ''
                foreach ($dnode in @($x.SelectNodes("//*[local-name()='EventData']/*[local-name()='Data']"))) {
                    $dn = $dnode.GetAttribute('Name')
                    if ($dn -eq $q.Image) { $img = $dnode.InnerText } elseif ($dn -eq $q.Cmd) { $cmd = $dnode.InnerText }
                }
                $leaf = if ($img) { (Split-Path $img -Leaf).ToLowerInvariant() } else { '' }
                $children += New-Object psobject -Property @{ Time = $e.TimeCreated; Leaf = $leaf; Cmd = "$cmd" }
            }
            if ($evs.Count -ge 5000) { Add-Finding 'IOC' 'Process telemetry truncated' 'GAP' "More than 5000 w3wp.exe child events in $($q.Log); only the newest 5000 were read. Shorten -DaysBack or query the SIEM." }
        } catch {
            if ("$($_.FullyQualifiedErrorId)" -like 'NoMatchingEventsFound*' -or $_.Exception.Message -match '(?i)No events were found') { $sources += "$($q.Log): 0" }
            else { $sources += "$($q.Log): not available" }
        }
    }
    $audit = ''
    try { $eap = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
          $audit = ((@(& auditpol.exe /get /subcategory:'{0CCE922B-69AE-11D9-BED3-505054503030}' /r 2>$null) | Where-Object { "$_".Trim() } | Select-Object -Last 1) -join ' ')
          $ErrorActionPreference = $eap } catch { }
    $cmdLog = Get-Reg 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit' 'ProcessCreationIncludeCmdLine_Enabled'
    $haveTelemetry = (@($sources | Where-Object { $_ -notmatch 'not available' -and $_ -notmatch ': 0$' }).Count -gt 0) -or ($audit -match '(?i)Success') -or ($children.Count -gt 0)
    if ($script:Build -lt 10240) { Add-Finding 'IOC' 'Process telemetry' 'GAP' 'Security event 4688 on this OS does not record the parent process name, so w3wp.exe children cannot be found from the Security log. Use Sysmon or EDR telemetry.' ($sources -join '; ') }
    elseif (-not $haveTelemetry) { Add-Finding 'IOC' 'Process telemetry' 'GAP' 'No process-creation telemetry for w3wp.exe children: process-creation auditing looks disabled and Sysmon is absent. Turn on "Audit Process Creation" with command-line logging, or use EDR. A clean result below means nothing here.' "auditpol: $audit | cmdline logging: $cmdLog | $($sources -join '; ')" }

    $bad = @($children | Where-Object { $noisy -contains $_.Leaf })
    $vbc = @($children | Where-Object { $_.Leaf -eq 'vbc.exe' })
    $artex = @($children | Where-Object { $_.Cmd -match '(?i)artex-|echo\s+artex' })
    if ($artex.Count) { Add-Finding 'IOC' 'ARTEX agent marker in command line' 'CRITICAL' 'w3wp.exe ran a command containing the marker reported for the ARTEX exploitation agent.' (Join-Sample ($artex | ForEach-Object { "$($_.Time.ToString('s')) $($_.Cmd)" }) 5) }
    if ($bad.Count) { Add-Finding 'IOC' 'w3wp.exe spawned shell or discovery tools' 'CRITICAL' "$($bad.Count) child process(es). A web worker has no normal reason to run these. Treat as compromised unless the application owner can explain each one." (Join-Sample ($bad | Sort-Object Time | ForEach-Object { "$($_.Time.ToString('s')) $($_.Leaf) $(if ($_.Cmd.Length -gt 160) { $_.Cmd.Substring(0,160) } else { $_.Cmd })" }) 12) }
    if ($vbc.Count) { Add-Finding 'IOC' 'w3wp.exe spawned vbc.exe' 'HIGH' "$($vbc.Count) Visual Basic compile(s) from the web worker. Normal only if a hosted application is VB.NET; the exploit forces exactly this. Correlate the times with log-hits.csv." (Join-Sample ($vbc | Sort-Object Time | ForEach-Object { $_.Time.ToString('s') }) 15) }
    if ($haveTelemetry -and -not $bad.Count -and -not $vbc.Count -and -not $artex.Count) { Add-Finding 'IOC' 'w3wp.exe child processes' 'OK' 'No shell, discovery or VB compiler children of w3wp.exe in the window.' "$($sources -join '; '); children seen: $((@($children | Group-Object Leaf | ForEach-Object { "$($_.Name) x$($_.Count)" }) -join ', '))" }

    $other = @(
        @{ Name = 'w3wp.exe crashes';  Sev = 'WARN'; Log = 'Application'; Xp = "*[System[Provider[@Name='Application Error'] and EventID=1000 and $tf]] and *[EventData[Data='w3wp.exe']]"; Why = 'Worker crashes can be failed exploit attempts (primary evidence for CVE-2026-105519, which leaves nothing on disk).' },
        @{ Name = 'Bugchecks';         Sev = 'WARN'; Log = 'System'; Xp = "*[System[Provider[@Name='Microsoft-Windows-WER-SystemErrorReporting'] and EventID=1001 and $tf]]"; Why = 'Blue screens in the window. Repeated 0x3B bugchecks in http.sys are reported with IIS2Bleed attempts.' },
        @{ Name = 'Services installed'; Sev = 'INFO'; Log = 'System'; Xp = "*[System[EventID=7045 and $tf]]"; Why = 'New services in the window: confirm each.' },
        @{ Name = 'Local accounts created'; Sev = 'WARN'; Log = 'Security'; Xp = "*[System[EventID=4720 and $tf]]"; Why = 'Accounts created in the window: confirm each.' },
        @{ Name = 'Defender detections'; Sev = 'HIGH'; Log = 'Microsoft-Windows-Windows Defender/Operational'; Xp = "*[System[(EventID=1116 or EventID=1117) and $tf]]"; Why = 'Malware detections in the window.' }
    )
    foreach ($o in $other) {
        try {
            $evs = @(Get-WinEvent -LogName $o.Log -FilterXPath $o.Xp -MaxEvents 200 -ErrorAction Stop)
            if ($evs.Count) {
                $sev = $o.Sev
                $txt = @($evs | ForEach-Object { $m = "$($_.Message)" -replace '\s+', ' '; "$($_.TimeCreated.ToString('s')) $(if ($m.Length -gt 140) { $m.Substring(0,140) } else { $m })" })
                if ($o.Name -eq 'Defender detections' -and (($txt -join ' ') -match '(?i)IISNemes|IISMemLeak')) { $sev = 'CRITICAL' }
                Add-Finding 'IOC' $o.Name $sev "$($evs.Count) event(s). $($o.Why)" (Join-Sample $txt 6)
            }
        } catch { if ("$($_.FullyQualifiedErrorId)" -notlike 'NoMatchingEventsFound*' -and $_.Exception.Message -notmatch '(?i)No events were found') { $script:EventGap = $true; Add-Finding 'IOC' $o.Name 'GAP' "Could not query $($o.Log): $($_.Exception.Message)" } }
    }
}

# ---------------------------------------------------------------- output
# coverage row: the tracker only auto-closes an item when the part of the sweep that found it ran again
# A part counts as "ran" only when it ran completely: a gap in it must never let the tracker close something.
$gapChecks = @($script:Findings | Where-Object { $_.Severity -eq 'GAP' } | ForEach-Object { "$($_.Check)" })
$allRan = ($script:Failed.Count -eq 0)
$covHost = ($script:IsWin -and $script:Elevated -and ($null -ne $script:Baseline) -and $allRan -and -not @($gapChecks | Where-Object { $_ -match '^(Baseline|Hotfix list|Defender exclusions|Windows Firewall)' }).Count)
$covConfig = (($null -ne $script:AppHostXml) -and (-not $SkipFiles) -and $allRan -and -not @($gapChecks | Where-Object { $_ -match '^(applicationHost\.config|web\.config unreadable|Web root missing)' }).Count)
$covFiles = ((-not $SkipFiles) -and $allRan -and -not @($gapChecks | Where-Object { $_ -match '^(Web root missing|Web roots not fully scanned)' }).Count)
$covLogs = ((-not $SkipLogs) -and $allRan -and -not @($gapChecks | Where-Object { $_ -match '^(Log directory missing|Web logs|Log file unreadable)' }).Count)
$covEvents = ($script:IsWin -and $script:Elevated -and (-not $SkipEvents) -and (-not $script:EventGap) -and $allRan)
$cov = "host=$([int]$covHost);config=$([int]$covConfig);files=$([int]$covFiles);logs=$([int]$covLogs);events=$([int]$covEvents)"
Add-Finding 'INVENTORY' 'Sweep coverage' 'INFO' "Parts of the sweep that ran (1) or were skipped (0). Window: $DaysBack days." $cov
$max = 0
foreach ($f in $script:Findings) { $r = $script:SevRank[$f.Severity]; if ($r -gt $max) { $max = $r } }
$exit = if ($max -ge 2) { 2 } elseif ($max -eq 1) { 1 } else { 0 }

$order = @{ 'CRITICAL' = 0; 'HIGH' = 1; 'WARN' = 2; 'GAP' = 3; 'OK' = 4; 'INFO' = 5 }
$sorted = @($script:Findings | Sort-Object { $order[$_.Severity] }, Section, Check)
$count = @{}; foreach ($k in $order.Keys) { $count[$k] = @($sorted | Where-Object { $_.Severity -eq $k }).Count }

$ioc = @($sorted | Where-Object { $_.Section -eq 'IOC' -and $_.Severity -in @('CRITICAL', 'HIGH') })
$verdict = if (@($ioc | Where-Object { $_.Severity -eq 'CRITICAL' }).Count) { 'PROBABLE COMPROMISE: isolate, preserve evidence, start incident response (runbook part 4).' }
           elseif ($ioc.Count) { 'TARGETED, POSSIBLE COMPROMISE: a person must review the IOC rows before this host is called clean.' }
           elseif ($count.HIGH -gt 0) { 'EXPOSED: no compromise indicators found, but patch or mitigation gaps are open.' }
           elseif ($count.WARN -gt 0 -or $count.GAP -gt 0) { 'REVIEW: no compromise indicators found; items need a decision or data was missing.' }
           else { 'NO FINDINGS above information level. Not proof of a clean host.' }

$sb = New-Object Text.StringBuilder
[void]$sb.AppendLine("IIS sweep  host=$($script:HostName)  run=$((Get-Date).ToString('s'))  window=$DaysBack days (since $($script:Since.ToString('yyyy-MM-dd')))")
[void]$sb.AppendLine("VERDICT    $verdict")
[void]$sb.AppendLine(("COUNTS     CRITICAL={0} HIGH={1} WARN={2} GAP={3} OK={4} INFO={5}" -f $count.CRITICAL, $count.HIGH, $count.WARN, $count.GAP, $count.OK, $count.INFO))
[void]$sb.AppendLine('')
foreach ($f in $sorted) {
    [void]$sb.AppendLine(("[{0,-8}] {1,-10} {2}" -f $f.Severity, $f.Section, $f.Check))
    [void]$sb.AppendLine("           $($f.Detail)")
    if ($f.Evidence) { [void]$sb.AppendLine("           > $($f.Evidence)") }
}
$summary = $sb.ToString()

if (-not $OutputPath) { $OutputPath = Join-Path (Get-Location).ProviderPath ("sweep-out\{0}-{1}" -f $script:HostName, (Get-Date).ToString('yyyyMMdd-HHmmss')) }
$OutputPath = $OutputPath -replace '\\', [IO.Path]::DirectorySeparatorChar
$written = $false
if (-not $NoFiles) { try {
    if (-not (Test-Path -LiteralPath $OutputPath)) { [void](New-Item -ItemType Directory -Path $OutputPath -Force) }
    $summary | Set-Content -LiteralPath (Join-Path $OutputPath 'summary.txt') -Encoding UTF8
    $sorted | Export-Csv -LiteralPath (Join-Path $OutputPath 'findings.csv') -NoTypeInformation -Encoding UTF8 -WarningAction SilentlyContinue
    if ($script:LogHits.Count) { $script:LogHits | Export-Csv -LiteralPath (Join-Path $OutputPath 'log-hits.csv') -NoTypeInformation -Encoding UTF8 -WarningAction SilentlyContinue }
    if ($script:FileHits.Count) { $script:FileHits | Export-Csv -LiteralPath (Join-Path $OutputPath 'file-hits.csv') -NoTypeInformation -Encoding UTF8 -WarningAction SilentlyContinue }
    $written = $true
} catch { Write-Warning "Could not write results to ${OutputPath}: $($_.Exception.Message)" } }

if ($PassThru) {
    New-Object psobject -Property ([ordered]@{
        Host = $script:HostName; Verdict = $verdict; ExitCode = $exit; Summary = $summary
        Findings = $sorted; LogHits = @($script:LogHits); FileHits = @($script:FileHits)
    })
} else {
    Write-Host $summary
    if ($written) { Write-Host "Results written to $OutputPath" }
    exit $exit
}
