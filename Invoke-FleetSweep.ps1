#Requires -Version 3.0
<#
.SYNOPSIS
    Runs Invoke-IisSweep.ps1 on many hosts over PowerShell remoting and collects the results here.

.DESCRIPTION
    Read-only on the targets: nothing is copied to them and no result files are left on them.
    Needs WinRM to each host and local admin rights there (event logs, IIS config, web roots).
    Unreachable hosts are listed, not skipped silently.

.EXAMPLE
    .\Invoke-FleetSweep.ps1 -ComputerListPath .\hosts.txt
.EXAMPLE
    .\Invoke-FleetSweep.ps1 -ComputerName web01,web02 -Credential (Get-Credential) -DaysBack 30

.NOTES
    Output: <OutputPath>\fleet-summary.csv (one row per host, worst first),
            all-findings.csv, all-log-hits.csv, all-file-hits.csv, and <host>\summary.txt.
#>
[CmdletBinding()]
param(
    [string[]]$ComputerName,
    [string]$ComputerListPath,
    [System.Management.Automation.PSCredential]$Credential,
    [int]$DaysBack = 21,
    [int]$ThrottleLimit = 8,
    [string]$OutputPath,
    [switch]$SkipLogs, [switch]$SkipFiles, [switch]$SkipEvents
)
Set-StrictMode -Version 2
$ErrorActionPreference = 'Stop'

$here = if ($PSScriptRoot) { $PSScriptRoot } else { (Get-Location).ProviderPath }
$targets = @()
if ($ComputerName) { $targets += $ComputerName }
if ($ComputerListPath) { $targets += @(Get-Content -LiteralPath $ComputerListPath | ForEach-Object { $_.Trim() } | Where-Object { $_ -and $_ -notmatch '^#' }) }
$targets = @($targets | Select-Object -Unique)
if ($targets.Count -eq 0) { throw 'Give -ComputerName or -ComputerListPath (one host per line, # for comments).' }

$code = Get-Content -LiteralPath (Join-Path $here 'Invoke-IisSweep.ps1') -Raw
$blPath = Join-Path $here 'baseline.json'
$json = if (Test-Path -LiteralPath $blPath) { Get-Content -LiteralPath $blPath -Raw } else { '' }
if (-not $OutputPath) { $OutputPath = Join-Path (Get-Location).ProviderPath ("fleet-out\{0}" -f (Get-Date).ToString('yyyyMMdd-HHmmss')) }
[void](New-Item -ItemType Directory -Path $OutputPath -Force)

$remote = {
    param($Code, $Json, $Days, $NoLogs, $NoFiles, $NoEvents)
    $p = @{ DaysBack = $Days; PassThru = $true; NoFiles = $true }
    if ($Json) { $p.BaselineJson = $Json }
    if ($NoLogs) { $p.SkipLogs = $true }
    if ($NoFiles) { $p.SkipFiles = $true }
    if ($NoEvents) { $p.SkipEvents = $true }
    & ([scriptblock]::Create($Code)) @p
}
$ic = @{ ComputerName = $targets; ScriptBlock = $remote; ThrottleLimit = $ThrottleLimit; ErrorAction = 'SilentlyContinue'; ErrorVariable = 'remErr'
         ArgumentList = @($code, $json, $DaysBack, [bool]$SkipLogs, [bool]$SkipFiles, [bool]$SkipEvents) }
if ($Credential) { $ic.Credential = $Credential }

Write-Host "Sweeping $($targets.Count) host(s), $ThrottleLimit at a time ..."
$remErr = @()
$results = @(Invoke-Command @ic)

$rows = @(); $allF = @(); $allL = @(); $allH = @(); $answered = @()
foreach ($r in $results) {
    $answered += $r.PSComputerName
    $dir = Join-Path $OutputPath $r.PSComputerName
    [void](New-Item -ItemType Directory -Path $dir -Force)
    $r.Summary | Set-Content -LiteralPath (Join-Path $dir 'summary.txt') -Encoding UTF8
    $f = @($r.Findings); $allF += $f; $allL += @($r.LogHits); $allH += @($r.FileHits)
    $n = @{}; foreach ($s in 'CRITICAL', 'HIGH', 'WARN', 'GAP') { $n[$s] = @($f | Where-Object { $_.Severity -eq $s }).Count }
    $rows += New-Object psobject -Property ([ordered]@{ Host = $r.PSComputerName; ExitCode = $r.ExitCode; Critical = $n.CRITICAL; High = $n.HIGH; Warn = $n.WARN; Gap = $n.GAP; Verdict = $r.Verdict })
}
foreach ($t in $targets) {
    if ($answered -notcontains $t) {
        $why = @($remErr | Where-Object { "$($_.TargetObject)" -eq $t -or ($_ -is [System.Management.Automation.Runspaces.RemotingErrorRecord] -and "$($_.OriginInfo.PSComputerName)" -eq $t) } | ForEach-Object { ("$($_.Exception.Message)" -replace '\s+', ' ') }) | Select-Object -First 1
        $rows += New-Object psobject -Property ([ordered]@{ Host = $t; ExitCode = 3; Critical = 0; High = 0; Warn = 0; Gap = 1; Verdict = "NOT SWEPT: $why" })
    }
}
$rows = @($rows | Sort-Object @{ Expression = 'Critical'; Descending = $true }, @{ Expression = 'High'; Descending = $true }, @{ Expression = 'ExitCode'; Descending = $true }, Host)
$rows | Export-Csv -LiteralPath (Join-Path $OutputPath 'fleet-summary.csv') -NoTypeInformation -Encoding UTF8 -WarningAction SilentlyContinue
$sel = 'Host', 'Section', 'Check', 'Severity', 'Detail', 'Evidence'
if ($allF.Count) { $allF | Select-Object $sel | Export-Csv -LiteralPath (Join-Path $OutputPath 'all-findings.csv') -NoTypeInformation -Encoding UTF8 -WarningAction SilentlyContinue }
if ($allL.Count) { $allL | Select-Object * -ExcludeProperty PSComputerName, RunspaceId, PSShowComputerName | Export-Csv -LiteralPath (Join-Path $OutputPath 'all-log-hits.csv') -NoTypeInformation -Encoding UTF8 -WarningAction SilentlyContinue }
if ($allH.Count) { $allH | Select-Object * -ExcludeProperty PSComputerName, RunspaceId, PSShowComputerName | Export-Csv -LiteralPath (Join-Path $OutputPath 'all-file-hits.csv') -NoTypeInformation -Encoding UTF8 -WarningAction SilentlyContinue }

$rows | Format-Table Host, Critical, High, Warn, Gap, Verdict -AutoSize -Wrap | Out-String | Write-Host
Write-Host "Results: $OutputPath"
$notSwept = @($rows | Where-Object { $_.Verdict -like 'NOT SWEPT*' }).Count
if ($notSwept) { Write-Warning "$notSwept host(s) were not swept. They are not clean, they are unknown." }
