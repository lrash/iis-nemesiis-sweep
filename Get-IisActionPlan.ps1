#Requires -Version 3.0
<#
.SYNOPSIS
    Turns sweep findings into a prioritized action list that says, for every action, whether the
    fix needs a reboot, an IIS restart, an app pool recycle, or nothing.

.DESCRIPTION
    Read-only: it only reads findings (from Invoke-IisSweep.ps1, Invoke-FleetSweep.ps1 or
    Invoke-EdgeLogSweep.ps1) and writes a plan. The mapping lives in actions.json.

    Priority  P0 incident response now   P1 today   P2 this week   P3 hygiene and visibility
    On a host that is unpatched (or has no patch), compensating controls move up one level.

.PARAMETER FindingsPath
    findings.csv / all-findings.csv files, or folders containing them. Several allowed.

.PARAMETER Findings
    Finding objects instead of files (e.g. the .Findings of a -PassThru sweep result).

.EXAMPLE
    .\Get-IisActionPlan.ps1 -FindingsPath .\fleet-out\20261215-0900
.EXAMPLE
    .\Get-IisActionPlan.ps1 -FindingsPath .\sweep-out\WEB01-20261215-090000 -OutputPath .\plan
#>
[CmdletBinding()]
param(
    [string[]]$FindingsPath,
    [object[]]$Findings,
    [string]$CatalogPath,
    [string]$OutputPath,
    [switch]$PassThru
)
Set-StrictMode -Version 2
$ErrorActionPreference = 'Stop'
$here = if ($PSScriptRoot) { $PSScriptRoot } else { (Get-Location).ProviderPath }
if (-not $CatalogPath) { $CatalogPath = Join-Path $here 'actions.json' }
$catalog = (Get-Content -LiteralPath $CatalogPath -Raw) | ConvertFrom-Json

function Get-P { param($o, [string]$n, $default = $null) if ($null -eq $o) { return $default }; $p = $o.PSObject.Properties[$n]; if ($p -and $null -ne $p.Value) { return $p.Value }; return $default }

$all = @()
if ($Findings) { $all += @($Findings) }
foreach ($fp in @($FindingsPath)) {
    if (-not $fp) { continue }
    if (-not (Test-Path -LiteralPath $fp)) { throw "Not found: $fp" }
    $item = Get-Item -LiteralPath $fp
    $files = @()
    if ($item.PSIsContainer) {
        foreach ($n in @('all-findings.csv', 'findings.csv')) { $c = Join-Path $item.FullName $n; if (Test-Path -LiteralPath $c) { $files += $c; break } }
        if ($files.Count -eq 0) { $files = @(Get-ChildItem -LiteralPath $item.FullName -Recurse -Filter findings.csv | ForEach-Object { $_.FullName }) }
        if ($files.Count -eq 0) { throw "No findings.csv or all-findings.csv under $fp" }
    } else { $files = @($item.FullName) }
    foreach ($f in $files) { $all += @(Import-Csv -LiteralPath $f) }
}
if ($all.Count -eq 0) { throw 'No findings given. Use -FindingsPath or -Findings.' }

$sevRank = @{ 'CRITICAL' = 5; 'HIGH' = 4; 'WARN' = 3; 'GAP' = 2; 'OK' = 1; 'INFO' = 0 }
$trackOrder = @{ 'IR' = 0; 'Patch' = 1; 'Compensate' = 2; 'Edge' = 3; 'Triage' = 4; 'Harden' = 5; 'Visibility' = 6 }
$actionable = @($all | Where-Object { $sevRank["$($_.Severity)"] -ge 2 })

$rows = @{}
foreach ($f in $actionable) {
    $entry = $null
    foreach ($a in $catalog.actions) {
        if ("$($f.Section)" -notmatch "^($($a.section))$") { continue }
        if ("$($f.Check)" -notmatch $a.check) { continue }
        $sv = Get-P $a 'severity'; if ($sv -and "$($f.Severity)" -notmatch "^($sv)$") { continue }
        $entry = $a; break
    }
    $id = if ($entry) { $entry.id } else { 'REVIEW-' + (("$($f.Section)-$($f.Check)" -replace '[^A-Za-z0-9]+', '-').Trim('-').ToUpperInvariant()) }
    if (-not $entry) { $entry = $catalog.fallback }
    $key = "$($f.Host)|$id"
    if (-not $rows.ContainsKey($key)) {
        $ctl = Get-P $entry 'control' ''
        $rows[$key] = New-Object psobject -Property ([ordered]@{
            Priority = [int]$entry.priority; Host = "$($f.Host)"; ActionId = $id; Title = $(if ($id -like 'REVIEW-*') { "Review: $($f.Check)" } else { $entry.title })
            Restart = $entry.restart; Track = $entry.track; Severity = "$($f.Severity)"; Findings = 0
            Action = $entry.action; Command = $(if ($ctl) { ".\Set-IisCompensatingControls.ps1 $ctl   # preview; add -Apply to change" } else { '' })
            Control = $ctl; AutoClose = [bool](Get-P $entry 'autoClose' $false); Needs = $entry.needs; Evidence = ''
        })
    }
    $r = $rows[$key]; $r.Findings++
    if ($sevRank["$($f.Severity)"] -gt $sevRank[$r.Severity]) { $r.Severity = "$($f.Severity)" }
    if ($r.Findings -le 3) {
        $ev = ("$($f.Detail)" + $(if ("$($f.Evidence)") { " > $($f.Evidence)" } else { '' })) -replace '\s+', ' '
        if ($ev.Length -gt 300) { $ev = $ev.Substring(0, 300) + '...' }
        $r.Evidence = if ($r.Evidence) { "$($r.Evidence) || $ev" } else { $ev }
    }
}

# unpatched or unpatchable host: compensating controls are urgent, not "this week"
$unpatched = @{}
foreach ($r in $rows.Values) { if ($r.ActionId -in @('PATCH-NOFIX', 'PATCH-WIN', 'PATCH-NET', 'PATCH-NETOLD')) { $unpatched[$r.Host] = $true } }
foreach ($r in $rows.Values) { if ($r.Track -eq 'Compensate' -and $unpatched.ContainsKey($r.Host) -and $r.Priority -gt 1) { $r.Priority = $r.Priority - 1 } }

$plan = @($rows.Values | Sort-Object Priority, @{ Expression = { $trackOrder["$($_.Track)"] } }, @{ Expression = { $sevRank[$_.Severity] }; Descending = $true }, Host, ActionId)
foreach ($r in $plan) { $r.Priority = "P$($r.Priority)" }

# ---------------------------------------------------------------- render
$hosts = @($all | ForEach-Object { "$($_.Host)" } | Select-Object -Unique)
$sb = New-Object Text.StringBuilder
[void]$sb.AppendLine("# IIS action plan")
[void]$sb.AppendLine('')
[void]$sb.AppendLine("Generated $((Get-Date).ToString('yyyy-MM-dd HH:mm')) from $($all.Count) finding(s) on $($hosts.Count) host(s). $($plan.Count) action(s).")
[void]$sb.AppendLine('')
[void]$sb.AppendLine('| Priority | Meaning | Actions |')
[void]$sb.AppendLine('|---|---|---|')
$meaning = @{ 'P0' = 'Incident response now'; 'P1' = 'Today'; 'P2' = 'This week'; 'P3' = 'Hygiene and visibility' }
foreach ($p in 'P0', 'P1', 'P2', 'P3') { [void]$sb.AppendLine("| $p | $($meaning[$p]) | $(@($plan | Where-Object { $_.Priority -eq $p }).Count) |") }
[void]$sb.AppendLine('')
[void]$sb.AppendLine('## Restart planning')
[void]$sb.AppendLine('')
[void]$sb.AppendLine('What the fixes need, so maintenance windows can be booked once per host.')
[void]$sb.AppendLine('')
[void]$sb.AppendLine('| Host | Reboot | IIS restart | App pool recycle | No restart |')
[void]$sb.AppendLine('|---|---|---|---|---|')
foreach ($h in ($hosts | Sort-Object)) {
    $mine = @($plan | Where-Object { $_.Host -eq $h }); if ($mine.Count -eq 0) { continue }
    $c = @{}; foreach ($k in 'Reboot', 'IIS restart', 'App pool recycle', 'None') { $c[$k] = @($mine | Where-Object { $_.Restart -eq $k }).Count }
    [void]$sb.AppendLine("| $h | $($c['Reboot']) | $($c['IIS restart']) | $($c['App pool recycle']) | $($c['None']) |")
}
foreach ($p in 'P0', 'P1', 'P2', 'P3') {
    $set = @($plan | Where-Object { $_.Priority -eq $p }); if ($set.Count -eq 0) { continue }
    [void]$sb.AppendLine(''); [void]$sb.AppendLine("## $p - $($meaning[$p])"); [void]$sb.AppendLine('')
    foreach ($g in ($set | Group-Object ActionId)) {
        $first = $g.Group[0]
        [void]$sb.AppendLine("### $($first.Title)")
        [void]$sb.AppendLine('')
        [void]$sb.AppendLine("- **Hosts ($($g.Count)):** $((@($g.Group | ForEach-Object { $_.Host }) | Sort-Object) -join ', ')")
        [void]$sb.AppendLine("- **Needs:** $(if ($first.Restart -eq 'None') { 'no restart' } else { $first.Restart })  |  **Track:** $($first.Track)  |  **Id:** $($first.ActionId)")
        [void]$sb.AppendLine("- **Do:** $($first.Action)")
        if ($first.Command) { [void]$sb.AppendLine("- **Script:** ``$($first.Command)``") }
    }
}
$md = $sb.ToString()

if ($OutputPath) {
    if (-not (Test-Path -LiteralPath $OutputPath)) { [void](New-Item -ItemType Directory -Path $OutputPath -Force) }
    $plan | Export-Csv -LiteralPath (Join-Path $OutputPath 'action-plan.csv') -NoTypeInformation -Encoding UTF8 -WarningAction SilentlyContinue
    $md | Set-Content -LiteralPath (Join-Path $OutputPath 'action-plan.md') -Encoding UTF8
}
if ($PassThru) { return $plan }
$plan | Format-Table Priority, Host, @{ n = 'Restart'; e = { $_.Restart } }, Track, Title -AutoSize -Wrap | Out-String -Width 200 | Write-Host
if ($OutputPath) { Write-Host "Plan written to $OutputPath (action-plan.md, action-plan.csv)" }
