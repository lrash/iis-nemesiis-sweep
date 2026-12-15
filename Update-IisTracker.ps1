#Requires -Version 3.0
<#
.SYNOPSIS
    Remediation tracker. Feed it each new sweep and it keeps one list of open actions per host,
    closes what has been fixed, reopens what came back, and records how the footprint is changing.

.DESCRIPTION
    Files (in -TrackerPath, default .\tracker):
      tracker.csv          one row per host + action. Edit Owner, DueDate, Notes, Status in Excel
                           or with -Set. Your edits are kept on every update.
      tracker-history.csv  one row per update: open counts by priority, new, resolved, reopened.
      tracker.md           readable status page, regenerated on every update.

    How status moves on an update
      new finding                         -> Open
      still found                         -> unchanged (your status is kept), LastSeen updated
      found again after Resolved          -> Reopened
      no longer found, fix-type action    -> Resolved, but only if the part of the sweep that
                                             detects it actually ran this time
      no longer found, compromise evidence-> Needs sign-off. Evidence ageing out of a log window
                                             is not a fix; a person closes it with -Set.
      host not in this sweep              -> untouched
    'Accepted risk' and 'Blocked' are never changed automatically.

.EXAMPLE
    .\Update-IisTracker.ps1 -FindingsPath .\fleet-out\20261215-0900
.EXAMPLE
    .\Update-IisTracker.ps1 -Set -ComputerName WEB01 -ActionId PATCH-WIN -Owner 'Sam' -DueDate 2026-12-17 -Status 'In progress' -Note 'window booked'
.EXAMPLE
    .\Update-IisTracker.ps1            # show current status
#>
[CmdletBinding(DefaultParameterSetName = 'Show')]
param(
    [Parameter(ParameterSetName = 'Update')][string[]]$FindingsPath,
    [Parameter(ParameterSetName = 'Update')][object[]]$Findings,
    [Parameter(ParameterSetName = 'Update')][string]$Source = '',
    [Parameter(ParameterSetName = 'Set', Mandatory = $true)][switch]$Set,
    [Parameter(ParameterSetName = 'Set', Mandatory = $true)][string]$ComputerName,
    [Parameter(ParameterSetName = 'Set', Mandatory = $true)][string]$ActionId,
    [Parameter(ParameterSetName = 'Set')][ValidateSet('Open', 'In progress', 'Blocked', 'Accepted risk', 'Resolved', 'Needs sign-off')][string]$Status,
    [Parameter(ParameterSetName = 'Set')][string]$Owner,
    [Parameter(ParameterSetName = 'Set')][string]$DueDate,
    [Parameter(ParameterSetName = 'Set')][string]$Note,
    [string]$TrackerPath,
    [string]$CatalogPath,
    [switch]$PassThru,
    [switch]$Quiet
)
Set-StrictMode -Version 2
$ErrorActionPreference = 'Stop'
$here = if ($PSScriptRoot) { $PSScriptRoot } else { (Get-Location).ProviderPath }
if (-not $TrackerPath) { $TrackerPath = Join-Path (Get-Location).ProviderPath 'tracker' }
if (-not (Test-Path -LiteralPath $TrackerPath)) { [void](New-Item -ItemType Directory -Path $TrackerPath -Force) }
$csvPath = Join-Path $TrackerPath 'tracker.csv'; $histPath = Join-Path $TrackerPath 'tracker-history.csv'; $mdPath = Join-Path $TrackerPath 'tracker.md'
$cols = 'Priority', 'Host', 'ActionId', 'Status', 'Title', 'Restart', 'Track', 'Severity', 'Owner', 'DueDate', 'Notes', 'FirstSeen', 'LastSeen', 'LastChecked', 'ResolvedOn', 'AutoClose', 'Needs', 'Action', 'Evidence', 'ClosedEvidence'
$now = (Get-Date).ToString('yyyy-MM-dd HH:mm')
$openStates = 'Open', 'In progress', 'Blocked', 'Reopened'

$knownStates = 'Open', 'In progress', 'Blocked', 'Accepted risk', 'Resolved', 'Reopened', 'Needs sign-off'
function Add-Note { param($Item, [string]$Text) $Item.Notes = if ($Item.Notes) { "$($Item.Notes) | $now $Text" } else { "$now $Text" } }

$items = @{}
if (Test-Path -LiteralPath $csvPath) {
    # People edit this file in a spreadsheet: tolerate a semicolon delimiter, stray spaces, odd status text and added columns.
    $head = ''; try { $head = "$(Get-Content -LiteralPath $csvPath -TotalCount 1)" } catch { }
    $delim = ','; if ($head.IndexOf(';') -ge 0 -and $head.IndexOf(',') -lt 0) { $delim = ';' }
    $rows = @(Import-Csv -LiteralPath $csvPath -Delimiter $delim)
    if ($rows.Count) { foreach ($pn in @($rows[0].PSObject.Properties | ForEach-Object { $_.Name })) { if ($pn -and ($cols -notcontains $pn)) { $cols += $pn } } }
    foreach ($r in $rows) {
        $o = New-Object psobject
        foreach ($c in $cols) { $p = $r.PSObject.Properties[$c]; Add-Member -InputObject $o -NotePropertyName $c -NotePropertyValue $(if ($p) { "$($p.Value)" } else { '' }) }
        $o.Host = "$($o.Host)".Trim(); $o.ActionId = "$($o.ActionId)".Trim()
        if (-not ($o.Host -and $o.ActionId)) { continue }
        $typed = "$($o.Status)".Trim(); $canon = @($knownStates | Where-Object { $_ -eq $typed })
        if ($canon.Count) { $o.Status = $canon[0] } else { $o.Status = 'Open'; Add-Note $o "status '$typed' is not one the tracker knows; set to Open" }
        $items["$($o.Host)|$($o.ActionId)"] = $o
    }
    if ($rows.Count -gt 0 -and $items.Count -eq 0) { throw "tracker.csv has $($rows.Count) row(s) but none has a Host and ActionId (was it saved in another layout?). Nothing was changed. Fix or restore the file: $csvPath" }
}
function Get-SortedItems {
    $order = @{ 'P0' = 0; 'P1' = 1; 'P2' = 2; 'P3' = 3 }
    $state = @{ 'Reopened' = 0; 'Open' = 1; 'In progress' = 2; 'Blocked' = 3; 'Needs sign-off' = 4; 'Accepted risk' = 5; 'Resolved' = 6 }
    return @($items.Values | Sort-Object @{ Expression = { $state["$($_.Status)"] -ge 5 } }, @{ Expression = { $order["$($_.Priority)"] } }, Host, ActionId)
}
function Save-Tracker { param($Sorted)
    # write beside the file, then swap, so a reader or a failed write never leaves a half-written tracker
    $tmp = "$csvPath.tmp"
    @($Sorted) | Select-Object $cols | Export-Csv -LiteralPath $tmp -NoTypeInformation -Encoding UTF8 -WarningAction SilentlyContinue
    Move-Item -LiteralPath $tmp -Destination $csvPath -Force
}

$stats = @{ New = 0; Resolved = 0; Reopened = 0; SignOff = 0; NotRechecked = 0; Hosts = 0 }

# ---------------------------------------------------------------- Set
if ($PSCmdlet.ParameterSetName -eq 'Set') {
    $hit = @($items.Values | Where-Object { ($ComputerName -eq '*' -or $_.Host -eq $ComputerName) -and $_.ActionId -eq $ActionId })
    if ($hit.Count -eq 0) { throw "No tracker item for host '$ComputerName' and action '$ActionId'. Run without parameters to list items." }
    foreach ($i in $hit) {
        if ($PSBoundParameters.ContainsKey('Status')) { $i.Status = $Status; if ($Status -eq 'Resolved') { $i.ResolvedOn = $now; $i.ClosedEvidence = $i.Evidence; Add-Note $i 'closed by hand' } else { $i.ResolvedOn = ''; $i.ClosedEvidence = '' } }
        if ($PSBoundParameters.ContainsKey('Owner')) { $i.Owner = $Owner }
        if ($PSBoundParameters.ContainsKey('DueDate')) { $i.DueDate = $DueDate }
        if ($Note) { Add-Note $i $Note }
    }
    if (-not $Quiet) { Write-Host "Updated $($hit.Count) item(s)." }
}

# ---------------------------------------------------------------- Update from findings
if ($PSCmdlet.ParameterSetName -eq 'Update') {
    $planArgs = @{ PassThru = $true }
    if ($CatalogPath) { $planArgs.CatalogPath = $CatalogPath }
    $all = @()
    if ($Findings) { $all += @($Findings) }
    foreach ($fp in @($FindingsPath)) {
        if (-not $fp) { continue }
        $item = Get-Item -LiteralPath $fp
        $files = @()
        if ($item.PSIsContainer) {
            foreach ($n in @('all-findings.csv', 'findings.csv')) { $c = Join-Path $item.FullName $n; if (Test-Path -LiteralPath $c) { $files += $c; break } }
            if ($files.Count -eq 0) { $files = @(Get-ChildItem -LiteralPath $item.FullName -Recurse -Filter findings.csv | ForEach-Object { $_.FullName }) }
        } else { $files = @($item.FullName) }
        foreach ($f in $files) { $all += @(Import-Csv -LiteralPath $f) }
    }
    if ($all.Count -eq 0) { throw 'No findings to load. Give -FindingsPath (a findings.csv, all-findings.csv, or the folder holding it).' }
    $planArgs.Findings = $all
    $plan = @(& (Join-Path $here 'Get-IisActionPlan.ps1') @planArgs)

    # which hosts were swept, and which parts of the sweep ran on each
    $coverage = @{}
    foreach ($f in $all) {
        $h = "$($f.Host)"; if (-not $coverage.ContainsKey($h)) { $coverage[$h] = @{} }
        if ("$($f.Check)" -eq 'Sweep coverage') { foreach ($kv in ("$($f.Evidence)" -split ';')) { $p = $kv -split '='; if ($p.Count -eq 2) { $coverage[$h][$p[0].Trim()] = ($p[1].Trim() -eq '1') } } }
    }
    $stats.Hosts = $coverage.Count
    $noCov = @($coverage.Keys | Where-Object { $coverage[$_].Count -eq 0 })
    if ($noCov.Count) { Write-Warning "No 'Sweep coverage' row for: $($noCov -join ', '). Items on these hosts will not be auto-closed (older sweep output?)." }

    $seen = @{}
    foreach ($p in $plan) {
        $key = "$($p.Host)|$($p.ActionId)"; $seen[$key] = $true
        if (-not $items.ContainsKey($key)) {
            $o = New-Object psobject; foreach ($c in $cols) { Add-Member -InputObject $o -NotePropertyName $c -NotePropertyValue '' }
            $o.Host = "$($p.Host)"; $o.ActionId = $p.ActionId; $o.Status = 'Open'; $o.FirstSeen = $now
            $items[$key] = $o; $stats.New++
        }
        $i = $items[$key]
        # Evidence a person closed stays closed while the sweep keeps finding the very same evidence (old log lines stay in the
        # window for weeks). It reopens when the evidence changes. Fix-type items reopen whenever they are found again.
        $sameAsClosed = ($i.Status -eq 'Resolved' -and "$($p.AutoClose)" -ne 'True' -and $i.ClosedEvidence -and ($i.ClosedEvidence -ceq "$($p.Evidence)"))
        if (($i.Status -eq 'Resolved' -and -not $sameAsClosed) -or $i.Status -eq 'Needs sign-off') { $i.Status = 'Reopened'; $i.ResolvedOn = ''; $i.ClosedEvidence = ''; Add-Note $i 'detected again'; $stats.Reopened++ }
        $i.Priority = $p.Priority; $i.Title = $p.Title; $i.Restart = $p.Restart; $i.Track = $p.Track; $i.Severity = $p.Severity
        $i.AutoClose = "$($p.AutoClose)"; $i.Needs = $p.Needs; $i.Action = $p.Action; $i.Evidence = $p.Evidence
        $i.LastSeen = $now; $i.LastChecked = $now
    }
    foreach ($key in @($items.Keys)) {
        if ($seen.ContainsKey($key)) { continue }
        $i = $items[$key]
        if (-not $coverage.ContainsKey($i.Host)) { continue }                 # host not in this sweep
        if ($openStates -notcontains $i.Status) { continue }                  # resolved, accepted, sign-off: leave
        $cov = $coverage[$i.Host]
        $ran = ($cov.ContainsKey($i.Needs) -and $cov[$i.Needs])
        if (-not $ran) { $stats.NotRechecked++; continue }                    # that part was skipped: say nothing
        $i.LastChecked = $now
        if ($i.Status -eq 'Blocked') { Add-Note $i 'no longer detected (status left as Blocked)'; continue }
        if ($i.AutoClose -eq 'True') { $i.Status = 'Resolved'; $i.ResolvedOn = $now; Add-Note $i 'no longer detected'; $stats.Resolved++ }
        else { $i.Status = 'Needs sign-off'; Add-Note $i 'no longer detected; evidence of compromise is closed by a person, not by the sweep'; $stats.SignOff++ }
    }
}

$sorted = @(Get-SortedItems)
if ($PSCmdlet.ParameterSetName -ne 'Show') { Save-Tracker $sorted }       # looking at the tracker never rewrites it

# ---------------------------------------------------------------- history + status page
$open = @($sorted | Where-Object { $openStates -contains $_.Status })
$cnt = @{}; foreach ($p in 'P0', 'P1', 'P2', 'P3') { $cnt[$p] = @($open | Where-Object { $_.Priority -eq $p }).Count }
$signoff = @($sorted | Where-Object { $_.Status -eq 'Needs sign-off' })
$accepted = @($sorted | Where-Object { $_.Status -eq 'Accepted risk' })
$resolved = @($sorted | Where-Object { $_.Status -eq 'Resolved' })
$rebootHosts = @($open | Where-Object { $_.Restart -eq 'Reboot' } | ForEach-Object { $_.Host } | Select-Object -Unique)

if ($PSCmdlet.ParameterSetName -eq 'Update') {
    $row = New-Object psobject -Property ([ordered]@{
        Run = $now; Source = $Source; HostsSwept = $stats.Hosts; OpenP0 = $cnt.P0; OpenP1 = $cnt.P1; OpenP2 = $cnt.P2; OpenP3 = $cnt.P3
        NeedsSignOff = $signoff.Count; AcceptedRisk = $accepted.Count; ResolvedTotal = $resolved.Count
        New = $stats.New; ResolvedThisRun = $stats.Resolved; Reopened = $stats.Reopened; HostsNeedingReboot = $rebootHosts.Count
    })
    $hist = @(); if (Test-Path -LiteralPath $histPath) { $hist = @(Import-Csv -LiteralPath $histPath) }
    @($hist + $row) | Export-Csv -LiteralPath $histPath -NoTypeInformation -Encoding UTF8 -WarningAction SilentlyContinue
}
$hist = @(); if (Test-Path -LiteralPath $histPath) { $hist = @(Import-Csv -LiteralPath $histPath) }

function Cell { param([string]$s, [int]$Max = 0) $t = ($s -replace '\|', '/' -replace '\s+', ' '); if ($Max -gt 0 -and $t.Length -gt $Max) { $t = $t.Substring(0, $Max) + '...' }; return $t }
$sb = New-Object Text.StringBuilder
[void]$sb.AppendLine('# IIS remediation tracker'); [void]$sb.AppendLine('')
[void]$sb.AppendLine("Updated $now. Edit tracker.csv (Owner, DueDate, Notes, Status) or use ``Update-IisTracker.ps1 -Set``; this page is regenerated.")
[void]$sb.AppendLine('')
[void]$sb.AppendLine("**Open: $($open.Count)**  (P0 $($cnt.P0) / P1 $($cnt.P1) / P2 $($cnt.P2) / P3 $($cnt.P3))  |  Needs sign-off: $($signoff.Count)  |  Accepted risk: $($accepted.Count)  |  Resolved: $($resolved.Count)")
[void]$sb.AppendLine('')
if ($hist.Count) {
    [void]$sb.AppendLine('## Footprint over time'); [void]$sb.AppendLine('')
    [void]$sb.AppendLine('| Run | Source | Hosts | P0 | P1 | P2 | P3 | New | Resolved | Reopened | Sign-off | Hosts needing reboot |')
    [void]$sb.AppendLine('|---|---|---|---|---|---|---|---|---|---|---|---|')
    foreach ($h in @($hist | Select-Object -Last 12)) { [void]$sb.AppendLine("| $($h.Run) | $(Cell $h.Source) | $($h.HostsSwept) | $($h.OpenP0) | $($h.OpenP1) | $($h.OpenP2) | $($h.OpenP3) | $($h.New) | $($h.ResolvedThisRun) | $($h.Reopened) | $($h.NeedsSignOff) | $($h.HostsNeedingReboot) |") }
    [void]$sb.AppendLine('')
}
$windows = @($open | Where-Object { $_.Restart -ne 'None' -and $_.Restart })
if ($windows.Count) {
    [void]$sb.AppendLine('## Maintenance windows needed'); [void]$sb.AppendLine('')
    [void]$sb.AppendLine('| Host | Needs | Actions |'); [void]$sb.AppendLine('|---|---|---|')
    foreach ($g in ($windows | Group-Object Host | Sort-Object Name)) {
        $worst = if (@($g.Group | Where-Object { $_.Restart -eq 'Reboot' }).Count) { 'Reboot' } elseif (@($g.Group | Where-Object { $_.Restart -eq 'IIS restart' }).Count) { 'IIS restart' } else { 'App pool recycle' }
        [void]$sb.AppendLine("| $($g.Name) | $worst | $((@($g.Group | ForEach-Object { $_.ActionId })) -join ', ') |")
    }
    [void]$sb.AppendLine('')
}
foreach ($p in 'P0', 'P1', 'P2', 'P3') {
    $grp = @($open | Where-Object { $_.Priority -eq $p }); if ($grp.Count -eq 0) { continue }
    [void]$sb.AppendLine("## Open $p ($($grp.Count))"); [void]$sb.AppendLine('')
    [void]$sb.AppendLine('| Host | Action | Status | Restart | Owner | Due | First seen | What to do |'); [void]$sb.AppendLine('|---|---|---|---|---|---|---|---|')
    foreach ($i in $grp) { [void]$sb.AppendLine("| $($i.Host) | $(Cell $i.Title) (``$($i.ActionId)``) | $($i.Status) | $($i.Restart) | $(Cell $i.Owner) | $(Cell $i.DueDate) | $($i.FirstSeen) | $(Cell $i.Action 220) |") }
    [void]$sb.AppendLine('')
}
if ($signoff.Count) {
    [void]$sb.AppendLine("## Needs sign-off ($($signoff.Count))"); [void]$sb.AppendLine('')
    [void]$sb.AppendLine('Compromise indicators that the latest sweep no longer sees. That is not the same as dealt with. A person records the outcome and closes each one.'); [void]$sb.AppendLine('')
    [void]$sb.AppendLine('| Host | Action | Last seen | Owner | Notes |'); [void]$sb.AppendLine('|---|---|---|---|---|')
    foreach ($i in $signoff) { [void]$sb.AppendLine("| $($i.Host) | $(Cell $i.Title) (``$($i.ActionId)``) | $($i.LastSeen) | $(Cell $i.Owner) | $(Cell $i.Notes 200) |") }
    [void]$sb.AppendLine('')
}
if ($accepted.Count) {
    [void]$sb.AppendLine("## Accepted risk ($($accepted.Count))"); [void]$sb.AppendLine('')
    [void]$sb.AppendLine('| Host | Action | Owner | Review by | Notes |'); [void]$sb.AppendLine('|---|---|---|---|---|')
    foreach ($i in $accepted) { [void]$sb.AppendLine("| $($i.Host) | $(Cell $i.Title) (``$($i.ActionId)``) | $(Cell $i.Owner) | $(Cell $i.DueDate) | $(Cell $i.Notes 200) |") }
    [void]$sb.AppendLine('')
}
if ($resolved.Count) {
    [void]$sb.AppendLine("## Resolved ($($resolved.Count))"); [void]$sb.AppendLine('')
    [void]$sb.AppendLine('| Host | Action | Resolved on |'); [void]$sb.AppendLine('|---|---|---|')
    foreach ($i in @($resolved | Sort-Object ResolvedOn -Descending | Select-Object -First 40)) { [void]$sb.AppendLine("| $($i.Host) | $(Cell $i.Title) | $($i.ResolvedOn) |") }
    [void]$sb.AppendLine('')
}
try { $sb.ToString() | Set-Content -LiteralPath $mdPath -Encoding UTF8 }
catch { if ($PSCmdlet.ParameterSetName -ne 'Show') { throw }; Write-Warning "Status page not refreshed (no write access): $mdPath" }

if ($PassThru) { return $sorted }
if ($Quiet) { return }
if ($PSCmdlet.ParameterSetName -eq 'Update') {
    Write-Host ("Tracker updated: {0} new, {1} resolved, {2} reopened, {3} moved to sign-off. {4} host(s) in this sweep." -f $stats.New, $stats.Resolved, $stats.Reopened, $stats.SignOff, $stats.Hosts)
    if ($stats.NotRechecked) { Write-Host "$($stats.NotRechecked) open item(s) were not re-checked because that part of the sweep was skipped; they stay open." }
}
Write-Host ("Open {0}  (P0 {1} / P1 {2} / P2 {3} / P3 {4})   needs sign-off {5}   accepted risk {6}   resolved {7}" -f $open.Count, $cnt.P0, $cnt.P1, $cnt.P2, $cnt.P3, $signoff.Count, $accepted.Count, $resolved.Count)
if ($rebootHosts.Count) { Write-Host "Hosts with an open action that needs a reboot: $($rebootHosts -join ', ')" }
if ($PSCmdlet.ParameterSetName -eq 'Show') { $open | Format-Table Priority, Host, ActionId, Status, Restart, Owner, DueDate -AutoSize | Out-String -Width 200 | Write-Host }
Write-Host "Tracker: $csvPath   Status page: $mdPath"
