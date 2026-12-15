#Requires -Version 3.0
<#
.SYNOPSIS
    Guided remediation for one IIS host. Sweeps, shows the prioritized actions with what each
    needs (reboot / IIS restart / nothing), walks you through them one at a time, then sweeps
    again and updates the tracker.

.DESCRIPTION
    Nothing changes unless you ask for it, per step:
      - every step defaults to Skip
      - a scripted fix is previewed first and only applied after you type APPLY
      - it never restarts IIS, recycles a pool or reboots; it tells you what is now pending
      - quitting part-way is fine: what you did so far is recorded and re-checked
    If the sweep finds evidence of compromise it stops before any fix, because fixing over
    evidence destroys it. See RUNBOOK part 4.

    Run it elevated on the IIS host, from the folder holding the toolkit.

.PARAMETER TrackerPath
    Folder of the shared tracker (default .\tracker). Point every host at the same share.

.PARAMETER FindingsPath
    Review mode: walk the actions from an existing findings.csv without sweeping (for example on
    an admin workstation). Scripted fixes are not offered in this mode.

.EXAMPLE
    .\Start-IisRemediation.ps1 -TrackerPath \\fileserver\iis-response\tracker
#>
[CmdletBinding()]
param(
    [string]$TrackerPath,
    [int]$DaysBack = 21,
    [string]$FindingsPath,
    [switch]$ContinueDespiteCompromise,
    # test hooks
    [hashtable]$SweepArgs = @{},
    [hashtable]$ControlArgs = @{},
    [string[]]$Answers
)
Set-StrictMode -Version 2
$ErrorActionPreference = 'Stop'
$here = if ($PSScriptRoot) { $PSScriptRoot } else { (Get-Location).ProviderPath }
if (-not $TrackerPath) { $TrackerPath = Join-Path (Get-Location).ProviderPath 'tracker' }
$script:Queue = New-Object System.Collections.Queue; $script:Scripted = $PSBoundParameters.ContainsKey('Answers')
foreach ($a in @($Answers)) { if ($null -ne $a) { $script:Queue.Enqueue($a) } }

function Ask { param([string]$Prompt, [string]$Default = '')
    if ($script:Scripted) {
        if ($script:Queue.Count -eq 0) { Write-Host "$Prompt [no scripted answer left: Q]"; return 'Q' }
        $v = "$($script:Queue.Dequeue())"; Write-Host "$Prompt $v"; if ($v -eq '') { return $Default }; return $v
    }
    $v = Read-Host $Prompt; if ("$v".Trim() -eq '') { return $Default }; return "$v".Trim()
}
function Line { Write-Host ('-' * 78) }
function Show-Plan { param($Plan)
    $Plan | Format-Table @{ n = '#'; e = { $_.Step } }, Priority, @{ n = 'Needs'; e = { if ($_.Restart -eq 'None') { 'no restart' } else { $_.Restart } } }, Track, Title -AutoSize -Wrap | Out-String -Width 160 | Write-Host
}
function Invoke-Sweep { param([string]$Tag)
    $out = Join-Path (Get-Location).ProviderPath ("sweep-out\{0}-{1}-{2}" -f [Environment]::MachineName, (Get-Date).ToString('yyyyMMdd-HHmmss'), $Tag)
    $p = @{ DaysBack = $DaysBack; PassThru = $true; OutputPath = $out }; foreach ($k in $SweepArgs.Keys) { $p[$k] = $SweepArgs[$k] }
    Write-Host "Sweeping this host (read-only) ..."
    $r = & (Join-Path $here 'Invoke-IisSweep.ps1') @p
    Write-Host "Sweep results: $out"
    return $r
}
function Update-Tracker { param($Findings, [string]$Src)
    try { & (Join-Path $here 'Update-IisTracker.ps1') -Findings $Findings -TrackerPath $TrackerPath -Source $Src -Quiet }
    catch { Write-Host "NOTE: the tracker was not updated ($($_.Exception.Message)). The walkthrough continues; record progress by hand." }
}
function Set-Item2 { param([string]$HostName, [string]$Id, [string]$Status, [string]$Note)
    $p = @{ Set = $true; ComputerName = $HostName; ActionId = $Id; TrackerPath = $TrackerPath; Quiet = $true }
    if ($Status) { $p.Status = $Status }; if ($Note) { $p.Note = $Note }
    try { & (Join-Path $here 'Update-IisTracker.ps1') @p } catch { Write-Host "  (tracker not updated: $($_.Exception.Message))" }
}
function Get-Open { param($Plan) $c = @{}; foreach ($p in 'P0', 'P1', 'P2', 'P3') { $c[$p] = @($Plan | Where-Object { $_.Priority -eq $p }).Count }; return $c }

Line; Write-Host 'IIS guided remediation'; Line
Write-Host 'Every step defaults to Skip. Scripted fixes are previewed first and need the word APPLY.'
Write-Host 'This tool never restarts or reboots anything. Q quits at any prompt; progress is kept.'
Write-Host ''

# ---------------------------------------------------------------- 1. where are we
$review = [bool]$FindingsPath
if ($review) {
    $item = Get-Item -LiteralPath $FindingsPath
    $file = if ($item.PSIsContainer) { Join-Path $item.FullName 'findings.csv' } else { $item.FullName }
    $findings = @(Import-Csv -LiteralPath $file)
    Write-Host "Review mode: using $file. Scripted fixes are not offered."
    Write-Host 'These findings are not merged into the tracker here (they may be old). If they are new, run Update-IisTracker.ps1 -FindingsPath on them first.'
} else {
    $before = Invoke-Sweep 'before'
    $findings = @($before.Findings)
    Write-Host ''; Write-Host "VERDICT: $($before.Verdict)"
}
$plan = @(& (Join-Path $here 'Get-IisActionPlan.ps1') -Findings $findings -PassThru)
$hostNames = @($findings | ForEach-Object { "$($_.Host)" } | Select-Object -Unique)
if ($hostNames.Count -gt 1) { Write-Host "These findings cover $($hostNames.Count) hosts. Guided mode works one host at a time: give it one host's findings.csv."; exit 3 }
$hostName = "$($hostNames[0])"
if (-not $review) { Update-Tracker $findings "guided: start ($hostName)" }
if ($plan.Count -eq 0) { Write-Host 'No actions: nothing above information level. That is not proof of a clean host.'; exit 0 }
$n = 0; foreach ($p in $plan) { $n++; Add-Member -InputObject $p -NotePropertyName Step -NotePropertyValue $n -Force }
$startCount = Get-Open $plan
Write-Host ''; Write-Host "Actions for $hostName, most urgent first:"; Show-Plan $plan

# ---------------------------------------------------------------- 2. compromise gate
$ir = @($plan | Where-Object { $_.Priority -eq 'P0' })
if ($ir.Count) {
    Line; Write-Host "STOP: $($ir.Count) finding(s) point to compromise."
    foreach ($p in $ir) { Write-Host "  - $($p.Title)"; Write-Host "      $($p.Action)" }
    Write-Host ''
    Write-Host 'Do not patch, clean or reconfigure this host yet: that destroys evidence and does not remove'
    Write-Host 'an attacker. Isolate it from the network, preserve evidence, and follow RUNBOOK part 4.'
    Write-Host "The items are in the tracker ($TrackerPath) as P0."
    if (-not $ContinueDespiteCompromise) {
        $go = Ask 'Type CONTINUE to walk the remaining actions anyway (for example after evidence is preserved). Anything else stops here:' ''
        if ($go -cne 'CONTINUE') { Write-Host 'Stopped. Nothing was changed.'; exit 2 }
    }
}

# ---------------------------------------------------------------- 3. walk the actions
$todo = @($plan | Where-Object { $_.Priority -ne 'P0' })
$changed = $false; $pending = @{}; $quit = $false; $did = @()
foreach ($p in $todo) {
    if ($quit) { break }
    Line
    Write-Host ("Step {0} of {1}   [{2}]   {3}" -f $p.Step, $plan.Count, $p.Priority, $p.Title)
    Write-Host ("  Needs   : {0}" -f $(if ($p.Restart -eq 'None') { 'no restart' } else { $p.Restart }))
    Write-Host ("  Why     : {0} finding(s), worst {1}" -f $p.Findings, $p.Severity)
    Write-Host ("  Do      : {0}" -f $p.Action)
    $ev = "$($p.Evidence)"; if ($ev.Length -gt 400) { $ev = $ev.Substring(0, 400) + '...' }
    if ($ev) { Write-Host "  Evidence: $ev" }
    $canScript = ($p.Control -and -not $review)
    while ($true) {
        if ($canScript) { $a = (Ask '  [P]review the scripted fix  [A]pply it  [S]kip  [N]ote  [Q]uit  (default S):' 'S').ToUpperInvariant() }
        else { $a = (Ask '  [D]one by hand  [I]n progress  [S]kip  [N]ote  [Q]uit  (default S):' 'S').ToUpperInvariant() }
        if ($a -eq 'Q') { $quit = $true; break }
        if ($a -eq 'S') { break }
        if ($a -eq 'N') { $t = Ask '  Note text:' ''; if ($t -and $t -ne 'Q') { Set-Item2 $hostName $p.ActionId '' $t; Write-Host '  Note saved.' }; continue }
        if (-not $canScript -and $a -eq 'D') { Set-Item2 $hostName $p.ActionId 'In progress' 'operator reports done; the next sweep confirms'; $did += $p.ActionId; $changed = $true; if ($p.Restart -ne 'None') { $pending[$p.Restart] = $true }; Write-Host '  Recorded. It closes when a sweep no longer finds it.'; break }
        if (-not $canScript -and $a -eq 'I') { Set-Item2 $hostName $p.ActionId 'In progress' 'started'; Write-Host '  Marked in progress.'; break }
        if ($canScript -and ($a -eq 'P' -or $a -eq 'A')) {
            $sw = @{}; foreach ($tok in ("$($p.Control)" -split '\s+')) { if ($tok -match '^-(\w+)$') { $sw[$Matches[1]] = $true } }
            foreach ($k in $ControlArgs.Keys) { if ($k -ne 'Apply') { $sw[$k] = $ControlArgs[$k] } }   # Apply only ever comes from the typed word below
            if ($a -eq 'P') { Write-Host ''; & (Join-Path $here 'Set-IisCompensatingControls.ps1') @sw; Write-Host ''; continue }
            $ok = Ask "  This changes $hostName. Type APPLY to go ahead, anything else cancels:" ''
            if ($ok -cne 'APPLY') { Write-Host '  Cancelled. Nothing changed.'; continue }
            $sw['Apply'] = $true
            Write-Host ''; & (Join-Path $here 'Set-IisCompensatingControls.ps1') @sw; $rc = $LASTEXITCODE; Write-Host ''
            if ($rc -eq 0) { Set-Item2 $hostName $p.ActionId 'In progress' "applied by guided remediation ($($p.Control)); the next sweep confirms"; $did += $p.ActionId; $changed = $true; if ($p.Restart -ne 'None') { $pending[$p.Restart] = $true } }
            else { $changed = $true; Set-Item2 $hostName $p.ActionId 'Blocked' "scripted fix failed (exit $rc); part of it may have been applied"; Write-Host '  The fix did not complete, and part of it may have been applied. Marked Blocked in the tracker; read the output above. The host is swept again at the end.' }
            break
        }
        Write-Host '  Not a choice here.'
    }
}

# ---------------------------------------------------------------- 4. where are we now
Line
if ($quit) { Write-Host 'Stopped early at your request. Steps not reached are unchanged and stay open.' }
if ($review) { Write-Host "Review finished. Tracker: $TrackerPath"; exit 0 }
if (-not $changed) { Write-Host 'No changes were made or reported, so there is nothing to re-check.'; Write-Host "Tracker: $TrackerPath"; exit 0 }
if ($pending.Count) {
    Write-Host 'Still needed before these fixes are effective (this tool does not do it for you):'
    if ($pending.ContainsKey('Reboot')) { Write-Host '  - a full REBOOT of this host' }
    if ($pending.ContainsKey('IIS restart')) { Write-Host '  - an IIS restart (iisreset) in an agreed window' }
    if ($pending.ContainsKey('App pool recycle')) { Write-Host '  - a recycle of the affected application pool(s)' }
}
$after = Invoke-Sweep 'after'
$plan2 = @(& (Join-Path $here 'Get-IisActionPlan.ps1') -Findings @($after.Findings) -PassThru)
Update-Tracker @($after.Findings) "guided: end ($hostName)"
$endCount = Get-Open $plan2
Write-Host ''
Write-Host ("Open actions   before: P0 {0} / P1 {1} / P2 {2} / P3 {3}" -f $startCount.P0, $startCount.P1, $startCount.P2, $startCount.P3)
Write-Host ("               after : P0 {0} / P1 {1} / P2 {2} / P3 {3}" -f $endCount.P0, $endCount.P1, $endCount.P2, $endCount.P3)
$still = @($did | Where-Object { $id = $_; @($plan2 | Where-Object { $_.ActionId -eq $id }).Count -gt 0 })
if ($still.Count) { Write-Host "Still detected after your change (often because a restart is pending, or an application overrides it): $($still -join ', ')" }
$closed = @($did | Where-Object { $still -notcontains $_ })
if ($closed.Count) { Write-Host "Confirmed fixed by the second sweep: $($closed -join ', ')" }
Write-Host 'Now test each application on this host with its owner.'
Write-Host "Tracker: $TrackerPath   (status page: tracker.md)"
exit 0
