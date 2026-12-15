#Requires -Version 3.0
<#
.SYNOPSIS
    Read-only sweep of edge logs (WAF, load balancer, reverse proxy, firewall) for the same
    exploit request shapes Invoke-IisSweep.ps1 looks for in IIS logs.

.DESCRIPTION
    Answers three questions the origin servers cannot answer by themselves:
      1. Which of our sites are being targeted?            -> sweep those origin servers first
      2. Is the edge stopping the requests or passing them? -> do the edge rules work
      3. Did any exploit-shaped request get a success status from an origin?

    Input is log files you exported, in any mix of these formats (detected per line):
      JSON lines   Cloudflare Logpush / Logpull, GraphQL firewall events saved by this script,
                   AWS WAF, Azure Front Door / Application Gateway, F5 Telemetry Streaming
      CEF          NetScaler AppFW, most firewalls and SIEM forwarders
      key=value    F5 Advanced WAF / ASM remote logging, FortiGate, generic syslog
      W3C          IIS ARR, NetScaler Web Logging (NSWL)
      combined     nginx, Apache, HAProxy http log
      anything else is scanned as raw text (patterns still match, fields are best effort)

    Optional direct pull: -CloudflareZoneTag fetches firewall events from the Cloudflare GraphQL
    Analytics API into the output folder and then scans them. The API token is read from the
    environment variable CLOUDFLARE_API_TOKEN (read-only Analytics scope is enough) and is never
    written anywhere, and is sent only to api.cloudflare.com. Other products (F5, NetScaler,
    firewalls, cloud WAFs): their management APIs expose configuration, not request logs, so
    export or forward the logs and point -Path at them; edge-rules/ says how per product.

    Output uses the same findings.csv layout as the host sweep, with Host = "edge:<Source>", so
    Get-IisActionPlan.ps1 and Update-IisTracker.ps1 take it as is.

.PARAMETER BlockedStatus
    For logs with no action field (stock nginx or Apache access logs, IIS ARR, ModSecurity): the
    HTTP status your blocking rule answers with, for example -BlockedStatus 403. A hit with that
    status then counts as blocked. Leave it out if the origin can return the same status itself.

.EXAMPLE
    .\Invoke-EdgeLogSweep.ps1 -Path D:\logs\f5-asm\ -Source f5-dmz
.EXAMPLE
    $env:CLOUDFLARE_API_TOKEN = Read-Host 'token'   # do not paste tokens into scripts or tickets
    .\Invoke-EdgeLogSweep.ps1 -CloudflareZoneTag 0123456789abcdef0123456789abcdef -Hours 72 -Source cloudflare

.NOTES
    Exit codes: 0 nothing above INFO/OK, 1 WARN or GAP, 2 HIGH or CRITICAL, 3 script failure.
    Keep the pattern table in step with Invoke-IisSweep.ps1 (tests/run-tests.sh checks this).
#>
[CmdletBinding()]
param(
    [string[]]$Path,
    [string]$Source = 'edge',
    [string]$CloudflareZoneTag,
    [ValidateRange(1, 720)][int]$Hours = 24,
    [ValidateRange(1, 10000)][int]$CloudflarePageSize = 1000,
    [string]$CloudflareApiUrl = 'https://api.cloudflare.com/client/v4/graphql',
    [string]$OutputPath,
    [string]$BaselinePath,
    [int[]]$BlockedStatus = @(),
    [ValidateRange(100, 200000)][int]$MaxHitRows = 5000,
    [switch]$PassThru,
    [switch]$NoFiles
)
Set-StrictMode -Version 2
$ErrorActionPreference = 'Stop'

$script:HostName = "edge:$Source"
$script:Findings = New-Object System.Collections.ArrayList
$script:Hits = New-Object System.Collections.ArrayList
$script:SevRank = @{ 'INFO' = 0; 'OK' = 0; 'GAP' = 1; 'WARN' = 1; 'HIGH' = 2; 'CRITICAL' = 3 }
function Add-Finding { param([string]$Check, [string]$Severity, [string]$Detail, [string]$Evidence = '')
    [void]$script:Findings.Add((New-Object psobject -Property ([ordered]@{ Host = $script:HostName; Section = 'EDGE'; Check = $Check; Severity = $Severity; Detail = $Detail; Evidence = $Evidence })))
}
function Join-Sample { param($Items, [int]$Max = 15) $a = @($Items); $s = (@($a | Select-Object -First $Max) -join '; '); if ($a.Count -gt $Max) { $s += " ... (+$($a.Count - $Max) more)" }; return $s }

if (-not $OutputPath) { $OutputPath = Join-Path (Get-Location).ProviderPath ("sweep-out\edge-{0}-{1}" -f ($Source -replace '[^A-Za-z0-9_.-]', '_'), (Get-Date).ToString('yyyyMMdd-HHmmss')) }
$OutputPath = $OutputPath -replace '\\', [IO.Path]::DirectorySeparatorChar

$badIps = @()
try {
    if (-not $BaselinePath -and $PSScriptRoot) { $BaselinePath = Join-Path $PSScriptRoot 'baseline.json' }
    if ($BaselinePath -and (Test-Path -LiteralPath $BaselinePath)) { $bl = (Get-Content -LiteralPath $BaselinePath -Raw) | ConvertFrom-Json; if ($bl.PSObject.Properties['knownBadIPs']) { $badIps = @($bl.knownBadIPs) } }
} catch { }

# ---------------------------------------------------------------- optional: pull Cloudflare firewall events
$inputs = @(); if ($Path) { $inputs += $Path }
if ($CloudflareZoneTag) {
    $tok = "$($env:CLOUDFLARE_API_TOKEN)".Trim()
    if (-not $tok) { Write-Host 'Set the environment variable CLOUDFLARE_API_TOKEN (read-only Analytics token) and run again. Nothing was fetched.'; exit 3 }
    if ($CloudflareZoneTag -notmatch '^[0-9a-fA-F]{32}$') { Write-Host 'CloudflareZoneTag should be the 32-character zone ID.'; exit 3 }
    # The token goes only to Cloudflare. A loopback address is accepted so the pull can be tested against a local mock.
    $apiUri = [uri]$CloudflareApiUrl
    $apiOk = (($apiUri.Scheme -eq 'https' -and $apiUri.Host -eq 'api.cloudflare.com') -or ($apiUri.Host -eq '127.0.0.1') -or ($apiUri.Host -eq 'localhost'))
    if (-not $apiOk) { Write-Host 'CloudflareApiUrl must be https://api.cloudflare.com/... The token is not sent anywhere else. Nothing was fetched.'; exit 3 }
    if (-not (Test-Path -LiteralPath $OutputPath)) { [void](New-Item -ItemType Directory -Path $OutputPath -Force) }
    $cursor = (Get-Date).ToUniversalTime().AddHours(-$Hours).ToString('yyyy-MM-ddTHH:mm:ssZ'); $until = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
    # Field names: the first seven are in Cloudflare's published example; the status and rule fields are not, so fall back without them.
    $cfFields = 'datetime action source clientIP clientRequestHTTPHost clientRequestPath clientRequestQuery edgeResponseStatus originResponseStatus ruleId'
    $cfReduced = $false; $cfTruncated = $false; $cfSeen = @{}; $cfLines = New-Object System.Collections.ArrayList; $maxPages = 200
    try { [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12 } catch { }
    for ($pg = 0; $pg -lt $maxPages; $pg++) {
        $q = 'query($zoneTag: string, $filter: FirewallEventsAdaptiveFilter_InputObject){viewer{zones(filter:{zoneTag:$zoneTag}){firewallEventsAdaptive(filter:$filter,limit:' + $CloudflarePageSize + ',orderBy:[datetime_ASC]){' + $cfFields + '}}}}'
        $body = @{ query = $q; variables = @{ zoneTag = $CloudflareZoneTag; filter = @{ datetime_geq = $cursor; datetime_leq = $until } } } | ConvertTo-Json -Depth 6 -Compress
        try { $resp = Invoke-RestMethod -Method Post -Uri $apiUri.AbsoluteUri -Headers @{ Authorization = "Bearer $tok" } -ContentType 'application/json' -Body $body }
        catch { Write-Host "Cloudflare API call failed: $(("$($_.Exception.Message)").Replace($tok, '[token]'))"; exit 3 }
        $errs = $null; if ($resp -and $resp.PSObject.Properties['errors']) { $errs = $resp.errors }
        if ($errs) {
            $emsg = (@($errs | ForEach-Object { "$($_.message)" }) -join '; ')
            if (-not $cfReduced -and $emsg -match '(?i)edgeResponseStatus|originResponseStatus|ruleId|unknown field|cannot query field') {
                $cfReduced = $true; $cfFields = 'datetime action source clientIP clientRequestHTTPHost clientRequestPath clientRequestQuery'; $pg--; continue
            }
            Write-Host "Cloudflare API returned errors: $emsg"; exit 3
        }
        $ev = @(); try { $ev = @($resp.data.viewer.zones[0].firewallEventsAdaptive | Where-Object { $_ }) } catch { }
        $fresh = 0; $lastStamp = ''
        foreach ($e in $ev) {
            $d = $e.datetime; if ($d -is [datetime]) { $d = $d.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ'); $e.datetime = $d }
            $lastStamp = "$d"; $row = $e | ConvertTo-Json -Compress -Depth 4
            if (-not $cfSeen.ContainsKey($row)) { $cfSeen[$row] = 1; [void]$cfLines.Add($row); $fresh++ }
        }
        if ($ev.Count -lt $CloudflarePageSize) { break }
        if ($fresh -eq 0 -or $lastStamp -eq $cursor -or -not $lastStamp) { $cfTruncated = $true; break }   # a full page inside one second: cannot page past it
        $cursor = $lastStamp
        if ($pg -eq $maxPages - 1) { $cfTruncated = $true }
    }
    $cfFile = Join-Path $OutputPath 'cloudflare-firewall-events.jsonl'
    @($cfLines) | Set-Content -LiteralPath $cfFile -Encoding UTF8
    $inputs += $cfFile
    $note = "Fetched $($cfLines.Count) Cloudflare firewall event(s) for the last $Hours hour(s). These are only requests that matched a security rule, not all traffic: use Logpush http_requests for the full picture."
    if ($cfTruncated) { Add-Finding 'Cloudflare pull truncated' 'GAP' "$note The pull stopped before the end of the window, so later events are missing. Use a shorter -Hours and repeat, or Logpush." "stopped at $cursor" }
    else { Add-Finding 'Cloudflare pull' 'INFO' $note }
    if ($cfReduced) { Add-Finding 'Cloudflare pull without response status' 'GAP' 'The API did not accept the status fields, so these events cannot show whether an origin answered. A request that was only logged counts as passed; check the origin logs for what it returned.' }
    if ($cfLines.Count -eq 0) { Add-Finding 'Cloudflare pull returned no events' 'GAP' 'No firewall events in the window. That is expected when no rule matches these request shapes yet: it does not mean no attempts. Deploy the Log rule from edge-rules/cloudflare.md, or use Logpush http_requests.' }
}
if ($inputs.Count -eq 0) { Write-Host 'Give -Path (exported log files or folders) and/or -CloudflareZoneTag. See Get-Help .\Invoke-EdgeLogSweep.ps1 -Full'; exit 3 }

# ---------------------------------------------------------------- field extraction
$names = @{
    Url    = 'originalRequestUriWithArgs', 'properties.originalRequestUriWithArgs', 'ClientRequestURI', 'clientRequestPath', 'ClientRequestPath', 'uri', 'request_uri', 'requestUri', 'url', 'path', 'cs-uri-stem', 'cs-uri', 'request', 'httpRequest.uri', 'properties.requestUri', 'http.request.uri', 'uri_path', 'urlpath', 'request_path', 'http_uri', 'http_url', 'requet', 'requestUri_s', 'transaction.request.uri'
    Query  = 'clientRequestQuery', 'ClientRequestQuery', 'query', 'query_string', 'uri_query', 'cs-uri-query', 'httpRequest.args', 'properties.requestQuery', 'args', 'requestQuery_s'
    Host   = 'properties.originalHost', 'originalHost', 'originalHost_s', 'ClientRequestHost', 'clientRequestHTTPHost', 'host', 'http_host', 'requestHost', 'hostname', 'properties.hostname', 'properties.host', 'cs-host', 'dhost', 'vhost', 'virtual_server_name', 'http_class_name', 'host_s', 'hostname_s', 'transaction.request.headers.Host'
    Ip     = 'ClientIP', 'clientIP', 'client_ip', 'clientIp', 'ip_client', 'src', 'srcip', 'c-ip', 'remote_addr', 'httpRequest.clientIp', 'properties.clientIp', 'properties.clientIP', 'source_ip', 'src_ip', 'sourceAddress', 'client', 'clientIP_s', 'clientIp_s', 'transaction.client_ip'
    Status = 'EdgeResponseStatus', 'edgeResponseStatus', 'status', 'sc-status', 'response_code', 'httpStatus', 'statusCode', 'properties.httpStatus', 'properties.httpStatusCode', 'http_status', 'responseCode', 'httpStatus_d', 'httpStatusCode_d', 'properties.httpStatusCode', 'transaction.response.http_code', 'elb_status_code'
    Origin = 'OriginResponseStatus', 'originResponseStatus', 'upstream_status', 'properties.serverStatus', 'server_status', 'backend_status_code', 'target_status_code', 'origin_status', 'serverStatus_s'
    Action = 'action', 'SecurityAction', 'WAFAction', 'request_status', 'act', 'disposition', 'properties.action', 'ruleAction', 'waf_action', 'enforcement_action', 'utmaction', 'nem_action', 'action_s'
    Time   = 'EdgeStartTimestamp', 'datetime', 'timestamp', 'time', '@timestamp', 'date_time', 'eventtime', 'rt', 'properties.timestamp', 'time_local', 'ts', 'TimeGenerated', 'transaction.time_stamp'
}
function Get-Field { param([hashtable]$Bag, [string]$Kind)
    foreach ($n in $names[$Kind]) { if ($Bag.ContainsKey($n)) { $v = "$($Bag[$n])"; if ($v -and $v -ne '-') { return $v } } }
    return ''
}
function ConvertTo-Bag { param($Obj, [string]$Prefix = '', [hashtable]$Bag)
    foreach ($p in $Obj.PSObject.Properties) {
        $k = "$Prefix$($p.Name)"
        if ($p.Value -is [System.Management.Automation.PSCustomObject]) { if ($Prefix.Split('.').Count -le 5) { ConvertTo-Bag -Obj $p.Value -Prefix "$k." -Bag $Bag } }
        elseif ($p.Value -is [array]) { $Bag[$k] = (@($p.Value | ForEach-Object { "$_" }) -join ',') }
        elseif ($p.Value -is [datetime]) { $Bag[$k] = $p.Value.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ') }   # PowerShell 7 turns ISO strings into dates
        else { $Bag[$k] = $p.Value }
    }
}
$rxKv = New-Object regex('(?<![\w?&/%.;-])([A-Za-z_@][\w.@-]*)=(?:"((?:[^"\\]|\\.)*)"|([^\s"]*))')
$rxCefExt = New-Object regex('(?<!\w)(\w+)=(.*?)(?=\s\w+=|$)')
$rxCefHead = New-Object regex('^[^"|?=]{0,200}CEF:\d+\|')      # CEF only when it follows a plain syslog header, never inside a URL or a key=value line
$rxCombined = New-Object regex('^(\S+) \S+ \S+ \[([^\]]+)\] "(?:[A-Z]+) (\S+)(?: HTTP/[\d.]+)?" (\d{3})')
$rxReqLine = New-Object regex('"(?:GET|POST|HEAD|PUT|DELETE|OPTIONS|PATCH|PROPFIND|TRACE|CONNECT) (\S+)(?: HTTP/[\d.]+)?"')
$rxIp = New-Object regex('\b(?:\d{1,3}\.){3}\d{1,3}\b')

# ---------------------------------------------------------------- patterns (keep in step with Invoke-IisSweep.ps1)
$RxLog = @{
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
$RxPre = New-Object regex('\(|%28|\.\.|%2e%2e|winsxs|%E2%80|[\u2018-\u201D\u2028\u2029]|externalsource|Shared|/:|/o_|/sh\.aspx|~[1-9]', 'IgnoreCase')

$st = @{ TxBlocked = @{}; TxOpen = @{}; Lines = 0; Files = 0; Fmt = @{}; Sev = @{ HIGH = 0; MEDIUM = 0; LOW = 0 }; Disp = @{ blocked = 0; allowed = 0; unknown = 0 }; HighBlocked = 0; HighPassed = 0; HighOrigin2xx = 0
         Hosts = @{}; Ips = @{}; BadIp = @{}; ActionSeen = 0; Cat = @{}; First = ''; Last = ''; Dropped = 0; LowKept = 0 }

function Search-EdgeFile { param([string]$File)
    $fs = [IO.File]::Open($File, 'Open', 'Read', 'ReadWrite')
    try {
        $sr = New-Object IO.StreamReader($fs, [Text.Encoding]::UTF8, $true, 65536)
        $w3c = $null; $lineNo = 0
        while ($null -ne ($line = $sr.ReadLine())) {
            $lineNo++
            if ($line.Length -lt 2) { continue }
            if ($line[0] -eq '#') { if ($line.StartsWith('#Fields:')) { $w3c = $line.Substring(8).Trim().Split(' ') }; continue }
            $st.Lines++
            $bag = @{}; $fmt = 'raw'; $t = $line.TrimStart()
            if ($t[0] -ne '{') { $jx = $t.IndexOf(' {"'); if ($jx -gt 0 -and $jx -lt 200 -and $t[$t.Length - 1] -eq '}' -and $t.IndexOf('"') -gt $jx) { $t = $t.Substring($jx + 1) } }   # syslog header, then a JSON object
            if ($t[0] -eq '{') {
                try { ConvertTo-Bag -Obj ($t | ConvertFrom-Json) -Bag $bag; $fmt = 'json' } catch { $bag = @{} }
            }
            if ($fmt -eq 'raw' -and $w3c) {
                $p = $line.Split(' ')
                if ($p.Length -ge ($w3c.Length - 1)) { $fmt = 'w3c'; for ($i = 0; $i -lt [Math]::Min($p.Length, $w3c.Length); $i++) { $bag[$w3c[$i]] = $p[$i] }
                    if ($bag.ContainsKey('date') -and $bag.ContainsKey('time')) { $bag['timestamp'] = "$($bag['date'])T$($bag['time'])Z" } }
            }
            if ($fmt -eq 'raw') {
                $m = $rxCombined.Match($line)
                if ($m.Success) { $fmt = 'combined'; $bag['remote_addr'] = $m.Groups[1].Value; $bag['time_local'] = $m.Groups[2].Value; $bag['request_uri'] = $m.Groups[3].Value; $bag['status'] = $m.Groups[4].Value }
            }
            if ($fmt -eq 'raw' -and $rxCefHead.IsMatch($line)) {
                $parts = $line.Substring($line.IndexOf('CEF:')).Split('|')
                if ($parts.Length -ge 8) {
                    $fmt = 'cef'; $bag['cef.name'] = $parts[5]; $ext = ($parts[7..($parts.Length - 1)] -join '|')
                    foreach ($m in $rxCefExt.Matches($ext)) { $bag[$m.Groups[1].Value] = $m.Groups[2].Value.Trim() }
                }
            }
            if ($fmt -eq 'raw') {
                $ms = $rxKv.Matches($line)
                if ($ms.Count -ge 3) {
                    # The device's own keys come before the request text. First value wins, and nothing after an unquoted
                    # uri= / url= is read as a key, so text an attacker puts in the URL cannot pose as the action or status.
                    $fmt = 'keyvalue'
                    foreach ($m in $ms) {
                        $kn = $m.Groups[1].Value; if ($bag.ContainsKey($kn)) { continue }
                        if ($m.Groups[2].Success) { $bag[$kn] = $m.Groups[2].Value; continue }
                        if ($kn -eq 'uri' -or $kn -eq 'url') { $bag[$kn] = $line.Substring($m.Groups[3].Index).TrimEnd().TrimEnd('"'); break }
                        $bag[$kn] = $m.Groups[3].Value.TrimEnd(',')
                    }
                }
            }
            $st.Fmt[$fmt] = 1 + [int]$st.Fmt[$fmt]

            $url = Get-Field $bag 'Url'; $q = Get-Field $bag 'Query'
            if ($fmt -eq 'raw' -or -not $url) { $m = $rxReqLine.Match($line); if ($m.Success) { $url = $m.Groups[1].Value } }
            $target = if ($url) { if ($q -and $url.IndexOf('?') -lt 0) { "$url`?$($q.TrimStart('?'))" } else { $url } } else { $line }
            $ip = Get-Field $bag 'Ip'; if (-not $ip -and $fmt -eq 'raw') { $m = $rxIp.Match($line); if ($m.Success) { $ip = $m.Value } }
            if ($ip -and ($badIps -contains $ip)) { $st.BadIp[$ip] = 1 + [int]$st.BadIp[$ip] }
            $action = Get-Field $bag 'Action'
            if (-not $action -and $bag.ContainsKey('nem') -and $bag.ContainsKey('term_state')) { if ("$($bag['nem'])") { $action = $(if ("$($bag['term_state'])" -like 'PR*') { 'blocked' } else { 'log' }) } else { $action = 'none' } }   # HAProxy template in edge-rules/
            if ($action) { $st.ActionSeen++ }

            $stem = ($target -split '\?')[0]
            $long = ($url -and $stem.Length -ge 260)
            $cats = @()
            if ($long -or $RxPre.IsMatch($target)) {
                foreach ($k in @('WinSxS', 'UniQuote', 'VbInject', 'ReadBack', 'TripleDot', 'DotDot', 'XMarker', 'KnownShell', 'ShortName')) { if ($RxLog[$k].IsMatch($target)) { $cats += $k } }
                if ($cats -notcontains 'XMarker' -and $RxLog.Cookieless.IsMatch($target)) { $cats += 'Cookieless' }
                if ($long) { $cats += 'LongPath' }
                if ($fmt -eq 'raw' -and -not $url) { $cats = @($cats | Where-Object { $_ -ne 'ShortName' -and $_ -ne 'Cookieless' }) }   # too noisy without a parsed URL
            }
            # Nothing in the URL we parsed: check the whole line for the strong shapes, in case the query sits in a field this
            # script does not know, or the line was built to mislead the parser. Such a hit never counts as blocked.
            $outside = $false
            if ($cats.Count -eq 0 -and $url -and $RxPre.IsMatch($line)) {
                foreach ($k in @('WinSxS', 'UniQuote', 'VbInject', 'ReadBack', 'TripleDot')) { if ($RxLog[$k].IsMatch($line)) { $cats += $k } }
                if ($cats.Count) { $cats += 'OutsideUrl'; $outside = $true }
            }
            if ($cats.Count -eq 0) { continue }
            $traversal = (($cats -contains 'TripleDot') -or ($cats -contains 'DotDot')); $marker = (($cats -contains 'XMarker') -or ($cats -contains 'Cookieless'))
            $sev = 'LOW'
            if (($cats -contains 'WinSxS') -or ($cats -contains 'UniQuote') -or ($cats -contains 'VbInject') -or ($cats -contains 'ReadBack') -or ($marker -and $traversal) -or ($long -and ($marker -or $traversal))) { $sev = 'HIGH' }
            elseif ($traversal -or ($cats -contains 'XMarker') -or ($cats -contains 'KnownShell')) { $sev = 'MEDIUM' }

            $status = Get-Field $bag 'Status'; $origin = Get-Field $bag 'Origin'; $rhost = Get-Field $bag 'Host'; $when = Get-Field $bag 'Time'
            if (-not $rhost -and $url -match '^https?://([^/:?]+)') { $rhost = $Matches[1] }
            if (-not $rhost -and $bag.ContainsKey('httpRequest.headers') -and "$($bag['httpRequest.headers'])" -match '(?i)name=host; value=([^;}\s,]+)') { $rhost = $Matches[1] }   # AWS WAF
            $disp = 'unknown'
            if ($action) {
                # Order matters: "not blocked" and "challenge solved" went through; then any blocking word wins ("Alert_Deny");
                # what is left is allowed or only recorded.
                if ($action -match '(?i)not.?blocked|solved|bypass') { $disp = 'allowed' }
                elseif ($action -match '(?i)block|deny|denied|drop|reject|reset|challenge|captcha|redirect') { $disp = 'blocked' }
                elseif ($action -match '(?i)allow|pass|permit|accept|legal|^log$|alert|monitor|detect|match|count|anomaly|skip|^none$|simulate|transform|close|timeout') { $disp = 'allowed' }
            }
            elseif ($BlockedStatus.Count -and $status -match '^\d{3}$' -and ($BlockedStatus -contains [int]$status)) { $disp = 'blocked'; $action = "status $status"; $st.ActionSeen++ }
            if ($outside) { $disp = 'unknown' }
            $tx = ''; foreach ($tk in @('properties.transactionId', 'transactionId', 'transactionId_g')) { if ($bag.ContainsKey($tk) -and "$($bag[$tk])") { $tx = "$($bag[$tk])"; break } }
            if ($tx) { if ($disp -eq 'blocked') { $st.TxBlocked[$tx] = 1 } else { if (-not $st.TxOpen.ContainsKey($tx)) { $st.TxOpen[$tx] = New-Object System.Collections.ArrayList }; [void]$st.TxOpen[$tx].Add(@{ Disp = $disp; Host = $rhost; Sev = $sev }) } }
            $st.Sev[$sev]++; $st.Disp[$disp]++
            foreach ($c in $cats) { $st.Cat[$c] = 1 + [int]$st.Cat[$c] }
            if ($when -match '^\d{4}-\d\d-\d\d') { if (-not $st.First -or $when -lt $st.First) { $st.First = $when }; if ($when -gt $st.Last) { $st.Last = $when } }
            if ($sev -ne 'LOW') {
                if ($rhost) { if (-not $st.Hosts.ContainsKey($rhost)) { $st.Hosts[$rhost] = @{ N = 0; High = 0; Passed = 0 } }; $h = $st.Hosts[$rhost]; $h.N++; if ($sev -eq 'HIGH') { $h.High++ }; if ($disp -ne 'blocked') { $h.Passed++ } }
                if ($ip) { if (-not $st.Ips.ContainsKey($ip)) { $st.Ips[$ip] = @{ N = 0; High = 0 } }; $e = $st.Ips[$ip]; $e.N++; if ($sev -eq 'HIGH') { $e.High++ } }
            }
            if ($sev -eq 'HIGH') {
                if ($disp -eq 'blocked') { $st.HighBlocked++ } else { $st.HighPassed++ }
                if ($disp -ne 'blocked' -and (("$origin" -like '2*') -or (-not $origin -and "$status" -like '2*'))) { $st.HighOrigin2xx++ }
            }
            if ($script:Hits.Count -lt $MaxHitRows -and ($sev -ne 'LOW' -or $st.LowKept -lt 200)) {
                if ($sev -eq 'LOW') { $st.LowKept++ }
                $tt = if ($target.Length -gt 600) { $target.Substring(0, 600) + '...[cut]' } else { $target }
                [void]$script:Hits.Add((New-Object psobject -Property ([ordered]@{ Host = $script:HostName; Severity = $sev; Categories = ($cats -join '+'); Disposition = $disp; Action = $action; Time = $when; ClientIp = $ip
                    RequestHost = $rhost; Status = $status; OriginStatus = $origin; Format = $fmt; Transaction = $tx; Url = $tt; File = $File; Line = $lineNo })))
            } else { $st.Dropped++ }
        }
    } finally { $fs.Dispose() }
}

$files = @()
foreach ($p in $inputs) {
    if (-not (Test-Path -LiteralPath $p)) { Add-Finding 'Edge log path missing' 'GAP' 'Path does not exist or is not readable.' $p; continue }
    $it = Get-Item -LiteralPath $p
    if ($it.PSIsContainer) { $files += @(Get-ChildItem -LiteralPath $it.FullName -Recurse -ErrorAction SilentlyContinue | Where-Object { -not $_.PSIsContainer -and $_.Extension -notmatch '^\.(gz|zip|bz2|xz|7z)$' })
        $packed = @(Get-ChildItem -LiteralPath $it.FullName -Recurse -ErrorAction SilentlyContinue | Where-Object { -not $_.PSIsContainer -and $_.Extension -match '^\.(gz|zip|bz2|xz|7z)$' })
        if ($packed.Count) { Add-Finding 'Compressed logs skipped' 'GAP' "$($packed.Count) compressed file(s) were not read. Unpack them and run again." (Join-Sample ($packed | ForEach-Object { $_.Name }) 5) } }
    else { $files += $it }
}
$i = 0
foreach ($f in $files) { $i++; Write-Progress -Activity 'Scanning edge logs' -Status $f.Name -PercentComplete (100 * $i / $files.Count)
    try { Search-EdgeFile -File $f.FullName; $st.Files++ } catch { Add-Finding 'Edge log unreadable' 'GAP' $_.Exception.Message $f.FullName } }
Write-Progress -Activity 'Scanning edge logs' -Completed

# Some WAFs (Azure Application Gateway) write several rows per request: one "Matched" per rule, then the verdict.
# When the same transaction was blocked in the end, its earlier rows are not requests that got through.
foreach ($tx in @($st.TxOpen.Keys)) {
    if (-not $st.TxBlocked.ContainsKey($tx)) { continue }
    foreach ($e in $st.TxOpen[$tx]) {
        $st.Disp[$e.Disp]--; $st.Disp['blocked']++
        if ($e.Sev -eq 'HIGH') { $st.HighPassed--; $st.HighBlocked++ }
        if ($e.Sev -ne 'LOW' -and $e.Host -and $st.Hosts.ContainsKey($e.Host)) { $st.Hosts[$e.Host].Passed-- }
    }
}
foreach ($h in $script:Hits) { if ($h.Transaction -and $h.Disposition -ne 'blocked' -and $st.TxBlocked.ContainsKey($h.Transaction)) { $h.Disposition = 'blocked'; $h.Action = "$($h.Action) (transaction blocked)" } }

# ---------------------------------------------------------------- findings
$fmtTxt = (@($st.Fmt.GetEnumerator() | Sort-Object @{ Expression = 'Value'; Descending = $true }, @{ Expression = 'Key'; Descending = $false } | ForEach-Object { "$($_.Key)=$($_.Value)" }) -join ', ')
$catTxt = (@($st.Cat.GetEnumerator() | Sort-Object @{ Expression = 'Value'; Descending = $true }, @{ Expression = 'Key'; Descending = $false } | ForEach-Object { "$($_.Key)=$($_.Value)" }) -join ', ')
$ipTxt = Join-Sample (@($st.Ips.GetEnumerator() | Sort-Object { $_.Value.High }, { $_.Value.N } -Descending | ForEach-Object { "$($_.Key) x$($_.Value.N) (high $($_.Value.High))" })) 12
if ($st.Lines -eq 0) { Add-Finding 'Edge logs' 'GAP' 'No log lines were read. Check the path and that the export is not empty.' ($inputs -join '; ') }
else {
    if ($st.HighOrigin2xx) { Add-Finding 'Exploit-shaped requests reached the origin and got 2xx' 'CRITICAL' "$($st.HighOrigin2xx) high-confidence exploit request(s) were not blocked and were answered with a success status. Find the origin server for each host name below and sweep it now. Rows in edge-hits.csv." "$catTxt | $ipTxt" }
    if ($st.HighPassed) { Add-Finding 'Exploit-shaped requests passed the edge' 'HIGH' "$($st.HighPassed) high-confidence exploit request(s) were allowed, only logged, or carry no action. The edge is not stopping this request shape: deploy the rules in edge-rules/ for your product." "$catTxt | $ipTxt" }
    if ($st.HighBlocked) { Add-Finding 'Exploit-shaped requests blocked at the edge' $(if ($st.HighPassed) { 'INFO' } else { 'OK' }) "$($st.HighBlocked) high-confidence exploit request(s) were blocked or challenged. Blocking rules miss variants; this does not replace patching the origin." $catTxt }
    $targets = @($st.Hosts.GetEnumerator() | Sort-Object { $_.Value.High }, { $_.Value.N } -Descending | ForEach-Object { "$($_.Key) x$($_.Value.N) (high $($_.Value.High), not blocked $($_.Value.Passed))" })
    if ($targets.Count) { Add-Finding 'Targeted origin hosts' $(if ($st.Sev.HIGH) { 'WARN' } else { 'INFO' }) "$($targets.Count) site(s) received exploit-shaped or probing requests. Map each to its origin server(s) and run the host sweep there first." (Join-Sample $targets 25) }
    if ($st.Sev.MEDIUM) { Add-Finding 'Probing requests at the edge' 'INFO' "$($st.Sev.MEDIUM) request(s) with traversal or (X( markers. Usually scanning." $ipTxt }
    if ($st.Sev.HIGH -eq 0 -and $st.Sev.MEDIUM -eq 0) { Add-Finding 'Exploit-shaped requests at the edge' 'OK' 'None found in these logs.' "low-signal rows: $($st.Sev.LOW)" }
    if ($st.BadIp.Count) { Add-Finding 'Requests from a published attacker address' 'HIGH' 'Client address appears in baseline.json knownBadIPs.' (Join-Sample ($st.BadIp.GetEnumerator() | ForEach-Object { "$($_.Key) x$($_.Value)" }) 12) }
    if ($st.ActionSeen -eq 0) { Add-Finding 'Edge logs carry no action field' 'GAP' 'None of the lines says whether the request was allowed or blocked, so every hit is counted as passed. Export the security / WAF event log, or add the action to the log format.' $fmtTxt }
    $rawShare = if ($st.Lines) { [int](100 * [int]$st.Fmt['raw'] / $st.Lines) } else { 0 }
    if ($rawShare -ge 50) { Add-Finding 'Edge log format not recognised' 'GAP' "$rawShare% of lines matched no known format and were scanned as raw text: patterns still match, but client, host, status and action may be missing. See edge-rules/ for export formats this script reads." $fmtTxt }
    Add-Finding 'Edge log coverage' 'INFO' "$($st.Files) file(s), $($st.Lines) line(s). Formats: $fmtTxt. Hits span $($st.First) to $($st.Last)." "dispositions among hits: blocked=$($st.Disp.blocked) allowed=$($st.Disp.allowed) unknown=$($st.Disp.unknown); rows not written (cap $MaxHitRows): $($st.Dropped)"
}
# edgeblock: only a run that saw exploit-shaped requests and saw all of them blocked may close "requests are getting through"
Add-Finding 'Sweep coverage' 'INFO' 'Edge log sweep.' "edge=$([int]($st.Lines -gt 0));edgeblock=$([int]($st.HighBlocked -gt 0 -and $st.HighPassed -eq 0))"

# ---------------------------------------------------------------- output
$max = 0; foreach ($f in $script:Findings) { $r = $script:SevRank[$f.Severity]; if ($r -gt $max) { $max = $r } }
$exit = if ($max -ge 2) { 2 } elseif ($max -eq 1) { 1 } else { 0 }
$order = @{ 'CRITICAL' = 0; 'HIGH' = 1; 'WARN' = 2; 'GAP' = 3; 'OK' = 4; 'INFO' = 5 }
$sorted = @($script:Findings | Sort-Object { $order[$_.Severity] }, Check)
$sb = New-Object Text.StringBuilder
[void]$sb.AppendLine("Edge log sweep  source=$Source  run=$((Get-Date).ToString('s'))")
foreach ($f in $sorted) { [void]$sb.AppendLine(("[{0,-8}] {1}" -f $f.Severity, $f.Check)); [void]$sb.AppendLine("           $($f.Detail)"); if ($f.Evidence) { [void]$sb.AppendLine("           > $($f.Evidence)") } }
$summary = $sb.ToString()
$written = $false
if (-not $NoFiles) { try {
    if (-not (Test-Path -LiteralPath $OutputPath)) { [void](New-Item -ItemType Directory -Path $OutputPath -Force) }
    $summary | Set-Content -LiteralPath (Join-Path $OutputPath 'summary.txt') -Encoding UTF8
    $sorted | Export-Csv -LiteralPath (Join-Path $OutputPath 'findings.csv') -NoTypeInformation -Encoding UTF8 -WarningAction SilentlyContinue
    if ($script:Hits.Count) { $script:Hits | Export-Csv -LiteralPath (Join-Path $OutputPath 'edge-hits.csv') -NoTypeInformation -Encoding UTF8 -WarningAction SilentlyContinue }
    $written = $true
} catch { Write-Warning "Could not write results to ${OutputPath}: $($_.Exception.Message)" } }
if ($PassThru) { New-Object psobject -Property ([ordered]@{ Host = $script:HostName; ExitCode = $exit; Summary = $summary; Findings = $sorted; Hits = @($script:Hits) }) }
else { Write-Host $summary; if ($written) { Write-Host "Results written to $OutputPath" }; exit $exit }
