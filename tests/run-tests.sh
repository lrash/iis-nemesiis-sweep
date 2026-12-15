#!/usr/bin/env bash
# Offline smoke test on fake evidence in tests/fx. Needs pwsh. Output goes to tests/out (ignored).
set -u; cd "$(dirname "$0")/.."; R=$PWD; F=$R/tests/fx; O=$R/tests/out; rm -rf "$O"; mkdir -p "$O"; fail=0
ok()  { echo "PASS $1"; }
bad() { echo "FAIL $1"; fail=1; }
check() { if eval "$2"; then ok "$1"; else bad "$1"; fi; }
sweep() { local name=$1; shift; pwsh -NoProfile -File Invoke-IisSweep.ps1 "$@" -OutputPath "$O/$name" > "$O/$name.txt" 2>&1; echo $?; }
touch -d '2025-01-01' "$F"/root-clean/* "$F"/root-bad/default.aspx
BAD=(-ApplicationHostConfig "$F/applicationHost.config" -LogPath "$F/logs" -WebRoot "$F/root-bad" -TempAspNetPath "$F/tmpasp")
CLEAN=(-ApplicationHostConfig "$F/applicationHost.config" -LogPath "$F/logs-clean" -WebRoot "$F/root-clean" -TempAspNetPath "$F/tmpasp-clean")

echo "== host sweep"
check "bad evidence exits 2"            '[ "$(sweep bad "${BAD[@]}")" = 2 ]'
check "bad counts CRITICAL=3 HIGH=4"    'grep -q "CRITICAL=3 HIGH=4" "$O/bad.txt"'
check "look-alike module and path flagged" 'grep -q "Spoof -> Microsoft.Web.Helper, EvilAsm" "$O/bad.txt" && grep -q "Lookalike" "$O/bad.txt" && ! grep -q "Wcf ->" "$O/bad.txt" && ! grep -q "ASP.Net_4.0_64bit" "$O/bad.txt"'
check "managed module + ISAPI flagged"  'grep -q "Managed modules outside Microsoft" "$O/bad.txt" && grep -q "ISAPI filters and extensions" "$O/bad.txt" && grep -q "OldRewrite" "$O/bad.txt" && ! grep -q "UrlRoutingModule" "$O/bad.txt"'
check "coverage row written"            'grep -q "config=1;files=1;logs=1" "$O/bad/findings.csv"'
sweep skipfiles "${BAD[@]}" -SkipFiles >/dev/null
check "skipped parts are not marked as run" 'grep -q "config=0;files=0;logs=1" "$O/skipfiles/findings.csv"'
check "clean evidence exits 0"          '[ "$(sweep clean -LogPath "$F/logs-clean" -WebRoot "$F/root-clean" -TempAspNetPath "$F/tmpasp-clean")" = 0 ]'
check "no personal or secret values"    '! grep -rqiE "AAAABBBBCCCC|FFFF0000" "$O/bad"'

echo "== compensating controls"
cp "$F/applicationHost.config" "$O/ah-before.config"
pwsh -NoProfile -File Set-IisCompensatingControls.ps1 -RequestFiltering -ApplicationHostConfig "$F/applicationHost.config" > "$O/harden.txt" 2>&1
check "preview lists 6 pending, exit 1" '[ $? = 1 ] && grep -q "6 change(s) pending" "$O/harden.txt"'
check "preview changed nothing"         'cmp -s "$F/applicationHost.config" "$O/ah-before.config"'

echo "== action plan"
pwsh -NoProfile -File Get-IisActionPlan.ps1 -FindingsPath "$O/bad" -OutputPath "$O/plan" > "$O/plan.txt" 2>&1
check "plan written"                    '[ -s "$O/plan/action-plan.md" ] && [ -s "$O/plan/action-plan.csv" ]'
check "P0 first, restart column"        'sed -n 2p "$O/plan/action-plan.csv" | grep -q "^\"P0\"" && grep -q "IIS restart" "$O/plan/action-plan.csv" && grep -q "## Restart planning" "$O/plan/action-plan.md"'
check "scripted fix offered"            'grep -q "Set-IisCompensatingControls.ps1 -RequestFiltering" "$O/plan/action-plan.csv"'

pwsh -NoProfile -Command "& ./Get-IisActionPlan.ps1 -FindingsPath '$F/edge-tricky/gap-findings.csv' -PassThru | % { \$_.Priority + ' ' + \$_.ActionId }" > "$O/gap-plan.txt" 2>&1
check "unreadable log is a gap, not an incident" 'grep -q "P2 VIS-EVENTS" "$O/gap-plan.txt" && ! grep -qE "IR-DEFENDER|TRI-ACCOUNTS|P0" "$O/gap-plan.txt"'

echo "== tracker lifecycle"
T="$O/trk"; H=$(pwsh -NoProfile -Command '[Environment]::MachineName')
trk() { pwsh -NoProfile -File Update-IisTracker.ps1 "$@" -TrackerPath "$T" > "$O/trk-last.txt" 2>&1; }
st()  { pwsh -NoProfile -Command "(Import-Csv '$T/tracker.csv' | ? ActionId -eq '$1').Status"; }
trk -FindingsPath "$O/bad" -Source run1
check "run1: items open"                '[ "$(st IR-WEBSHELL)" = Open ] && [ "$(st COMP-REQFILTER)" = Open ]'
trk -Set -ComputerName "$H" -ActionId COMP-REQFILTER -Owner Sam -DueDate 2026-12-17 -Status "In progress" -Note booked
trk -Set -ComputerName "$H" -ActionId HARD-LOCALSYSTEM -Status "Accepted risk" -Note "vendor app"
trk -Set -ComputerName nobody -ActionId NOPE -Status Open; check "unknown item refused" 'grep -q "No tracker item" "$O/trk-last.txt"'
sed 's#<add sequence="winsxs" />#<add sequence="winsxs" /><add sequence=".../" />#' "$F/applicationHost.config" > "$O/ah-fixed.config"
sweep fixed -ApplicationHostConfig "$O/ah-fixed.config" -LogPath "$F/logs-clean" -WebRoot "$F/root-clean" -TempAspNetPath "$F/tmpasp-clean" >/dev/null
trk -FindingsPath "$O/fixed" -Source run2
check "run2: fix closes itself"         '[ "$(st COMP-REQFILTER)" = Resolved ]'
check "run2: evidence needs sign-off"   '[ "$(st IR-WEBSHELL)" = "Needs sign-off" ] && [ "$(st IR-EXPLOIT-2XX)" = "Needs sign-off" ]'
check "run2: accepted risk untouched"   '[ "$(st HARD-LOCALSYSTEM)" = "Accepted risk" ]'
check "run2: owner kept"                'grep -q "Sam" "$T/tracker.csv"'
sweep again -ApplicationHostConfig "$F/applicationHost.config" -WebRoot "$F/root-bad" -TempAspNetPath "$F/tmpasp" -SkipLogs >/dev/null
trk -FindingsPath "$O/again" -Source run3
check "run3: came back = Reopened"      '[ "$(st COMP-REQFILTER)" = Reopened ] && [ "$(st IR-WEBSHELL)" = Reopened ]'
check "run3: skipped logs change nothing" '[ "$(st IR-EXPLOIT-2XX)" = "Needs sign-off" ]'
check "history has 3 runs, page built"  '[ "$(wc -l < "$T/tracker-history.csv")" = 4 ] && grep -q "Footprint over time" "$T/tracker.md" && grep -q "Needs sign-off" "$T/tracker.md"'

echo "== tracker: hand edits and closures"
T2="$O/trk2"; trk2() { pwsh -NoProfile -File Update-IisTracker.ps1 "$@" -TrackerPath "$T2" > "$O/trk2-last.txt" 2>&1; }
st2() { pwsh -NoProfile -Command "(Import-Csv '$T2/tracker.csv' | ? ActionId -eq '$1').Status"; }
trk2 -FindingsPath "$O/bad" -Source a
trk2 -Set -ComputerName "$H" -ActionId IR-WEBSHELL -Status Resolved -Note "rebuilt"
trk2 -Set -ComputerName "$H" -ActionId COMP-REQFILTER -Status Resolved -Note "claimed"
trk2 -FindingsPath "$O/bad" -Source b
check "closed evidence stays closed while unchanged" '[ "$(st2 IR-WEBSHELL)" = Resolved ]'
check "a fix closed by hand reopens if still found" '[ "$(st2 COMP-REQFILTER)" = Reopened ]'
python3 - "$T2/tracker.csv" <<'PY'
import csv,sys
p=sys.argv[1]; rows=list(csv.DictReader(open(p,encoding='utf-8-sig')))
for r in rows:
    r['Ticket']='CHG-'+r['ActionId']
    if r['ActionId']=='TRI-MODULES': r['Status']='WIP '
w=csv.DictWriter(open(p,'w',encoding='utf-8',newline=''),fieldnames=list(rows[0].keys()),delimiter=';'); w.writeheader(); w.writerows(rows)
PY
cp "$T2/tracker.csv" "$O/trk2-before-show.csv"
trk2
check "looking at the tracker never rewrites it" 'cmp -s "$T2/tracker.csv" "$O/trk2-before-show.csv" && grep -q "^Open " "$O/trk2-last.txt"'
trk2 -Set -ComputerName "$H" -ActionId TRI-MODULES -Note "checked with vendor"
check "spreadsheet edits survive a save"  'grep -q "CHG-IR-WEBSHELL" "$T2/tracker.csv" && [ "$(st2 TRI-MODULES)" = Open ] && grep -q "is not one the tracker knows" "$T2/tracker.csv" && [ "$(st2 IR-WEBSHELL)" = Resolved ]'
printf 'Nonsense;Columns\n1;2\n' > "$O/trk3.csv"; mkdir -p "$O/trk3"; cp "$O/trk3.csv" "$O/trk3/tracker.csv"
pwsh -NoProfile -File Update-IisTracker.ps1 -FindingsPath "$O/bad" -TrackerPath "$O/trk3" > "$O/trk3.txt" 2>&1
check "unreadable tracker is refused, not overwritten" '[ $? != 0 ] && cmp -s "$O/trk3.csv" "$O/trk3/tracker.csv"'

echo "== edge log sweep"
pwsh -NoProfile -File Invoke-EdgeLogSweep.ps1 -Path "$F/edge" -Source test -OutputPath "$O/edge" > "$O/edge.txt" 2>&1
check "edge bad exits 2"                '[ $? = 2 ]'
check "five formats parsed"             'grep -q "json=6, keyvalue=4, combined=2, cef=1, raw=1" "$O/edge.txt"'
check "unquoted uri kept whole"         'grep -q "b, c/winsxs/x.aspx" "$O/edge/edge-hits.csv" && grep -q "app1.example.test" "$O/edge.txt"'
hit() { pwsh -NoProfile -Command "(Import-Csv '$O/edge/edge-hits.csv' | ? ClientIp -eq '$1').$2"; }
check "URL text cannot pose as the action" '[ "$(hit 203.0.113.78 Disposition)" = allowed ] && [ -z "$(hit 10.0.0.1 Severity)" ]'
check "AWS host from headers, HAProxy action derived" '[ "$(hit 203.0.113.77 RequestHost)" = aws.example.test ] && [ "$(hit 203.0.113.76 Disposition)" = blocked ]'
pwsh -NoProfile -File Invoke-EdgeLogSweep.ps1 -Path "$F/edge/nginx-access.log" -BlockedStatus 404 -OutputPath "$O/edge-status" > /dev/null 2>&1
check "status-as-blocked is opt-in"     '[ "$(hit 203.0.113.74 Disposition)" = unknown ] && grep -q "status 404" "$O/edge-status/edge-hits.csv"'
check "hit time range reported"         'grep -q "Hits span 2026-12-09" "$O/edge.txt"'
check "passed vs blocked separated"     'grep -q "^\[CRITICAL\] Exploit-shaped requests reached the origin" "$O/edge.txt" && grep -q "4 high-confidence exploit request(s) were blocked" "$O/edge.txt"'
check "targets named incl. CEF host"    'grep -q "shop.example.test" "$O/edge.txt" && grep -q "rdweb.example.test" "$O/edge.txt"'
pwsh -NoProfile -File Invoke-EdgeLogSweep.ps1 -Path "$F/edge-clean" -Source clean -OutputPath "$O/edge-clean" > /dev/null 2>&1
check "edge clean exits 0"              '[ $? = 0 ]'
pwsh -NoProfile -File Invoke-EdgeLogSweep.ps1 -Path "$F/edge-tricky" -Source tricky -OutputPath "$O/edge-tricky" > "$O/edge-tricky.txt" 2>&1
tk() { pwsh -NoProfile -Command "((Import-Csv '$O/edge-tricky/edge-hits.csv' | ? ClientIp -eq '$1').$2 | select -Unique) -join ','"; }
check "CEF text inside a URL cannot hide a hit" '[ "$(tk 203.0.113.90 Disposition)" = unknown ] && [ "$(tk 203.0.113.95 Disposition)" = unknown ] && grep -q "reached the origin and got 2xx" "$O/edge-tricky.txt"'
check "multi-row WAF verdicts are joined"  '[ "$(tk 203.0.113.91 Disposition)" = blocked ] && [ "$(tk 203.0.113.92 Disposition)" = allowed ]'
check "Alert_Deny reads as blocked"        '[ "$(tk 203.0.113.93 Disposition)" = blocked ]'
check "shape outside the parsed URL is still caught" '[ "$(tk 203.0.113.94 Disposition)" = unknown ] && tk 203.0.113.94 Categories | grep -q OutsideUrl'
python3 -c "print('Dec  9 03:30:00 host CEF:0|V|P|1|x|y|5|src=203.0.113.96 request=/a' + ' '*200000 + 'act=blocked')" > "$O/cef-long.log"
SECONDS=0; pwsh -NoProfile -File Invoke-EdgeLogSweep.ps1 -Path "$O/cef-long.log" -OutputPath "$O/cef-long" > /dev/null 2>&1
check "long hostile line parses quickly"   '[ $SECONDS -lt 20 ]'
( unset CLOUDFLARE_API_TOKEN; pwsh -NoProfile -File Invoke-EdgeLogSweep.ps1 -CloudflareZoneTag 0123456789abcdef0123456789abcdef > "$O/cf.txt" 2>&1; [ $? = 3 ] && grep -q "Nothing was fetched" "$O/cf.txt" ); check "no token = no network call" '[ $? = 0 ]'
python3 tests/tools/mock-cloudflare.py "$O/cf-port" "$O/cf-requests.log" & MOCK=$!
for i in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15; do [ -s "$O/cf-port" ] && break; python3 -c 'import time; time.sleep(0.2)'; done
CLOUDFLARE_API_TOKEN=test-token-not-real-12345 pwsh -NoProfile -File Invoke-EdgeLogSweep.ps1 -CloudflareZoneTag 0123456789abcdef0123456789abcdef -Hours 720 -CloudflarePageSize 2 -CloudflareApiUrl "http://127.0.0.1:$(cat "$O/cf-port")/client/v4/graphql" -Source cf -OutputPath "$O/cf" > "$O/cf-pull.txt" 2>&1; rc=$?
kill $MOCK 2>/dev/null
check "API pull (local stand-in): pages, falls back" '[ $rc = 2 ] && [ "$(wc -l < "$O/cf/cloudflare-firewall-events.jsonl")" = 5 ] && grep -q "Cloudflare pull without response status" "$O/cf-pull.txt" && [ "$(wc -l < "$O/cf-requests.log")" -ge 4 ]'
check "token sent as header, never written" 'grep -q "Bearer test-token-not-real-12345" "$O/cf-requests.log" && ! grep -rq "test-token-not-real" "$O/cf" "$O/cf-pull.txt"'
CLOUDFLARE_API_TOKEN=x pwsh -NoProfile -File Invoke-EdgeLogSweep.ps1 -CloudflareZoneTag 0123456789abcdef0123456789abcdef -CloudflareApiUrl "https://other.example.test/graphql" -OutputPath "$O/cf-other" > "$O/cf-other.txt" 2>&1; rco=$?
python3 tests/tools/mock-cloudflare.py "$O/cf-port2" "$O/cf-requests2.log" & MOCK=$!
for i in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15; do [ -s "$O/cf-port2" ] && break; python3 -c 'import time; time.sleep(0.2)'; done
CLOUDFLARE_API_TOKEN=$'test-token-not-real-12345\n' pwsh -NoProfile -File Invoke-EdgeLogSweep.ps1 -CloudflareZoneTag 0123456789abcdef0123456789abcdef -Hours 720 -CloudflareApiUrl "http://127.0.0.1:$(cat "$O/cf-port2")/client/v4/graphql" -Source cf2 -OutputPath "$O/cf2" > "$O/cf-pull2.txt" 2>&1; rc=$?
kill $MOCK 2>/dev/null
check "token with a stray newline works, stays unprinted" '[ $rc = 2 ] && ! grep -rq "test-token-not-real" "$O/cf2" "$O/cf-pull2.txt"'
check "token refused for any other host" '[ $rco = 3 ] && grep -q "Nothing was fetched" "$O/cf-other.txt"'
trk -FindingsPath "$O/edge" -Source edge
check "edge findings reach the tracker" '[ "$(st EDGE-PASSED)" = Open ] && [ "$(st EDGE-ORIGIN-2XX)" = Open ]'
pwsh -NoProfile -File Invoke-EdgeLogSweep.ps1 -Path "$F/edge-clean" -Source test -OutputPath "$O/edge-unrelated" > /dev/null 2>&1
trk -FindingsPath "$O/edge-unrelated" -Source edge-unrelated
check "an unrelated log does not close edge items" '[ "$(st EDGE-PASSED)" = Open ]'
a=$(sed -n '/^\$script:RxLog = @{/,/^}/p' Invoke-IisSweep.ps1 | sed 's/\$script:/$/' | tr -d ' '); b=$(sed -n '/^\$RxLog = @{/,/^}/p' Invoke-EdgeLogSweep.ps1 | tr -d ' ')
check "pattern tables in step"          '[ -n "$a" ] && [ "$a" = "$b" ]'

echo "== guided remediation (scripted operator)"
cd "$O"
pwsh -NoProfile -Command "& '$R/Start-IisRemediation.ps1' -TrackerPath '$O/g1' -SweepArgs @{ApplicationHostConfig='$F/applicationHost.config';LogPath='$F/logs';WebRoot='$F/root-bad';TempAspNetPath='$F/tmpasp'} -Answers @(''); exit \$LASTEXITCODE" > "$O/g1.txt" 2>&1
check "compromise stops the walkthrough" '[ $? = 2 ] && grep -q "Stopped. Nothing was changed." "$O/g1.txt"'
cp "$F/applicationHost.config" "$O/ah-g2.config"
pwsh -NoProfile -Command "& '$R/Start-IisRemediation.ps1' -TrackerPath '$O/g2' -SweepArgs @{ApplicationHostConfig='$O/ah-g2.config';LogPath='$F/logs-clean';WebRoot='$F/root-clean';TempAspNetPath='$F/tmpasp-clean'} -ControlArgs @{ApplicationHostConfig='$O/ah-g2.config'} -Answers @('D','P','A','no','S','N','ask vendor','Q'); exit \$LASTEXITCODE" > "$O/g2.txt" 2>&1
check "walkthrough ends cleanly"        '[ $? = 0 ] && grep -q "Stopped early at your request" "$O/g2.txt"'
check "preview shown, cancel honoured"  'grep -q "change(s) pending. Nothing was changed" "$O/g2.txt" && grep -q "Cancelled. Nothing changed." "$O/g2.txt" && cmp -s "$F/applicationHost.config" "$O/ah-g2.config"'
check "note and status recorded"        'grep -q "ask vendor" "$O/g2/tracker.csv" && grep -q "operator reports done" "$O/g2/tracker.csv"'
pwsh -NoProfile -Command "& '$R/Start-IisRemediation.ps1' -TrackerPath '$O/g3' -SweepArgs @{ApplicationHostConfig='$O/ah-g2.config';LogPath='$F/logs-clean';WebRoot='$F/root-clean';TempAspNetPath='$F/tmpasp-clean'} -Answers @(); exit \$LASTEXITCODE" > "$O/g3.txt" 2>&1
cp "$F/applicationHost.config" "$O/ah-g4.config"; : > "$O/notadir"
pwsh -NoProfile -Command "& '$R/Start-IisRemediation.ps1' -TrackerPath '$O/notadir/x' -SweepArgs @{ApplicationHostConfig='$O/ah-g4.config';LogPath='$F/logs-clean';WebRoot='$F/root-clean';TempAspNetPath='$F/tmpasp-clean'} -ControlArgs @{ApplicationHostConfig='$O/ah-g4.config';Apply=\$true} -Answers @('S','P','Q'); exit \$LASTEXITCODE" > "$O/g4.txt" 2>&1
check "preview never applies, tracker failure is survivable" 'grep -q "tracker was not updated" "$O/g4.txt" && grep -q "Actions for" "$O/g4.txt" && grep -q "^\[PREVIEW\]" "$O/g4.txt" && ! grep -q "^\[APPLY" "$O/g4.txt" && cmp -s "$F/applicationHost.config" "$O/ah-g4.config"'
check "no answers = nothing changed"    '[ $? = 0 ] && grep -q "No changes were made or reported" "$O/g3.txt"'
cd "$R"

echo "== hygiene"
check "scripts are pure ASCII"          '! grep -qP "[^\x00-\x7F]" *.ps1 actions.json baseline.json'
check "all scripts parse"               'pwsh -NoProfile -Command "\$n=0; Get-ChildItem *.ps1 | % { \$e=\$null; [void][System.Management.Automation.Language.Parser]::ParseFile(\$_.FullName,[ref]\$null,[ref]\$e); \$n+=\$e.Count }; exit \$n"'
[ $fail = 0 ] && echo "ALL PASS" || echo "SOME FAILED"
exit $fail
