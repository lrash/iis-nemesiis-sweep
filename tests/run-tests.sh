#!/usr/bin/env bash
# Offline smoke test on fake evidence in tests/fx. Needs pwsh. Output goes to tests/out (ignored).
set -u; cd "$(dirname "$0")/.."; F=tests/fx; O=tests/out; rm -rf "$O"; mkdir -p "$O"; fail=0
run() { local want=$1 name=$2; shift 2; pwsh -NoProfile -File Invoke-IisSweep.ps1 "$@" -OutputPath "$O/$name" > "$O/$name.txt" 2>&1; local got=$?
  if [ "$got" = "$want" ]; then echo "PASS $name (exit $got)"; else echo "FAIL $name (exit $got, wanted $want)"; fail=1; fi; }
touch -d '2025-01-01' $F/root-clean/* $F/root-bad/default.aspx
run 2 bad   -ApplicationHostConfig $F/applicationHost.config -LogPath $F/logs -WebRoot $F/root-bad -TempAspNetPath $F/tmpasp
run 0 clean -LogPath $F/logs-clean -WebRoot $F/root-clean -TempAspNetPath $F/tmpasp-clean
grep -q 'CRITICAL=3 HIGH=4' "$O/bad.txt" && echo "PASS bad counts" || { echo "FAIL bad counts"; fail=1; }
pwsh -NoProfile -File Set-IisCompensatingControls.ps1 -RequestFiltering -ApplicationHostConfig $F/applicationHost.config > "$O/harden.txt" 2>&1
[ $? = 1 ] && grep -q '6 change(s) pending' "$O/harden.txt" && echo "PASS hardening preview" || { echo "FAIL hardening preview"; fail=1; }
exit $fail
