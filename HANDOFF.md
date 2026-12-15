# HANDOFF (2026-12-15)

## Goal
Give a team a way to sweep an IIS estate for the December 2026 CVEs (patch state, mitigation
state, signs of compromise) and a runbook for hardening both patchable servers and ones that
cannot be patched.

## Status
- v0.1 written 2026-12-15: sweep, fleet wrapper, compensating-controls script, baseline, runbook.
- Tested here only on fake evidence with pwsh 7 on Linux (`tests/run-tests.sh`, 4 checks pass):
  log scanning, web-root and compile-cache scanning, applicationHost/web.config parsing,
  odd inputs (missing paths, malformed web.config, headerless log), `-PassThru`, the
  scriptblock call path the fleet wrapper uses, hardening preview, urlLinePragmas apply + re-apply.
- An independent code review of the Windows-only paths found 12 issues (worst: an empty CommandLine
  field aborting the w3wp child-process check and reporting a false OK; 32-bit pools not matched).
  All 12 fixed the same day, but the fixes are also unrun on Windows.
- NOT tested: anything on Windows. Registry, patch detection, event log queries, auditpol,
  appcmd request-filtering changes, HTTP/2 registry change, WinRM fan-out, Windows PowerShell 3.0-5.1.
- Published 2026-12-15 as public repo lrash/iis-nemesiis-sweep (MIT), with the Gemini PDF left out and a README stating it is untested on Windows.

## Open questions
1. (Closed 2026-12-15) .NET KBs filled into `baseline.json` from Microsoft's release notes. Still open: Server 2016 with 4.8 plus 3.5 (does it need both KBs?), and adding January's superseding KBs when they ship.
2. http.sys registry value names for disabling HTTP/2 and HTTP/3 are from general knowledge, not the advisory. Confirm against iis2bleed.com or Microsoft.
3. Do the request-filtering deny rules actually stop the exploit URL (does IIS filter before ASP.NET rewrites the URL)? Unverified; labelled defence in depth.
4. Who is the team and what do they run it against? Decides whether WinRM fan-out is usable or the script has to go out through SCCM/Intune/EDR.

## Next steps
1. Run `Invoke-IisSweep.ps1` elevated on one real Windows Server with IIS (ideally one 2012 R2, one 2019+). Fix whatever the Windows-only paths throw.
2. Run `Set-IisCompensatingControls.ps1` preview, then `-Apply`, on a test IIS host; confirm appcmd quoting for `...\` and `(S(` rules, then test rollback.
3. Confirm Windows KBs/builds at MSRC (the Update Guide page would not render for the fetch tool).
4. Re-read vendor pages (see `ref_docs/sources.md`); update runbook and baseline.

## Traps
- A clean sweep is not proof of a clean host. Keep that sentence in every summary.
- GAP is not OK. Hosts with no process auditing or no logs are unknown.
- Do not add the "disable cookieless sessions" advice as a control: not vendor-backed (see sources.md).
