# HANDOFF (2026-12-15)

## Goal
Give a team a way to sweep an IIS estate for the December 2026 CVEs (patch state, mitigation
state, signs of compromise) and a runbook for hardening both patchable servers and ones that
cannot be patched.

## Status
- v0.1 (2026-12-15, public on main): sweep, fleet wrapper, compensating controls, baseline, runbook.
- v0.2 (2026-12-15, branch `feature/action-plan-tracker-edge`): action plan with restart needs
  (`Get-IisActionPlan.ps1` + `actions.json`), tracker (`Update-IisTracker.ps1`), guided walkthrough
  (`Start-IisRemediation.ps1`), edge log sweep (`Invoke-EdgeLogSweep.ps1`), `edge-rules/`,
  `detections/`, and new sweep checks taken from a review of the private Gemini export (firewall
  exposure, managed modules, ISAPI filters, WMI subscriptions, task actions, update history).
- Tested here only on fake evidence with pwsh 7 on Linux: `tests/run-tests.sh`, 59 checks, stable over
  repeated runs. Covers the sweep, plan, a three-run tracker lifecycle, hand edits to the tracker
  (semicolon CSV, odd status text, added columns), edge logs in eight formats including hostile
  lines built to mislead the parser, the Cloudflare pull against a local stand-in server
  (`tests/tools/mock-cloudflare.py`), and a scripted operator driving the walkthrough.
- An independent review of the new code found 15 defects (several "reports fixed when it is not"
  cases in the coverage and tracker logic). All fixed; each one reproducible offline has a test.
- NOT tested: anything on Windows (registry, patch detection, event logs, firewall cmdlets, WMI,
  update-history COM, appcmd, WinRM fan-out, Windows PowerShell 3.0-5.1); the Cloudflare API pull
  against a real account; every rule in `edge-rules/` and `detections/` against a real device or SIEM;
  the walkthrough with a real person at a real console.
- Written from memory, never executed: the firewall check (`Get-NetFirewall* -PolicyStore ActiveStore`,
  port ranges, all-port rules), the update-history COM call, the WMI subscription query. First run on
  Windows should be read line by line for these three.

## Open questions
1. (Closed 2026-12-15) .NET KBs filled into `baseline.json` from Microsoft's release notes. Still open: Server 2016 with 4.8 plus 3.5 (does it need both KBs?), and adding January's superseding KBs when they ship.
2. http.sys registry value names for disabling HTTP/2 and HTTP/3 are from general knowledge, not the advisory. Confirm against iis2bleed.com or Microsoft.
3. Do the request-filtering deny rules actually stop the exploit URL (does IIS filter before ASP.NET rewrites the URL)? Unverified; labelled defence in depth.
4. Edge log field names for F5, NetScaler and firewalls are from vendor docs, not from real exports. Run `Invoke-EdgeLogSweep.ps1` on one real export per product and check the Format and Disposition columns in edge-hits.csv.
5. Live-triage evidence collector for runbook part 4 is not built.
6. Who is the team and what do they run it against? Decides whether WinRM fan-out is usable or the script has to go out through SCCM/Intune/EDR.

## Next steps
0. Decide on the v0.2 branch: review, then merge to main and push (ask first; pushing is never pre-approved).
1. Run `Invoke-IisSweep.ps1` elevated on one real Windows Server with IIS (ideally one 2012 R2, one 2019+). Fix whatever the Windows-only paths throw.
2. Run `Set-IisCompensatingControls.ps1` preview, then `-Apply`, on a test IIS host; confirm appcmd quoting for `...\` and `(S(` rules, then test rollback.
3. Confirm Windows KBs/builds at MSRC (the Update Guide page would not render for the fetch tool).
4. Re-read vendor pages (see `ref_docs/sources.md`); update runbook and baseline.

## Traps
- A clean sweep is not proof of a clean host. Keep that sentence in every summary.
- GAP is not OK. Hosts with no process auditing or no logs are unknown.
- Do not add the "disable cookieless sessions" advice as a control: not vendor-backed (see sources.md).
