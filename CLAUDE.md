# iis-nemesiis-sweep

Defensive toolkit for the December 2026 IIS / ASP.NET CVEs (CVE-2026-142748 NemesIIS,
CVE-2026-105519, CVE-2026-145705 IIS2Bleed): sweep, compensating controls, team runbook.

## Files
- `Invoke-IisSweep.ps1` read-only sweep of one host (or of evidence copied off one). PS 3.0+. Must stay one self-contained file: the fleet wrapper ships it over WinRM as text.
- `Invoke-FleetSweep.ps1` runs the sweep over WinRM and collects results locally.
- `Invoke-EdgeLogSweep.ps1` read-only sweep of WAF / load balancer / firewall logs; optional Cloudflare API pull (token only from env `CLOUDFLARE_API_TOKEN`).
- `Get-IisActionPlan.ps1` findings -> prioritized actions with restart needs, driven by `actions.json`.
- `Update-IisTracker.ps1` tracker (`tracker.csv`, `tracker-history.csv`, `tracker.md`). `Start-IisRemediation.ps1` guided walkthrough.
- `Set-IisCompensatingControls.ps1` interim mitigations. Previews unless `-Apply`.
- `baseline.json` KBs, fixed builds, known-bad IPs. `actions.json` action catalogue. Edit these, not the scripts.
- `RUNBOOK.md` what the team follows. `edge-rules/` per-product rules. `detections/` SIEM starting points. `ref_docs/sources.md` where each fact came from.

## Run and test
- `tests/run-tests.sh` offline smoke test on fake evidence in `tests/fx` (needs `pwsh`). Output in `tests/out`.
- There is no Windows or IIS on this box. Anything behind `$IsWin` is untested until run on a real host.

## Traps
- Keep the scripts pure ASCII and PS 3.0-compatible (Server 2012 targets). Use `\uXXXX` escapes in regexes.
- Never record machineKey or connection-string values in output. Never write, log or echo an API token.
- The request patterns exist twice (`$script:RxLog` in the sweep, `$RxLog` in the edge sweep); a test fails if they drift.
- Every finding's `Check` text is matched by regex in `actions.json`. Rename a check and its action falls to the generic REVIEW entry: update both.
- Log lines are attacker-influenced. In the edge parser the first value of a key wins, nothing after an unquoted `uri=` is read as a key, and CEF is only accepted after a plain syslog header. Do not loosen these.
- The `Sweep coverage` row decides what the tracker may close. A part that did not run completely must report 0.
- Evidence-of-compromise actions are `autoClose: false` on purpose. Do not make the tracker close them.
- PowerShell variables are case-insensitive: a local `$set` once collided with the `-Set` switch. Do not name locals after parameters.
- The sweep must stay read-only. Anything that changes a host goes in the controls script, behind `-Apply`.
- Facts move daily. Re-check vendor pages before changing `baseline.json` or the runbook.
- Public repo: github.com/lrash/iis-nemesiis-sweep (MIT). Ask before every push. Everything in `ref_docs/` except `sources.md` is git-ignored on purpose (private Gemini chat exports holding a name and email): never publish it, and never `git add -f` there.

## Resume
See `HANDOFF.md`.
