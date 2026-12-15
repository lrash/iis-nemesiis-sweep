# iis-nemesiis-sweep

Defensive toolkit for the December 2026 IIS / ASP.NET CVEs (CVE-2026-142748 NemesIIS,
CVE-2026-105519, CVE-2026-145705 IIS2Bleed): sweep, compensating controls, team runbook.

## Files
- `Invoke-IisSweep.ps1` read-only sweep of one host (or of evidence copied off one). PS 3.0+.
- `Invoke-FleetSweep.ps1` runs the sweep over WinRM and collects results locally.
- `Set-IisCompensatingControls.ps1` interim mitigations. Previews unless `-Apply`.
- `baseline.json` KBs, fixed builds, known-bad IPs. Edit this, not the scripts.
- `RUNBOOK.md` what the team follows. `ref_docs/sources.md` where each fact came from and how sure.

## Run and test
- `tests/run-tests.sh` offline smoke test on fake evidence in `tests/fx` (needs `pwsh`). Output in `tests/out`.
- There is no Windows or IIS on this box. Anything behind `$IsWin` is untested until run on a real host.

## Traps
- Keep the scripts pure ASCII and PS 3.0-compatible (Server 2012 targets). Use `\uXXXX` escapes in regexes.
- Never record machineKey or connection-string values in output.
- The sweep must stay read-only. Anything that changes a host goes in the controls script, behind `-Apply`.
- Facts move daily. Re-check vendor pages before changing `baseline.json` or the runbook.
- Public repo: github.com/lrash/iis-nemesiis-sweep (MIT). Ask before every push. Everything in `ref_docs/` except `sources.md` is git-ignored on purpose (private Gemini chat exports holding a name and email): never publish it, and never `git add -f` there.

## Resume
See `HANDOFF.md`.
