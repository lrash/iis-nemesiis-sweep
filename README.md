# iis-nemesiis-sweep

Defensive PowerShell toolkit for the December 2026 IIS / ASP.NET vulnerabilities:
CVE-2026-142748 (NemesIIS), CVE-2026-105519 and CVE-2026-145705 (IIS2Bleed).

> **Status: v0.1, not yet run on a real Windows IIS host.**
> Everything here was written and tested offline, on fake evidence, with PowerShell 7 on Linux.
> The registry, patch, event-log, `appcmd` and WinRM code paths are unproven. Treat every
> result as a lead to check, not a verdict, and test on a non-production host first.
> A clean sweep is **not** proof that a host is uncompromised.

## What is in it

| File | What it does |
|---|---|
| `Invoke-IisSweep.ps1` | Read-only sweep of one host: patch state, mitigation state, indicators of compromise. Also analyses logs copied off a host. Windows PowerShell 3.0+ and PowerShell 7. |
| `Invoke-FleetSweep.ps1` | Runs the sweep over WinRM on many hosts and collects results, worst first. |
| `Set-IisCompensatingControls.ps1` | Interim mitigations for hosts that cannot be patched. **Previews unless `-Apply`**; backs up and writes rollback commands. |
| `baseline.json` | KB numbers, fixed builds, known-bad addresses. Edit this, not the scripts. |
| `RUNBOOK.md` | Team walkthrough: find IIS, patchable track, unpatchable track, suspected compromise, key rotation. |
| `ref_docs/sources.md` | Where each fact came from and how confident it is. |

## Quick start

```powershell
# one host, elevated; changes nothing
.\Invoke-IisSweep.ps1

# preview compensating controls; changes nothing without -Apply
.\Set-IisCompensatingControls.ps1 -LegacyPathHandlingOff -UrlLinePragmasOff -RequestFiltering
```

Exit codes for the sweep: `0` nothing above information level, `1` warnings or gaps, `2` high or critical, `3` script failure.
`GAP` means the sweep could not see something (no logs, no process auditing, not elevated). A host with gaps is unknown, not clean.

## Read before relying on it

- Facts are as of 15 December 2026 and the situation changes daily. Confirm KBs and builds against the Microsoft Security Update Guide.
- The compensating controls do not replace the updates. Microsoft says its interim mitigations may not stop every exploit variant, and CVE-2026-105519 has no workaround.
- The request-filtering rules are defence in depth of our own design, not vendor guidance, and are untested against a real exploit.
- `tests/fx` holds fake evidence, including two one-line web shell samples and a fake ransomware-named file, so the sweep has something to find. Antivirus may flag or quarantine them when you clone.

## Tests

`tests/run-tests.sh` runs the offline smoke test (needs `pwsh`).

## Licence

MIT. No warranty; see `LICENSE`.
