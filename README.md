# iis-nemesiis-sweep

Defensive PowerShell toolkit for the December 2026 IIS / ASP.NET vulnerabilities:
CVE-2026-142748 (NemesIIS), CVE-2026-105519 and CVE-2026-145705 (IIS2Bleed).

> **Status: v0.1, not yet run on a real Windows IIS host.**
> Everything here was written and tested offline, on fake evidence, with PowerShell 7 on Linux.
> The registry, patch, event-log, `appcmd` and WinRM code paths are unproven. Treat every
> result as a lead to check, not a verdict, and test on a non-production host first.
> A clean sweep is **not** proof that a host is uncompromised.

## What is in it

| File | What it does | Changes a host? |
|---|---|---|
| `Invoke-IisSweep.ps1` | Sweep of one host: patch state, mitigation state, firewall exposure, persistence spots, indicators of compromise. Also analyses logs copied off a host. Windows PowerShell 3.0+ and PowerShell 7. | No |
| `Invoke-FleetSweep.ps1` | Runs the sweep over WinRM on many hosts and collects results, worst first. | No |
| `Invoke-EdgeLogSweep.ps1` | Sweeps WAF, load balancer, reverse proxy and firewall logs (Cloudflare, F5, NetScaler, nginx, HAProxy, CEF, syslog) for the same request shapes: which sites are targeted, and is the edge blocking or passing them. Can pull Cloudflare firewall events through the API. | No |
| `Get-IisActionPlan.ps1` | Turns findings into a prioritized action list (P0 to P3), each marked reboot / IIS restart / app pool recycle / no restart. | No |
| `Update-IisTracker.ps1` | Remediation tracker: merges each new sweep, closes what is fixed, reopens what returns, keeps owner and due date, shows the footprint over time. | Only its own files |
| `Start-IisRemediation.ps1` | Guided walkthrough on one host: sweep, explain each action, preview, apply only when you type APPLY, re-sweep, update the tracker. Never restarts anything. | Only what you approve |
| `Set-IisCompensatingControls.ps1` | Interim mitigations for hosts that cannot be patched. **Previews unless `-Apply`**; backs up and writes rollback commands. | Only with `-Apply` |
| `actions.json` | Finding-to-action catalogue: priority, restart need, wording. Edit to fit your organisation. | |
| `baseline.json` | KB numbers, fixed builds, known-bad addresses. Edit this, not the scripts. | |
| `edge-rules/` | Blocking rules, log-only rollout, origin lock-down and log export per product: Cloudflare, F5 BIG-IP, NetScaler, Azure/AWS WAF, nginx, HAProxy, ModSecurity, firewalls. | |
| `detections/` | Starting-point SIEM rules (Sentinel/Defender KQL, Sigma). | |
| `RUNBOOK.md` | Team walkthrough: the working loop, find IIS, patchable track, unpatchable track, suspected compromise, key rotation. | |
| `ref_docs/sources.md` | Where each fact came from and how confident it is. | |

## Quick start

```powershell
# 1. discover (read-only)
.\Invoke-IisSweep.ps1                                   # on a host, elevated
.\Invoke-FleetSweep.ps1 -ComputerListPath .\hosts.txt    # or many hosts
.\Invoke-EdgeLogSweep.ps1 -Path \\logs\waf -Source waf   # and the edge logs

# 2. prioritize: what to do first, and what needs a reboot
.\Get-IisActionPlan.ps1 -FindingsPath .\fleet-out\<run> -OutputPath .\plan

# 3. track: run after every sweep; open tracker\tracker.md
.\Update-IisTracker.ps1 -FindingsPath .\fleet-out\<run>

# 4. remediate one host with a person at the keyboard
.\Start-IisRemediation.ps1
```

Exit codes for the sweeps: `0` nothing above information level, `1` warnings or gaps, `2` high or critical, `3` script failure.
`GAP` means the sweep could not see something (no logs, no process auditing, not elevated). A host with gaps is unknown, not clean.

## Read before relying on it

- Facts are as of 15 December 2026 and the situation changes daily. Confirm KBs and builds against the Microsoft Security Update Guide.
- The compensating controls do not replace the updates. Microsoft says its interim mitigations may not stop every exploit variant, and CVE-2026-105519 has no workaround.
- The request-filtering rules, the edge rules in `edge-rules/` and the SIEM rules in `detections/` are our own starting points, not vendor guidance. None has been tested against a live device or a real exploit. Deploy edge rules in log-only mode first.
- The Cloudflare API pull has never been run against a real account.
- `tests/fx` holds fake evidence, including two one-line web shell samples and a fake ransomware-named file, so the sweep has something to find. Antivirus may flag or quarantine them when you clone.

## Tests

`tests/run-tests.sh` runs the offline test suite (needs `pwsh`): sweep, plan, tracker lifecycle, edge logs in five formats, and a scripted run of the guided walkthrough (59 checks). Passing here means the logic holds on fake evidence; it says nothing about a real Windows host or a real edge device.

## Licence

MIT. No warranty; see `LICENSE`.
