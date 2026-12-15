# Detections

Starting points for SIEM and EDR rules, so the fleet keeps being watched after the sweep.
**Untested**: written from the published indicators (see `../ref_docs/sources.md`), not run
against a live workspace. Tune and test each one before turning on alerting.

| File | For | What it catches |
|---|---|---|
| `sentinel-defender.kql` | Microsoft Sentinel / Defender XDR | `w3wp.exe` child processes; exploit-shaped requests in IIS logs |
| `sigma-w3wp-children.yml` | Any SIEM via Sigma | `w3wp.exe` starting shells, discovery tools or the VB compiler |
| `sigma-iis-request-shapes.yml` | Any SIEM via Sigma (web server logs) | NemesIIS request shapes |

Notes that apply to all of them:

- `w3wp.exe` starting `csc.exe` is normal (ASP.NET compiles C# at run time). `vbc.exe` is normal
  only where a hosted application is VB.NET. Keep the two apart.
- Process rules need process-creation telemetry: Defender for Endpoint, Sysmon event 1, or
  Security event 4688 with command-line logging on Server 2016 or later (older systems do not
  record the parent process name in 4688).
- Request-shape rules catch attempts, not success. Pair them with the process rule and with
  status codes, the way `Invoke-IisSweep.ps1` does.
- A cookieless `(S(...))` segment alone is legitimate on older applications. Only `(X(` and
  markers combined with traversal are treated as hostile here.
