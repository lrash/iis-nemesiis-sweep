# IIS December 2026 response runbook

For a team working through an IIS estate that mixes servers that can be patched with servers
that cannot. Facts as of **15 Dec 2026**; sources and open doubts are in
[ref_docs/sources.md](ref_docs/sources.md). Re-check the vendor pages before each working session:
this is moving daily.

## The three bugs in one table

| CVE | Name | What it is | Fix | If you cannot patch |
|---|---|---|---|---|
| CVE-2026-142748 | NemesIIS | Pre-auth code execution in ASP.NET on .NET Framework 3.5 and 4.6.2-4.8.1 under IIS. CVSS 9.8. Exploited, now wormed. | **8 Dec .NET Framework update** + reboot | Vendor interim mitigations (part 3), restrict who can reach it, or remove ASP.NET |
| CVE-2026-105519 | (none) | IIS path-equivalence bypass of access restrictions on Forms-auth apps. CVSS 8.1. Exploited. Leaves nothing on disk. | **10 Dec out-of-band Windows update** + reboot | No workaround. Restrict reachability (IP allow-list, VPN, authenticated front door) |
| CVE-2026-145705 | IIS2Bleed | http.sys HTTP/2 over-read leaking memory (machineKey, web.config secrets). CVSS 7.5. | December Windows update (the 10 Dec OOB supersedes the 8 Dec one) + reboot | Disable HTTP/2 and HTTP/3 in http.sys (host-wide, needs reboot) |

Three rules that trip people up:

1. **Two updates, not one.** The Windows update does not fix NemesIIS. The .NET update does not fix the other two.
2. **Reboot.** Restarting IIS or recycling pools leaves the old code loaded.
3. **Patching does not evict anyone.** A host that was exposed before it was patched has to be checked, and its keys rotated, or the attacker walks back in with a forged ViewState.

ASP.NET Core / .NET 5+ and classic ASP are not affected by NemesIIS. They still sit on IIS and http.sys, so the other two apply.

## Part 0: before you start (15 minutes)

- Name one person who decides "isolate now" without a meeting.
- Agree where results go (one share, one folder per run). Sweep output contains internal URLs and client IPs: treat it as sensitive.
- Open `baseline.json` and confirm the KBs and builds against the Microsoft Security Update Guide. The .NET Framework KBs come from Microsoft's own release notes; the Windows ones from secondary write-ups. When the next monthly .NET update ships it supersedes these: add its KB numbers or patched hosts will show as HIGH.

## The working loop

Every working session is the same four steps. Each tool writes files the next one reads.

| Step | Tool | Changes anything? | You get |
|---|---|---|---|
| 1. Discover | `Invoke-IisSweep.ps1` / `Invoke-FleetSweep.ps1` on hosts, `Invoke-EdgeLogSweep.ps1` on WAF, load balancer and firewall logs | No, read-only | Findings per host and per edge |
| 2. Prioritize | `Get-IisActionPlan.ps1 -FindingsPath <results>` | No | `action-plan.md`: actions in order (P0 now, P1 today, P2 this week, P3 hygiene), each marked reboot / IIS restart / app pool recycle / no restart, plus a per-host restart table for booking windows |
| 3. Track | `Update-IisTracker.ps1 -FindingsPath <results> -TrackerPath <share>` | Only the tracker files | `tracker.csv` and `tracker.md`: one list of open actions with owner and due date, and a footprint-over-time table |
| 4. Remediate | `Start-IisRemediation.ps1 -TrackerPath <share>` on the host, with a person | Only what you approve, step by step | Walkthrough: preview, type APPLY, re-sweep, tracker updated |

Then repeat from step 1. The tracker closes what a new sweep no longer finds, reopens what comes back, and shows whether the open count is going down.

How the tracker decides:

- A fix-type item (patch, mitigation, hardening) closes itself when the next sweep no longer finds it, but only if that part of the sweep ran. Skipping logs or events never closes anything.
- **Evidence of compromise never closes itself.** When a sweep stops seeing it (logs roll over), it moves to "Needs sign-off" and a person records the outcome: `Update-IisTracker.ps1 -Set -ComputerName WEB01 -ActionId IR-WEBSHELL -Status Resolved -Note "rebuilt from backup 3 Dec"`.
- Evidence you closed by hand stays closed while later sweeps keep finding the same evidence (old log lines stay in the window for weeks). It reopens as soon as the evidence changes. A fix you closed by hand reopens if the sweep still finds the gap.
- A part of the sweep counts as "ran" only if it ran completely. Not elevated, a skipped section, an unreadable folder or log: nothing that depends on it is closed that run.
- "Requests are getting through the edge" closes only when a later edge sweep sees exploit-shaped requests and sees all of them blocked. A quiet log proves nothing.
- "Accepted risk" and "Blocked" are yours; the tracker leaves them alone. Put a review date in DueDate.
- The tracker file can be edited in a spreadsheet (owner, due date, notes, status, your own extra columns). Looking at the tracker never rewrites it.
- Keep the tracker folder on one share that every sweep writes to, and limit who can read it: it lists your weak points.

## Part 1: find everything (do not trust the CMDB)

IIS hides. Sweep anything that might run it, including:

- WSUS, Exchange (OWA/EWS), SharePoint, Office Online Server, RD Web Access, ADFS/WAP, SQL Reporting Services, vendor appliances built on Windows
- Developer workstations with **IIS Express** (fixed through Visual Studio, not Windows Update)
- Servers nobody owns any more. Those are the ones that matter

Run the sweep. It is read-only.

```powershell
# one host, elevated
.\Invoke-IisSweep.ps1

# many hosts over WinRM
.\Invoke-FleetSweep.ps1 -ComputerListPath .\hosts.txt

# logs copied off a host you cannot run code on (works on any OS with PowerShell)
.\Invoke-IisSweep.ps1 -LogPath D:\evidence\web01\W3SVC1 -SkipFiles -SkipEvents
```

Read `fleet-summary.csv` top down. It is sorted worst first. Hosts marked `NOT SWEPT` are unknown, not clean.

### Start with the edge logs

The WAF, load balancer and firewall already know which sites are being attacked. Read them first and sweep those origin servers before the rest.

```powershell
# exported logs: Cloudflare Logpush, F5 Advanced WAF, NetScaler AppFW or web logs, nginx/HAProxy, firewall syslog
.\Invoke-EdgeLogSweep.ps1 -Path \\logs\f5-dmz\2026-12 -Source f5-dmz

# Cloudflare firewall events straight from the API (read-only token in the environment, never in a script)
.\Invoke-EdgeLogSweep.ps1 -CloudflareZoneTag <zone id> -Hours 72 -Source cloudflare
```

Only Cloudflare offers request-level security events through an API we could use read-only. F5 iControl REST and NetScaler NITRO expose configuration and counters, not past requests, so for those export or forward the logs (`edge-rules/` says how) and use `-Path`. For logs with no allowed/blocked field (stock nginx or Apache access logs, IIS ARR), add `-BlockedStatus 403` if your blocking rule answers with a status the origin never returns by itself.

It reports which host names were targeted, whether the edge blocked or passed the requests, and whether any exploit-shaped request was answered with a success status by an origin. Its findings go into the same action plan and tracker (host shows as `edge:<source>`). How to export logs from each product, and the field names the script reads, are in `edge-rules/`.

### Reading the result

| Verdict | Meaning | Go to |
|---|---|---|
| PROBABLE COMPROMISE | A CRITICAL indicator: exploit request answered 2xx, injected compiler directive, web shell, w3wp spawning shells, ransomware staging | Part 4 now |
| TARGETED, POSSIBLE COMPROMISE | Exploit-shaped requests or suspicious files, no proof of success | Part 4 triage, then part 2 or 3 |
| EXPOSED | No indicators, but unpatched or unmitigated | Part 2 or 3 today |
| REVIEW | WARN or GAP rows need a person | Work the rows |

`GAP` means the sweep could not see something (no logs, no process auditing, unreadable config). A host with gaps and no findings is **unknown**. The commonest gap is no process-creation auditing: turn on "Audit Process Creation" with command-line logging fleet-wide now, so the next sweep can see.

A clean sweep is not a clean bill of health. Logs roll, CVE-2026-105519 leaves nothing on disk, and an attacker with code execution can edit logs.

## Part 2: track A, servers that can be patched (2016, 2019, 2022, 2025)

Order matters. Internet-facing first.

1. **Sweep first** and keep the output. You want pre-patch evidence.
2. If the sweep says compromise, stop and go to part 4. Do not patch over evidence.
3. Install the **8 Dec .NET Framework update** matching the installed 4.x version: 2016 `KB5134786` (3.5 + 4.6.2-4.7.2) or `KB5137295` (4.8); 2019 `KB5137290` (3.5 + 4.7.2) or `KB5137289` (3.5 + 4.8); 2022 `KB5137287` (3.5 + 4.8) or `KB5137284` (3.5 + 4.8.1); 2025 `KB5137282`. In update history look for these, not the offering KB (`KB5139776`, `KB5139772`), which Microsoft says will not show as installed.
4. Install the **10 Dec out-of-band Windows update**: 2016 `KB5143581` (build 14393.9784), 2019 `KB5143582` (17763.9625), 2022 `KB5143584` (20348.6019), 2025 `KB5143580` (26100.34034, hotpatch `KB5143588`).
5. **Reboot.**
6. Re-run the sweep. PATCH rows should be OK and the reboot row should be OK.
7. If the host was reachable from the internet (or from anything untrusted) at any time since 8 Dec while unpatched: rotate keys and secrets (part 5), even with a clean sweep.
8. Leave the part 3 mitigations on anyway where they cost nothing. The next variant will arrive before the next patch.

## Part 3: track B, servers that cannot be patched

That is Server 2012 / 2012 R2 (no fix exists; the last ESU shipped in October), anything older, and newer servers frozen by a vendor or a change window.

**Say this plainly to whoever owns the risk:** nothing below makes these servers safe. Microsoft says its own interim mitigations "may not comprehensively protect against all exploit variants", and CVE-2026-105519 has no workaround at all. The controls buy time. The plan is still replace, or take off the network.

Work down this list and stop at the first one you can actually do:

1. **Turn it off or remove ASP.NET.** If the server hosts no application anyone needs, stop and disable W3SVC. If its sites are static or ASP.NET Core, remove the ASP.NET (.NET Framework) feature from IIS: that removes the NemesIIS surface completely.
2. **Take it off the internet.** Firewall to known source addresses, or put it behind VPN or an authenticating reverse proxy. This is the only measure that covers all three CVEs on an unpatched host, and the only one for CVE-2026-105519. The sweep reports when the host's own firewall lets any source reach the web ports; `edge-rules/firewall.md` has the host and network rules. A firewall change needs no restart, but test it from a console session so you cannot lock yourself out.
3. **Apply the vendor's interim mitigations** (NemesIIS only):

   ```powershell
   # preview, changes nothing
   .\Set-IisCompensatingControls.ps1 -LegacyPathHandlingOff -UrlLinePragmasOff -RequestFiltering

   # apply: backs up first, writes rollback commands
   .\Set-IisCompensatingControls.ps1 -LegacyPathHandlingOff -UrlLinePragmasOff -RequestFiltering -Apply
   iisreset
   ```

   | Switch | Source | Effect | What it can break |
   |---|---|---|---|
   | `-LegacyPathHandlingOff` | Microsoft | Machine-wide `Switch.System.IO.UseLegacyPathHandling=false` for .NET 4.x: breaks stage 1 of the chain | Apps relying on old path quirks. **Does nothing for CLR 2.0 / 3.5 pools** |
   | `-UrlLinePragmasOff` | Microsoft | `urlLinePragmas="false"` in the root web.config | Nothing expected. App-level web.config can override: the sweep lists those |
   | `-RequestFiltering` | Ours, defence in depth | IIS rejects `.../`, `...\`, `winsxs` in URL and query string | A legitimate URL containing those strings (rare) |
   | `-BlockCookielessUrls` | Ours | IIS rejects `/(S(`, `/(A(`, `/(F(`, `/(X(` | **Any app that really uses cookieless sessions.** Check the sweep's "Cookieless URLs in use" rows first |
   | `-BlockHighBitCharacters` | Ours | Rejects non-ASCII in URLs (the Unicode-quote stage) | Non-English URLs and file names |
   | `-DisableHttp2` | CERT-EU, for IIS2Bleed | HTTP/2 and HTTP/3 off in http.sys | gRPC and anything needing HTTP/2, on every service on the host. Needs a reboot |

4. **CLR 2.0 / 3.5 applications** get no benefit from the path-handling switch. They need option 1 or 2, or moving to a 4.x pool with `httpRuntime targetFramework="4.8"` (which is an application change, test it).
5. **Mirror the rules at the edge.** Ready-made rules for Cloudflare, F5 BIG-IP, NetScaler, Azure and AWS WAF, nginx, HAProxy and ModSecurity are in `edge-rules/`, with a log-only first step for each. Every source says WAF rules miss variants (double encoding gets past simple string matches). Use them, do not rely on them, and re-run `Invoke-EdgeLogSweep.ps1` afterwards to confirm the requests are now being stopped.
6. **Shrink the blast radius**, so a hit costs less:
   - App pools as `ApplicationPoolIdentity` or a low-privilege gMSA, never LocalSystem (the sweep flags these). Intruders are using GodPotato and PrintSpoofer to go from the pool identity to SYSTEM.
   - Remove Defender / AV exclusions on `Temporary ASP.NET Files` and web roots.
   - Web root not writable by the pool identity except named upload folders, and no script execution in those.
   - Egress firewall: a web server rarely needs to open connections to the internet. Blocking that breaks most payload downloads and beacons.
   - Split these hosts into their own network segment, away from domain controllers and file servers.
   - Encrypt `machineKey` and `connectionStrings` sections (`aspnet_regiis -pe`). It stops file-read leaks, not code execution as the pool identity.
7. **Watch them harder than the rest.** Daily sweep (scheduled task, output to a share), alerts on `w3wp.exe` starting `vbc.exe`, `cmd.exe`, `powershell.exe`, `whoami.exe`, and on new `.aspx/.ashx` files in web roots.
   Starting-point SIEM rules (Sentinel/Defender KQL and Sigma) are in `detections/`. They are untested: tune before alerting.
8. Record the exception: owner, compensating controls applied, review date, replacement date.

Optional, lab first: deny `vbc.exe` to application pool identities with AppLocker or WDAC on hosts where the sweep shows no Visual Basic compilation. It targets the compile stage of the chain. We have no evidence it stops every variant, and it breaks any VB.NET application. Do not do the same to `csc.exe`: ASP.NET needs it.

**After applying anything:** `iisreset` (or reboot for HTTP/2), test every application on that host with its owner, re-run the sweep, and confirm the MITIGATION rows turned OK. Roll out one representative host per application first.

**Not relied on:** the widely repeated advice to set `sessionState cookieless="UseCookies"` as a fix. It is not in Microsoft's guidance and we found no source showing it stops ASP.NET parsing cookieless markers out of URLs. It is still good hygiene (the sweep flags apps using URL tokens), but do not count it as a control.

## Part 4: suspected compromise

1. **Isolate, do not power off.** Pull it from the network (switch port, firewall, EDR isolation). Memory holds evidence.
2. **Preserve before cleaning:** memory image if you can, then copy out IIS logs, `HTTPERR`, `Temporary ASP.NET Files`, web roots, event logs (Security, System, Application, Sysmon, Defender), and the sweep output. Hash what you copy.
3. **Do not just delete the web shell and move on.** Reported follow-on activity: machineKey theft, web shells (`sh.aspx`), `srv.exe`, Cobalt Strike, cryptominers, a scheduled task under `\Microsoft\Windows\DeviceHealth\` running MSBuild as SYSTEM, and ransomware with a `.sorry` extension.
4. **Scope outward.** What could the pool identity reach: databases in connection strings, service accounts, file shares, other farm nodes sharing the machineKey. Sweep those.
5. **Rebuild rather than clean** where a CRITICAL indicator is confirmed. Restore content from a backup taken before 8 Dec, patch, then reconnect. Sources report cleaned-but-unpatched servers being re-compromised on reconnection.
6. Rotate everything in part 5, and follow your organisation's incident and notification process.
7. If the attacker reached SYSTEM or the app pool identity had cloud access: revoke cloud and managed-identity tokens, and reissue TLS certificates whose private keys were on the host.
8. Also preserve the `Microsoft-Windows-PowerShell/Operational` log, scheduled task XML (`System32\Tasks`), WMI subscriptions (`root\subscription`), and the IIS module and ISAPI filter lists. The sweep flags unusual ones; attackers use all four to stay after a patch.

## Part 5: keys and secrets (after patch + reboot, never before)

Rotating before the hole is closed just hands over the new key.

- **machineKey.** On any host that was exposed while unpatched, or where web.config read cannot be ruled out. For a farm, generate one new pair and deploy it to **every node together**. Note: removing an explicit `<machineKey>` does not regenerate the auto-generated keys held in the registry, so set a new explicit key (or follow Microsoft's steps for regenerating auto keys).

  ```powershell
  function New-HexKey([int]$Bytes) { $b = New-Object byte[] $Bytes; [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($b); -join ($b | ForEach-Object { $_.ToString('X2') }) }
  "validationKey  (HMACSHA256): $(New-HexKey 64)"
  "decryptionKey  (AES):        $(New-HexKey 32)"
  ```

  Generate on an admin workstation, move it through your secrets process, not chat or email. Users are signed out and in-flight forms break when it changes: pick a window.
- **Everything else the app could read:** connection-string passwords, service account passwords, API keys and certificates' private keys in or near web.config, app pool identity credentials.
- **Applications with no explicit `<machineKey>`** use auto-generated keys kept outside web.config, so editing web.config does not rotate them. Either set a new explicit key, or follow Microsoft's procedure for regenerating auto-generated keys (we have not verified the storage location ourselves).
- After rotation, watch the Application log for ASP.NET "Viewstate verification failed" events. A burst right after the change is users with old pages; a steady trickle from one address afterwards is someone trying a stolen key.
- Restart IIS on every node, then re-run the sweep.

## Part 6: done means

- Every host in scope has a sweep result (no `NOT SWEPT`, GAP rows explained).
- Track A: both updates confirmed, rebooted, keys rotated where exposed.
- Track B: each host is off, isolated, or mitigated with a named owner and a replacement date.
- The tracker shows no open P0 or P1, every "Needs sign-off" item has a recorded outcome, and every "Accepted risk" has an owner and a review date.
- Edge logs show exploit-shaped requests being blocked, not passed.
- Detection for `w3wp.exe` child processes is live fleet-wide.
- Sweep scheduled to re-run until the worm activity dies down, and `baseline.json` reviewed when Microsoft revises the advisories.
