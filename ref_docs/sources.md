# Sources and confidence (read 15 Dec 2026)

Everything here came from web search summaries and one pass of page fetches, not from the
Microsoft Security Update Guide itself. Treat KBs and builds as "to be confirmed at MSRC".

## Pages read
- Microsoft security blog, 11 Dec: https://www.microsoft.com/en-us/security/blog/2026/12/11/critical-asp-net-iis-vulnerabilities-exploitation-mitigation-microsoft-defender-guidance/ (page was truncated; later sections came back summarised)
- Huntress: https://www.huntress.com/blog/nemesiis-exploitation-iis-aspnet (truncated the same way)
- Searchlight Cyber research: https://www.slcyber.io/research/nemesiis
- CERT-EU advisory 2026-024: https://cert.europa.eu/publications/security-advisories/2026-024/
- watchTowr CVE-2026-105519 FAQ: https://watchtowr.com/intelligence/microsoft-iis-cve-2026-105519-faq/

## Seen in search results only, not opened
- CISA alert 10 Dec: https://www.cisa.gov/news-events/alerts/2026/12/10/critical-vulnerabilities-impacting-aspnet-and-net-framework-require-immediate-patching
- Rapid7, Bitdefender, Trend Micro, Talos (short-name 404 then 206 pattern), iis2bleed.com, KB5143584 support page

## What the scripts take from where
| Item | Source | Confidence |
|---|---|---|
| OOB KBs and fixed builds (baseline.json) | watchTowr FAQ; KB5143584/20348.6019 and KB5143580/26100.34034 also in search results | Medium. Confirm at MSRC |
| .NET Framework KB numbers | Microsoft Learn release notes, "December 2026 cumulative update - .NET Framework" (https://learn.microsoft.com/en-us/dotnet/framework/release-notes/2026/12-08-december-cumulative-update), read in full 15 Dec; names CVE-2026-142748 | High (primary source). The MSRC Update Guide page itself would not render for cross-check |
| UseLegacyPathHandling=false, urlLinePragmas=false, remove AV exclusions | Microsoft blog "Step 4" | Medium-high; Microsoft says may not stop all variants |
| Disable HTTP/2+HTTP/3 for IIS2Bleed | CERT-EU | Medium. Registry value names (EnableHttp2Tls, EnableHttp2Cleartext, EnableHttp3) are from general http.sys knowledge, NOT from the advisory. Confirm |
| Request-filtering deny rules | Our own, derived from published request shapes | Low-medium. Untested against a real exploit; whether IIS request filtering sees the URL before ASP.NET rewrites it is unverified |
| Log patterns: (X( markers, /..?, %2e%2e, WinSxS, Unicode quotes, "Shared Sub New", o_XXXXXX.txt | Microsoft + Huntress (Huntress part summarised) | Medium |
| w3wp -> vbc.exe -> App_Web_*.dll, discovery commands, "artex-" marker, sh.aspx, srv.exe, GodPotato, PrintSpoofer | Microsoft blog | Medium |
| DeviceHealth task / ProgramData paths, .sorry, 198.211.104.54 | Huntress (quoted) | Medium |
| Short-name 404 then 206 | Talos, via search summary | Low-medium |

## Where sources disagree
- NemesIIS .NET scope: Microsoft "3.5 and 4.x"; CERT-EU "3.5 and 4.6.2-4.8.1".
- NemesIIS OS scope: Searchlight and Huntress say Server 2012 onward is vulnerable; CERT-EU lists fixes only for 2016-2025. Net: 2012/2012 R2 vulnerable, no fix.
- CVE-2026-105519 OS scope: watchTowr includes Server 2016/2019; CERT-EU lists only 2022/2025.
- Huntress reportedly saw no CVE-2026-105519 exploitation in its customers; CISA KEV lists it as exploited.

## Claims in the original briefing that did NOT check out
- "Disable cookieless sessions to break the primitive": not in any vendor guidance read. Not relied on.
- The briefing's table marked everything "Verified". Fixed file versions and the cookieless mitigation could not be verified. (.NET KB numbers were later found in Microsoft's release notes and are in baseline.json.)

## .NET Framework KBs (8 Dec 2026), from Microsoft's release notes
| OS | Product KBs (these show as installed) | Offering KB (does NOT show as installed) |
|---|---|---|
| Server 2025, Win11 24H2/25H2 | KB5137282 (3.5, 4.8.1) | none |
| Server 2022 | KB5137287 (3.5, 4.8); KB5137284 (3.5, 4.8.1) | KB5139776 |
| Server 2019, Win10 1809 | KB5137290 (3.5, 4.7.2); KB5137289 (3.5, 4.8) | KB5139772 |
| Server 2016, Win10 1607 | KB5134786 (3.5, 4.6.2-4.7.2); KB5137295 (4.8) | not listed |
| Win10 21H2 / 22H2 | KB5137288 (3.5, 4.8); KB5137285 (3.5, 4.8.1) | KB5139806 / KB5139773 |
| Win11 26H2 | KB5137299 (3.5, 4.8.1) | none |
| Win11 26H1 | KB5137297 (4.8.1); KB5138063 (3.5) | none |

Server 2012 / 2012 R2: no row. The page says nothing about restarts and lists no fixed file versions.
Open point: on Server 2016 with .NET 4.8 **and** 3.5 enabled, KB5137295 is 4.8 only; whether the 3.5 fix then needs KB5134786 as well is not stated. The sweep passes on either KB, so check such hosts by hand.

## Review of the earlier AI-generated session (15 Dec 2026)

Before this toolkit existed, a long chat with another AI assistant produced 19 scripts and rule
sets on the same topic. It is kept privately as a reference and is not published. It was reviewed
line by line against this project. It marked its own claims "Verified"; several were not.

Adopted (as read-only detection, re-implemented here, none of it copied):
- inbound firewall exposure of the web ports on the host
- managed modules, handlers and ISAPI filters outside Microsoft namespaces or standard paths
- WMI event subscriptions that run commands; scheduled-task actions (not just task names)
- assemblies added to `\bin` in the window; Windows Update history as second patch evidence
- SIEM rule ideas (rewritten: its versions had logic errors) and extra incident-response steps
- the reminder that applications without an explicit machineKey use auto-generated keys

Deliberately NOT adopted, and why:
- "Disable cookieless sessions" as a fix: not in vendor guidance (see above).
- Its .NET KB list: five KB numbers appear in no Microsoft source we read; one is the offering KB that never shows as installed; one belongs to Windows 10.
- Bulk-setting `targetFramework=4.8` in every web.config: changes request validation and crypto defaults, creates web.config files where none existed. The registry switch covers the path-handling part without touching applications.
- Its machineKey rotation scripts: write an algorithm .NET 2.0 does not support into the 2.0 config, skip nested applications, and would break Exchange and SharePoint key management.
- Two Defender attack-surface-reduction rule GUIDs offered as mitigations: they are the email and Office child-process rules and do not affect `w3wp.exe`.
- "Disable HTTP/2 on Server 2012 / 2012 R2": http.sys there has no HTTP/2.
- Removing or re-pointing modern .NET runtimes (6 to 9): not the NemesIIS surface, and an outage risk.
- Unsourced claims: stripping Range headers for IIS2Bleed, "HTTP 500 means the payload ran", named worm and ransomware families and victim counts we could not find in any source read.
- It treats CVE-2026-105519 as a cookieless-session flaw with a workaround. Sources read here say path-equivalence bypass with no workaround.

Not yet done, worth doing: a live-triage evidence collector for part 4 of the runbook (network
connections, process tree, loaded modules, services) that writes to a share, not to the suspect host.
