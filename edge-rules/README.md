# Edge rules for unpatched IIS origins (December 2026)

Blocking and logging rules for the load balancer, WAF, CDN or firewall that sits in front of IIS
servers you cannot patch for CVE-2026-142748 (NemesIIS), CVE-2026-105519 and CVE-2026-145705
(IIS2Bleed). Companion to [../RUNBOOK.md](../RUNBOOK.md) part 3, step 5. Facts and their
confidence levels are in [../ref_docs/sources.md](../ref_docs/sources.md).

> **NOTHING IN THIS FOLDER HAS BEEN TESTED AGAINST A LIVE DEVICE.** Syntax was checked against
> vendor documentation on 15 Dec 2026 where each file says so, and written from general knowledge
> where each file says that instead. Every rule must go in log-only first, on one representative
> service, with the application owner watching.

## Which file to read

| You run | Read |
|---|---|
| Cloudflare | [cloudflare.md](cloudflare.md) |
| F5 BIG-IP (LTM, Advanced WAF / ASM) | [f5-bigip.md](f5-bigip.md) |
| Citrix ADC / NetScaler | [netscaler.md](netscaler.md) |
| Azure Application Gateway WAF, Azure Front Door, AWS WAF, nginx, HAProxy, ModSecurity / OWASP CRS, IIS ARR | [other-edges.md](other-edges.md) |
| Network firewall, Windows Firewall on the origin, egress, segmentation, firewall log hunting | [firewall.md](firewall.md) |

Everyone should read [firewall.md](firewall.md) as well as their product file: reachability is the
only control that covers all three CVEs, and the only one for CVE-2026-105519.

## The rule set in plain words

All matching is on the URL path and query string, case-insensitive, in both the form the client
sent (raw, percent-encoded) and the decoded form. The rule IDs are the same in every file.

| ID | Core or optional | Block or log requests where... | Why |
|---|---|---|---|
| NEM-1 | Core | the path contains an ASP.NET cookieless marker `/(A(`, `/(F(` or `/(X(` (also with `%28` for the bracket) | `(X(` is the form reported in exploitation. `(A(` and `(F(` are the anonymous-ID and forms-auth markers: an app that really uses those cookieless modes will break, so check the log-only hits |
| NEM-1S | **Optional, separate** | the path contains `/(S(` | Cookieless **session** marker. Some old applications use it legitimately. Enable only where the sweep's "Cookieless URLs in use" rows are empty |
| NEM-2 | Core | a path segment is three or more dots: `/.../`, `/...\`, or the URL contains `%2e%2e%2e` | Path stage of the chain |
| NEM-3 | Core | the string `winsxs` appears in path or query | Published request shape |
| NEM-4 | Core | the URL contains an encoded Unicode quote or line separator: `%E2%80%9C`, `%E2%80%9D`, `%E2%80%98`, `%E2%80%99`, `%E2%80%A8`, `%E2%80%A9` | Unicode-quote stage |
| NEM-5 | Core | the path ends in `/..` and a query string follows (`/..?`), or the URL contains `%2e%2e` | Published log pattern |
| NEM-6 | Core | the query string contains `externalsource` | Published request shape |
| NEM-7 | **Optional, separate, noisy** | the path contains a tilde followed by a digit (`~1`), the 8.3 short-name probe | IIS2Bleed's reported route to web.config (low-medium confidence in sources.md). Matches some legitimate URLs (user directories, some file names) |

IIS2Bleed additionally: where the edge can do it, the edge must not speak HTTP/2 or HTTP/3 **to the
origin**. Clients can still use HTTP/2 to the edge. This only helps if the origin cannot be reached
around the edge (see origin lock-down in each file).

## Golden rules

1. **Log-only first.** Deploy every rule in log / count / monitor / transparent mode, read the hits
   for at least one full business cycle of the application, then switch to block. A hit from a
   real user is a reason to stop and talk to the application owner, not to delete the rule.
2. **WAF rules miss variants and do not replace patching.** Every source says so. These patterns
   were derived from published request shapes; a different encoding or a new variant walks past
   them. They buy time for servers that are being replaced, isolated or patched. They do nothing
   at all for CVE-2026-105519.
3. **Keep the optional rules separate.** NEM-1S and NEM-7 are their own rules with their own
   switch, so that turning one off never weakens the core set.
4. **Every rule has an owner and a removal review date.** Put both in the rule description or
   comment field on the device. Emergency rules that nobody owns are still there in five years,
   breaking something.
5. **A blocked request is evidence, not an all-clear.** Log-only hits answered with a 2xx by the
   origin are a suspected compromise: go to RUNBOOK part 4. Pull edge logs back to 8 Dec 2026.
6. **Lock the origin to the edge.** A rule on the edge is worth nothing if the origin still
   answers on its own address.

## What each control costs

"Restart" means a service restart or process recycle somewhere; none of the edge controls needs an
operating-system reboot. Items marked (gk) are general knowledge, not confirmed in vendor
documentation today.

| Control | Product | Reboot or service restart? | Can break what |
|---|---|---|---|
| WAF custom rule (NEM-1..6) | Cloudflare | None. Live in seconds | Apps using cookieless forms-auth or anonymous-ID URLs; any legitimate URL containing `winsxs`, `...` segments or curly quotes |
| HTTP/2 to Origin off | Cloudflare | None | gRPC or anything that needs HTTP/2 end to end |
| Authenticated Origin Pulls | Cloudflare + origin | No reboot. Origin TLS binding change | Anything that reaches the origin directly: monitoring, health checks, internal users, other CDNs |
| iRule on a virtual server | F5 BIG-IP LTM | None (gk). Applies to new connections | Same as the WAF rule; adds CPU per request on busy virtual servers |
| User-defined attack signature | F5 Advanced WAF / ASM | None; needs Apply Policy | Same as the WAF rule, once out of staging and in blocking mode |
| Leave HTTP MRF Router off (no server-side HTTP/2) | F5 BIG-IP | None | gRPC / HTTP/2 to pool members |
| Responder policy | NetScaler | None. `save ns config` to persist (gk) | Same as the WAF rule |
| `HTTP2Serverside` OFF | NetScaler | None (gk) | gRPC end to end, HTTP/2 to services |
| WAF custom rule | Azure Application Gateway / Front Door | None. Policy update propagates in minutes (gk) | Same as the WAF rule |
| Regex pattern set + rule | AWS WAF | None | Same as the WAF rule |
| `map` + `return 403` | nginx | `nginx -t`, then reload. Graceful, no reboot (gk) | Same as the WAF rule; a bad regex stops the reload, not the running server |
| `acl` + `http-request deny` | HAProxy | Reload. Graceful (gk) | Same as the WAF rule |
| `SecRule` | ModSecurity / CRS | Web server reload (gk) | Same as the WAF rule |
| URL Rewrite global rule | IIS ARR | No reboot. Config change can recycle worker processes (gk) | Same as the WAF rule. The ARR host is itself IIS and must itself be patched |
| Inbound allow-list, `New-NetFirewallRule` | Windows Firewall on the origin | **No reboot, no IIS restart.** Applies to new connections immediately | Health probes, monitoring, direct admin browsing, anything not on the allow-list. Test from a console session |
| Inbound allow-list | Network firewall | None | Same |
| Egress default-deny from web servers | Network firewall | None | Outbound integrations nobody documented: payment and mail APIs, licence checks, CRL/OCSP, time sync |
| Segmentation from domain controllers and file servers | Network firewall / VLAN ACL | None | Undocumented dependencies: file shares used as content stores, SQL on a shared server |
| Disable HTTP/2 and HTTP/3 in http.sys on the origin (RUNBOOK part 3) | Windows | **Reboot** (per RUNBOOK) | gRPC and anything needing HTTP/2, on every service on the host |

## How the files are laid out

Each product file has the same five parts: (a) the rule, (b) log-only first and what to look at,
(c) origin lock-down, (d) getting logs out, with exact field names, (e) confidence and caveats:
what was confirmed against which vendor page today, and what was not.

What was checked locally, and only this: the shared regular expressions were run against sample
URLs in a generic regex engine and matched as intended; the JSON blocks parse; the PowerShell in
firewall.md parses (syntax only, the firewall cmdlets were not executed); the iRule's braces
balance and its two regular expressions behave in plain Tcl. None of that is a test of any
product.

Checked 15 Dec 2026. Re-check vendor pages before relying on a field name in code.
