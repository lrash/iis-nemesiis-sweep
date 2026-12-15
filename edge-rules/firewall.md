# Network-layer measures: allow-listing, egress, segmentation, Windows Firewall, log hunting

Vendor-neutral. These are the controls that matter most for servers that cannot be patched:
restricting who can reach the server is the only measure that covers all three CVEs, and the only
one that exists for CVE-2026-105519 (RUNBOOK part 3, step 2). Not tested on live equipment.
Section 7 says what was confirmed in documentation on 15 Dec 2026.

Addresses in examples are documentation ranges (`10.0.0.0/24`, `192.0.2.0/24`, `203.0.113.0/24`).
Replace them.

## 1. Inbound allow-listing to unpatched origins

Goal: TCP 80 and 443 on an unpatched IIS server are reachable **only** from the edge device that
carries the blocking rules (or, for internal applications, only from named user networks or the
VPN pool). Everything else is dropped, at two layers:

1. **Network firewall / security group / ACL** in front of the server.
2. **Windows Firewall on the server itself** (section 4), so that a host on the same VLAN, or a
   firewall mistake, does not expose it again.

Get the source list right before you change anything:

| Edge | Addresses the origin sees |
|---|---|
| F5 BIG-IP | SNAT Auto Map: the floating self IP. SNAT pool: the pool addresses. **Health monitors: each unit's non-floating self IP.** List all of them |
| NetScaler | SNIP addresses (monitors too), unless USIP mode is on |
| nginx / HAProxy / ARR | the proxy hosts' own addresses, every node |
| Cloudflare | the published Cloudflare ranges (shared by all customers: combine with mTLS or a secret header, see [cloudflare.md](cloudflare.md)) |
| Azure Application Gateway | the gateway's subnet (v2 instances use addresses from it) |
| Azure Front Door | service tag `AzureFrontDoor.Backend`, plus an `X-Azure-FDID` header check |
| AWS ALB | the ALB's security group (reference the group, not addresses) |
| A device that preserves the client address (no SNAT, USIP, transparent proxy) | real client addresses: source allow-listing cannot work. Enforce by network path instead |

Also allow, deliberately and narrowly: monitoring probes, the vulnerability scanner, and admin
workstations **only if** they really need to browse the server directly. Every extra entry is a
path around the edge rules.

While you are there: close everything else inbound from untrusted networks (RDP 3389, WinRM
5985/5986, SMB 445, WMI/RPC 135 and the dynamic range, SQL 1433, Web Deploy 8172, FTP 21).
Management access comes from a jump host or the management network only.

## 2. Egress filtering from web servers

A web server answers requests. It rarely needs to open connections to the internet. Sources for
this incident report payload downloads, Cobalt Strike beacons and miners after exploitation
(RUNBOOK part 4); default-deny egress breaks most of that chain and turns the rest into a log
line.

**Policy for the web-server segment, outbound: default deny, log the denies, then allow only:**

| Allow | To | Ports |
|---|---|---|
| DNS | internal resolvers only (never public resolvers directly) | UDP/TCP 53 |
| Time | internal NTP source / domain controllers | UDP 123 |
| Active Directory, if domain-joined | named domain controllers only | TCP/UDP 88, 389, TCP 636, 445, 135 + the RPC dynamic range, TCP 3268/3269, UDP/TCP 464 |
| Patching | the internal WSUS / update server (TCP 8530/8531), or the Microsoft update endpoints through an authenticated proxy | |
| Antivirus / EDR updates and telemetry | the vendor's published endpoints or the internal relay | TCP 443 |
| Certificate revocation (CRL / OCSP) | through the proxy, if the applications validate certificates | TCP 80/443 |
| Application back ends | the specific database, API and mail hosts each application needs | named ports only |
| Logging / monitoring / backup | the collectors | named ports only |

Everything else, in particular **direct TCP 80/443 to the internet, and any SMB, RDP, WinRM, SSH,
FTP or high ports outbound**, is denied and logged.

How to get there without an outage:

1. Put the default rule in as **allow + log** for a week (or use the logs you already have) and
   list what the servers actually talk to.
2. Turn each legitimate flow into a named rule with an owner.
3. Switch the default to deny. Keep logging the denies: after 8 Dec 2026 each one is a lead.

Where applications call external APIs, send that traffic through an authenticated forward proxy
with a destination allow-list rather than opening the firewall to "any 443".

A host-level outbound default-deny (`Set-NetFirewallProfile -DefaultOutboundAction Block`) is
possible but easy to get wrong on a domain member. Do egress on the network firewall first.

## 3. Segmenting web servers from domain controllers and file servers

Intruders in this campaign escalate from the application pool identity to SYSTEM (GodPotato,
PrintSpoofer, per RUNBOOK part 3) and then look for the domain. Limit what a compromised web
server can touch:

- Unpatched IIS servers go in **their own segment / VLAN** with a default-deny policy in both
  directions, apart from the flows in sections 1 and 2.
- **To domain controllers:** only the AD ports in the table above, only to named DCs. If the
  server does not need to be domain-joined, the best rule is none at all.
- **To file servers:** nothing, unless a named share is the application's content store; then
  that one server, TCP 445 only, with a read-only service account.
- **To other servers in the same segment:** deny by default (private VLAN, host firewall or
  micro-segmentation). Lateral movement between web servers that share a machineKey is a
  documented risk (RUNBOOK part 4, step 4).
- **To databases:** the specific instance and port only; the application's account must not be
  sysadmin or db_owner beyond need.
- **From the web segment to management interfaces** (hypervisor, storage, backup, load balancer
  management, iLO/iDRAC): deny.
- Administration **into** the segment: from jump hosts only, with accounts that are not Domain
  Admins. Do not log on to a suspect web server with a privileged domain account.

## 4. Windows Firewall on the origin itself

Works on Windows Server 2012 and later (`NetSecurity` module). **No reboot and no IIS restart is
needed: the rules take effect immediately for new connections.**

> **WARNING: test on a console session.** Do this from the hypervisor console, iLO / iDRAC or a
> KVM, not over RDP or WinRM, and not for the first time on the production server. The commands
> below only touch TCP 80/443, but a typing mistake in a profile-wide command can cut off remote
> management, and a wrong address list takes the application down for everyone. Arm the automatic
> rollback in step 0 first. Have the load balancer team on the line: if you forget the health
> monitor's source address, every pool member goes down at once.

### Step 0: look before changing, and arm a rollback

```powershell
# Is the firewall on, and what is the default inbound action? (Should be Enabled=True, Block)
Get-NetFirewallProfile | Select-Object Name, Enabled, DefaultInboundAction, DefaultOutboundAction

# Which enabled inbound ALLOW rules currently open TCP 80 or 443 (or all ports)?
Get-NetFirewallRule -Direction Inbound -Enabled True -Action Allow | ForEach-Object {
    $port = $_ | Get-NetFirewallPortFilter
    $addr = $_ | Get-NetFirewallAddressFilter
    if ($port.Protocol -in 'TCP','Any' -and
        ($port.LocalPort -contains '80' -or $port.LocalPort -contains '443' -or $port.LocalPort -contains 'Any')) {
        [pscustomobject]@{
            Name          = $_.Name
            DisplayName   = $_.DisplayName
            Profile       = $_.Profile
            LocalPort     = $port.LocalPort -join ','
            RemoteAddress = $addr.RemoteAddress -join ','
        }
    }
} | Format-Table -AutoSize
```

If a profile shows `Enabled : False`, the firewall is off and rules do nothing. **Do not simply
switch it on** on a legacy server: with the default inbound action Block, everything without an
allow rule stops (agents, backup, monitoring, clustering). Inventory the listening ports first
(`Get-NetTCPConnection -State Listen`) and plan that as its own change.

Automatic rollback in 15 minutes, in case the change cuts you or the application off:

```powershell
$undo = 'Disable-NetFirewallRule -Group ''NemesIIS origin lock-down''; ' +
        'Enable-NetFirewallRule -Name ''IIS-WebServerRole-HTTP-In-TCP'',''IIS-WebServerRole-HTTPS-In-TCP'' -ErrorAction SilentlyContinue'
$action  = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument "-NoProfile -Command `"$undo`""
$trigger = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(15)
Register-ScheduledTask -TaskName 'NemesIIS-fw-rollback' -Action $action -Trigger $trigger -User 'SYSTEM' -RunLevel Highest
```

### Step 1: add the scoped allow rules

```powershell
# Every address the edge uses to reach this server: SNAT / proxy addresses AND health-monitor sources.
$EdgeAddresses = @('10.0.0.11', '10.0.0.12', '10.0.0.20-10.0.0.23', '192.0.2.0/28')

New-NetFirewallRule -Name 'NemesIIS-Allow-HTTP-From-Edge' `
    -DisplayName 'NemesIIS: allow HTTP from load balancer only' `
    -Description 'IIS Dec 2026 origin lock-down. Owner: TEAM. Review: YYYY-MM-DD' `
    -Group 'NemesIIS origin lock-down' `
    -Direction Inbound -Action Allow -Protocol TCP -LocalPort 80 `
    -RemoteAddress $EdgeAddresses -Profile Any -Enabled True

New-NetFirewallRule -Name 'NemesIIS-Allow-HTTPS-From-Edge' `
    -DisplayName 'NemesIIS: allow HTTPS from load balancer only' `
    -Description 'IIS Dec 2026 origin lock-down. Owner: TEAM. Review: YYYY-MM-DD' `
    -Group 'NemesIIS origin lock-down' `
    -Direction Inbound -Action Allow -Protocol TCP -LocalPort 443 `
    -RemoteAddress $EdgeAddresses -Profile Any -Enabled True
```

`-RemoteAddress` accepts single addresses, subnets (`192.0.2.0/28`), ranges
(`10.0.0.20-10.0.0.23`) and IPv6. `-Enabled` takes the strings `True` / `False`, not `$true`.
If the edge reaches the origin over IPv6 as well, include those addresses. If the site listens on
other ports (8080, 8443), add them to `-LocalPort` as `80,8080`.

### Step 2: remove the wide-open rules

Adding a narrow allow rule restricts nothing while a broader allow rule is still enabled. Windows
Firewall has no rule order: any matching allow rule admits the connection, unless a block rule
also matches (block wins).

```powershell
# The built-in IIS rules (names as installed with the Web Server role)
Disable-NetFirewallRule -Name 'IIS-WebServerRole-HTTP-In-TCP', 'IIS-WebServerRole-HTTPS-In-TCP' -ErrorAction SilentlyContinue

# Then disable, by Name, any other rule the step 0 listing showed opening 80/443 to Any, e.g.
# Disable-NetFirewallRule -Name '<Name from the listing>'
```

Alternative to disabling: scope the existing rule in place with
`Set-NetFirewallRule -Name 'IIS-WebServerRole-HTTPS-In-TCP' -RemoteAddress $EdgeAddresses`.
Do **not** add a broad "block 80/443 from Any" rule: block rules override allow rules, so it
would block the load balancer too.

### Step 3: verify, then disarm the rollback

From the console session:

```powershell
# What now admits 80/443? Expect only the two NemesIIS rules.
Get-NetFirewallRule -Group 'NemesIIS origin lock-down' | Get-NetFirewallAddressFilter | Select-Object RemoteAddress
```

Then, from outside the server:

1. Through the edge: the application loads, and the pool member / service is still **up** on the
   load balancer (health monitor passing).
2. From a host that is **not** on the list, straight to the server's address:
   `Test-NetConnection <server> -Port 443` must fail (`TcpTestSucceeded : False`).
3. Monitoring and backup still green; RDP / WinRM still work.

Only when all three hold:

```powershell
Unregister-ScheduledTask -TaskName 'NemesIIS-fw-rollback' -Confirm:$false
```

Rollback by hand at any time: `Disable-NetFirewallRule -Group 'NemesIIS origin lock-down'` and
`Enable-NetFirewallRule -Name 'IIS-WebServerRole-HTTP-In-TCP','IIS-WebServerRole-HTTPS-In-TCP'`.

Notes:

- If firewall rules come from Group Policy, local rules may be ignored (rule merging disabled) or
  overwritten. Make the change in the GPO instead: `-PolicyStore '<domain>\<GPO name>'`.
- Windows Server 2008 R2 and older have no `New-NetFirewallRule`. Equivalent:
  `netsh advfirewall firewall add rule name="NemesIIS allow HTTPS from edge" dir=in action=allow protocol=TCP localport=443 remoteip=10.0.0.11,10.0.0.12`
  and `netsh advfirewall firewall set rule name="World Wide Web Services (HTTPS Traffic-In)" new enable=no`.
- This restricts reachability. It does not stop an exploit that arrives **through** the edge:
  that is what the edge rules, the vendor mitigations and replacement are for.

## 5. What to look for in firewall and proxy logs

Pull logs for every web server address from **8 Dec 2026** (the patch release date; for
internet-facing servers go back further if retention allows, since first exploitation dates are
not established in our sources). Treat a hit as a lead for RUNBOOK part 4, not as proof.

| Look for | Why |
|---|---|
| **Any connection, either direction, with `198.211.104.54`** | Address published by Huntress for this campaign (medium confidence, ref_docs/sources.md). One indicator; attackers rotate infrastructure, so absence means little |
| **New outbound connections from web servers after 8 Dec**: destinations never seen in the previous 30 days, especially direct-to-IP 80/443/8080/8443, high ports, or to hosting providers | Payload download, beacon, miner pool |
| Outbound from web servers on 445, 3389, 5985/5986, 22, 21, 25 | Lateral movement, exfiltration, spam |
| Outbound DNS from web servers to anything but the internal resolvers; bursts of failed or very long lookups | Direct-to-resolver C2, DNS tunnelling |
| Web server to domain controller traffic outside the normal ports or at a new volume (LDAP enumeration, 445 to many hosts) | Domain reconnaissance after SYSTEM |
| Web server to other web servers / the rest of the server VLAN on 445, 135, 5985 | Lateral movement |
| **Inbound to the origin's 80/443 from addresses that are not the edge** | The server is reachable around the WAF; those requests saw no edge rule |
| Inbound to 80/443 from many sources, each making a few requests, then moving on | Worm-style scanning (RUNBOOK says the exploit is now wormed) |
| Denied egress from a web server after you applied section 2 | Something on the server tried to call out. Find the process |
| Forward-proxy log: requests from a web server's address, user agent of a script or tool (`curl`, `certutil`, `powershell`, `bitsadmin`), downloads of `.exe`, `.dll`, `.ps1`, `.txt` from raw IPs | Staging |
| Byte counts: a web server sending far more outbound than usual to one destination | Exfiltration |

Join what you find to the IIS logs and the sweep output by time and client address.

## 6. Typical log field names

**Typical, check your version.** These are from general knowledge of the products' common log
formats; names differ between software releases, log-forwarding profiles and SIEM parsers. None
was confirmed against vendor documentation today. Verify against one real log line before
writing a parser.

### Palo Alto Networks (PAN-OS syslog, comma-separated; names as used in documentation and custom log formats)

| Meaning | Traffic log | Threat log | URL Filtering log |
|---|---|---|---|
| Timestamp | `receive_time`, `time_generated`, `start` | `receive_time`, `time_generated` | `receive_time`, `time_generated` |
| Log type | `type` = `TRAFFIC`, `subtype` (`start`, `end`, `drop`, `deny`) | `type` = `THREAT`, `subtype` (`vulnerability`, `spyware`, `virus`, ...) | `type` = `THREAT`, `subtype` = `url` |
| Source / destination | `src`, `dst`, `natsrc`, `natdst` | same | same |
| Ports | `sport`, `dport`, `natsport`, `natdport` | same | same |
| Zones, rule | `from`, `to`, `rule` | same | same |
| Application, protocol | `app`, `proto` | same | same |
| Action | `action` (`allow`, `deny`, `drop`, `reset-client`, `reset-server`, `reset-both`) | `action` (`alert`, `block`, `reset-*`, `drop`) | `action` (`alert`, `block-url`, `continue`, `override`) |
| Bytes | `bytes`, `bytes_sent`, `bytes_received`, `packets`, `elapsed` | - | - |
| End reason | `session_end_reason` | - | - |
| Threat / URL | - | `threatid`, `severity`, `direction`, `misc` (URL or file name) | `misc` (the URL: host and path), `category`, `http_method`, `user_agent`, `xff`, `referer` |

No HTTP status code is logged. URLs are visible only where traffic is decrypted or is plain HTTP.

### Fortinet FortiGate (syslog, `key=value` pairs)

| Meaning | Key |
|---|---|
| Timestamp | `date`, `time`, `eventtime`, `tz` |
| Log type | `type` (`traffic`, `utm`), `subtype` (`forward`, `local`; `webfilter`, `ips`, `waf`, `virus`), `logid`, `level` |
| Source / destination | `srcip`, `srcport`, `srcintf`, `dstip`, `dstport`, `dstintf` |
| Policy | `policyid`, `policyname` (recent versions) |
| Action | `action` (`accept`, `deny`, `close`, `timeout`, `server-rst`, `client-rst`; in UTM logs `blocked`, `passthrough`), `utmaction` |
| Service, protocol, app | `service`, `proto`, `app`, `appcat` |
| Bytes, duration | `sentbyte`, `rcvdbyte`, `duration` |
| Web / IPS detail (UTM logs) | `hostname`, `url`, `attack`, `severity`, `msg`, `agent`, `httpmethod` |
| Device | `devname`, `devid`, `vd` |

### Generic CEF (ArcSight Common Event Format)

`CEF:0|Vendor|Product|Version|SignatureID|Name|Severity|` followed by `key=value` extension:

| Meaning | CEF key |
|---|---|
| Timestamp | `rt` (receipt time), `start`, `end`; otherwise the syslog header |
| Source / destination | `src`, `spt`, `dst`, `dpt`, `shost`, `dhost` |
| Action / outcome | `act`, `outcome` |
| URL, method | `request`, `requestMethod`, `requestClientApplication` (user agent) |
| Protocol, app | `proto`, `app` |
| Bytes | `in`, `out` |
| Direction | `deviceDirection` |
| Vendor-specific | `cs1`..`cs6` with `cs1Label`..., `cn1`..`cn3` with labels |

## 7. Confidence and caveats

Confirmed against documentation on 15 Dec 2026:

| Item | Page |
|---|---|
| `New-NetFirewallRule` parameters used here (`-Name`, `-DisplayName`, `-Description`, `-Group`, `-Direction`, `-Action`, `-Protocol`, `-LocalPort`, `-RemoteAddress` and its accepted formats, `-Profile`, `-Enabled` taking the strings True / False, `-PolicyStore`) | <https://learn.microsoft.com/en-us/powershell/module/netsecurity/new-netfirewallrule> |
| The 198.211.104.54 indicator, the 8 Dec date, privilege-escalation tooling | this project's RUNBOOK.md and ref_docs/sources.md (Huntress and Microsoft, medium confidence) |

From general knowledge, **must be tested**:

- The PowerShell as a whole: it was not run. In particular the rollback scheduled task (quoting
  of the `-Argument` string) and the step 0 listing script. Run them on a test server first.
- The internal names of the built-in IIS rules (`IIS-WebServerRole-HTTP-In-TCP`,
  `IIS-WebServerRole-HTTPS-In-TCP`). The step 0 listing shows the real names on your server; use
  those.
- "Block rules override allow rules", "no rule ordering" and "takes effect immediately without a
  reboot" are long-standing Windows Firewall behaviour but were not on the page read today.
  Already-established connections may persist until they close.
- The `netsh advfirewall` equivalents.
- Source-address behaviour of each edge product (table in section 1) and the AD port list.
- Every field name in section 6.
- The egress allow-list is a starting template. Each environment has flows nobody remembers;
  the allow-and-log week is how you find them.

Limits: network controls reduce who can send the exploit and what an intruder can do next. They
do not fix the server. A request that arrives through an allowed path is still processed by
vulnerable code.
