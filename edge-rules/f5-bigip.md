# F5 BIG-IP: iRule, LTM policy, Advanced WAF signature, origin lock-down and logs

For virtual servers in front of unpatched IIS. Rule IDs (NEM-1 .. NEM-7) are defined in
[README.md](README.md). Not tested on a live BIG-IP. Section (e) says what was confirmed in F5
documentation on 15 Dec 2026 and what was not.

**Precondition:** the virtual server must terminate TLS and have an HTTP profile. A
Performance (Layer 4) / FastL4 virtual server, or TLS pass-through, sees no URLs: none of the
rules below can run, and the client's HTTP/2 goes straight to IIS.

## (a) The rules

### Option 1 (recommended): iRule

Works on LTM alone, no WAF licence. One iRule, switchable between log-only and block, optional
rules on their own switches.

```tcl
# nemesiis_edge
# Owner: <team>          Review / remove by: <date>
# IIS December 2026: CVE-2026-142748 request shapes. Log first, then block.
when RULE_INIT {
    # Core rules NEM-1..NEM-6:  0 = log only, 1 = log and answer 403
    set static::nem_block_core 0
    # Optional rules:           0 = off, 1 = log only, 2 = log and answer 403
    set static::nem_opt_cookieless_s 0   ;# NEM-1S  /(S(  breaks cookieless-session apps
    set static::nem_opt_shortname 0      ;# NEM-7   ~digit, noisy
    # How many times to percent-decode the copy used for matching
    set static::nem_decode_passes 2
}

when HTTP_REQUEST priority 50 {
    set nem_hits ""
    set nem_block 0

    # As sent by the client, lower-cased
    set raw_uri   [string tolower [HTTP::uri]]
    set raw_path  [string tolower [HTTP::path]]
    set raw_query [string tolower [HTTP::query]]

    # Percent-decoded copies (catches %28, %2f, %5c and mixed encodings)
    set dec_path  $raw_path
    set dec_query $raw_query
    for { set i 0 } { $i < $static::nem_decode_passes } { incr i } {
        set dec_path  [string tolower [URI::decode $dec_path]]
        set dec_query [string tolower [URI::decode $dec_query]]
    }

    # NEM-1  ASP.NET cookieless markers (A( (F( (X(
    if { ($dec_path contains "/(a(") or ($dec_path contains "/(f(") or ($dec_path contains "/(x(") } {
        append nem_hits "NEM-1,"
        if { $static::nem_block_core } { set nem_block 1 }
    }
    # NEM-2  a path segment of three or more dots, or %2e%2e%2e
    if { [regexp {[/\\]\.{3,}(?:[/\\]|$)} $dec_path] or ($raw_uri contains "%2e%2e%2e") } {
        append nem_hits "NEM-2,"
        if { $static::nem_block_core } { set nem_block 1 }
    }
    # NEM-3  winsxs
    if { ($dec_path contains "winsxs") or ($dec_query contains "winsxs") } {
        append nem_hits "NEM-3,"
        if { $static::nem_block_core } { set nem_block 1 }
    }
    # NEM-4  encoded Unicode quotes U+2018/2019/201C/201D and separators U+2028/2029
    if { [regexp {%e2%80%(?:9[89cd]|a[89])} $raw_uri] } {
        append nem_hits "NEM-4,"
        if { $static::nem_block_core } { set nem_block 1 }
    }
    # NEM-5  path ending /.. followed by a query string, or %2e%2e
    if { ($raw_uri contains "/..?") or ($raw_uri contains "%2e%2e") or
         (($dec_path ends_with "/..") and ($raw_query ne "")) } {
        append nem_hits "NEM-5,"
        if { $static::nem_block_core } { set nem_block 1 }
    }
    # NEM-6  externalsource in the query string
    if { $dec_query contains "externalsource" } {
        append nem_hits "NEM-6,"
        if { $static::nem_block_core } { set nem_block 1 }
    }
    # NEM-1S optional: cookieless session marker
    if { $static::nem_opt_cookieless_s and ($dec_path contains "/(s(") } {
        append nem_hits "NEM-1S,"
        if { $static::nem_opt_cookieless_s == 2 } { set nem_block 1 }
    }
    # NEM-7 optional: 8.3 short-name probe
    if { $static::nem_opt_shortname and [regexp {~[0-9]} $dec_path] } {
        append nem_hits "NEM-7,"
        if { $static::nem_opt_shortname == 2 } { set nem_block 1 }
    }

    if { $nem_hits ne "" } {
        set nem_hits [string trimright $nem_hits ","]
        set nem_action [expr { $nem_block ? "block" : "log" }]
        log local0.warning "NEMESIIS rule=$nem_hits action=$nem_action client=[IP::client_addr] vs=[virtual name] host=[HTTP::host] method=[HTTP::method] uri=[HTTP::uri]"
        if { $nem_block } {
            HTTP::respond 403 content "Forbidden" noserver "Connection" "close" "Cache-Control" "no-store"
            return
        }
    }
}

# Log-only mode: record what the origin answered to a flagged request.
when HTTP_RESPONSE priority 50 {
    if { [info exists nem_hits] && ($nem_hits ne "") } {
        log local0.warning "NEMESIIS-RESP rule=$nem_hits client=[IP::client_addr] vs=[virtual name] origin=[IP::server_addr] origin_status=[HTTP::status]"
    }
}
```

Notes:

- `HTTP::uri` is path plus query, `HTTP::path` excludes the query, `HTTP::query` is the text
  after the first `?`. None is decoded by default; the iRule decodes its own copies.
- `HTTP::respond 403 ...` sends the answer from the BIG-IP; the request never reaches the pool.
  To drop the connection instead, replace that line with `reject`.
- `log local0.` writes to `/var/log/ltm` on the BIG-IP. On a busy or attacked virtual server that
  is too slow and can flood the disk: send the same string with High Speed Logging instead
  (`set hsl [HSL::open -proto UDP -pool <syslog_pool>]` once per connection, then
  `HSL::send $hsl "<134>..."`), general knowledge, test it.
- Attach: Local Traffic > Virtual Servers > (virtual server) > Resources > iRules > Manage, or
  `tmsh modify ltm virtual <vs> rules { nemesiis_edge }` (this replaces the list: include the
  iRules already attached).
- Two regular expressions run only when the cheaper checks need them. If CPU is a concern,
  measure with `tmsh show ltm rule nemesiis_edge` (timing must be enabled on the rule).

### Option 2: LTM policy (no iRule), reduced coverage

An LTM policy can match substrings of the URI and log or reset, but it cannot loop-decode or use
regular expressions, so it covers the plain forms only. Offered because some teams do not allow
iRules. General-knowledge syntax, **not confirmed today, treat as a sketch**:

```
create ltm policy /Common/Drafts/nemesiis_edge strategy first-match requires add { http } controls add { forwarding } rules add {
    nem_core {
        conditions add {
            0 { http-uri path contains case-insensitive values { "/(a(" "/(f(" "/(x(" "/.../" "winsxs" "%2e%2e" } }
        }
        actions add {
            0 { log write message "NEMESIIS rule=NEM-core action=block" }
            1 { forward reset }
        }
        ordinal 1
    }
}
publish ltm policy /Common/Drafts/nemesiis_edge
```

For log-only, leave out the `forward reset` action. Add a second rule on `http-uri query-string`
for `externalsource`. Build it in the GUI (Local Traffic > Policies) and let the GUI write the
syntax; do not paste the block above unverified.

### Option 3: Advanced WAF / ASM user-defined attack signatures

Security > Options > Application Security > Attack Signatures > Create. Signature Type
**Request**. One signature per pattern keeps the logs readable. Rules, in F5 signature syntax
(`uricontent` matches the URI including the query string; `objonly` restricts it to the path;
`nocase` makes it case-insensitive):

| ID | Signature rule |
|---|---|
| NEM-1 | `uricontent:"/(x("; nocase; objonly;` and the same for `/(a(` and `/(f(` |
| NEM-1S (optional) | `uricontent:"/(s("; nocase; objonly;` |
| NEM-2 | `uricontent:"/.../"; nocase; objonly;` and `uricontent:"%2e%2e%2e"; nocase;` |
| NEM-3 | `uricontent:"winsxs"; nocase;` |
| NEM-4 | `uricontent:"%e2%80%9c"; nocase;` and one each for `%9d`, `%98`, `%99`, `%a8`, `%a9` |
| NEM-5 | `uricontent:"/..?"; nocase;` and `uricontent:"%2e%2e"; nocase;` |
| NEM-6 | `uricontent:"externalsource"; nocase;` |

Put them in a dedicated signature set (for example "NemesIIS Dec 2026") and assign the set to the
policies of the affected applications only. F5 never updates user-defined signatures: they are
yours to maintain and to remove. Whether `uricontent` is evaluated before or after ASM's own URL
normalization is not something we confirmed; add the encoded forms as shown and test both.

## (b) Log-only first

| Mechanism | Log-only setting | Blocking setting |
|---|---|---|
| iRule | `static::nem_block_core 0` (the default above). Optional rules `1` | `static::nem_block_core 1`. Optional rules `2`. Editing the iRule applies to new connections |
| LTM policy | no `forward reset` action | add it |
| Advanced WAF / ASM | New signatures start in **staging**: matches are reported, not enforced. In addition the policy's Enforcement Mode can be **Transparent** (nothing is blocked, everything is logged) | Enforce the signature (take it out of staging), make sure the set has Block ticked, and the policy Enforcement Mode is **Blocking**. Then Apply Policy |

What to look at before switching:

1. `grep NEMESIIS /var/log/ltm` (or the SIEM). Group by `client` and `rule`.
2. The `NEMESIIS-RESP` lines: `origin_status=200` (or any 2xx) to a NEM-1..NEM-6 hit means IIS
   processed an exploit-shaped request. That is RUNBOOK part 4, not tuning.
3. Hits with a real user's address, a normal browser user agent and a normal page flow: a false
   positive candidate. Find the application owner before enabling block.
4. For ASM: Security > Event Logs > Application > Requests, filter on the signature names; the
   staging suggestions in Traffic Learning show which signatures matched and how often.
5. One full business cycle.

## (c) Origin lock-down

The BIG-IP rule protects only connections that pass through the virtual server.

- **Which addresses does the origin see?** With SNAT Auto Map, the egress floating self IP; with
  a SNAT pool, the pool addresses; with no SNAT, the real client addresses (then the origin
  cannot allow-list by source and you must filter on the network path instead). **Health
  monitors come from the non-floating self IP of each unit.** Allow-list both the SNAT addresses
  and every unit's self IP on the origin, or the pool members go down.
- Restrict TCP 80/443 on the origin to those addresses: network firewall rule, plus Windows
  Firewall on the origin itself ([firewall.md](firewall.md) has the exact PowerShell).
- Put the origins in a VLAN that is routed only through the BIG-IP, where the design allows it.
- Optional and stronger: a Server SSL profile with a client certificate, and IIS requiring that
  certificate. Then a host that gets onto the server VLAN still cannot talk to IIS.
- CVE-2026-105519 has no pattern rule. If the application does not need to be public, add an
  address allow-list on the virtual server (an iRule `IP::client_addr` data-group check or an AFM
  rule) or put APM in front so only authenticated users reach it.

### No HTTP/2 or HTTP/3 to the origin (IIS2Bleed)

- By default an HTTP/2 profile applies to the client side only, and the BIG-IP talks HTTP/1.1 to
  pool members. Server-side HTTP/2 exists only where someone enabled **HTTP MRF Router** on the
  virtual server and set **HTTP/2 Profile (Server)** (BIG-IP 14.1 and later).
- Check every virtual server in front of unpatched IIS: Local Traffic > Virtual Servers >
  (virtual server) > Configuration: Advanced: HTTP MRF Router must be unticked and HTTP/2 Profile
  (Server) must be None. Through the API, see section (d).
- BIG-IP's HTTP/3 support is client-side (general knowledge).
- A FastL4 or TLS pass-through virtual server passes the client's HTTP/2 to IIS untouched.
  Convert it to a standard virtual server with client-side TLS termination, or treat the origin
  as directly exposed.

## (d) Getting logs out

### What exists and where

| Source | Where it lands | Format |
|---|---|---|
| iRule `log local0.` | `/var/log/ltm` (rotated `ltm.1`, `ltm.2.gz` ...), and remote syslog if configured | syslog line; our own `key=value` payload |
| Request Logging profile | a pool of syslog servers (it has no local file) | whatever template you write |
| Advanced WAF / ASM | on-box request log (limited size, GUI) and/or a remote logging profile | CSV, key-value pairs, CEF (ArcSight), or BIG-IQ |

### Fields: the iRule's own log lines

A line looks like (syslog header first, then the text the iRule wrote):

```
Dec 15 10:11:12 bigip1 warning tmm[12345]: Rule /Common/nemesiis_edge <HTTP_REQUEST>: NEMESIIS rule=NEM-1,NEM-2 action=log client=203.0.113.9 vs=/Common/vs_app1_443 host=app1.example.com method=GET uri=/(X(1))/a/.../b?x=1
```

| Meaning | Field |
|---|---|
| Timestamp | the syslog header (no year, device local time, unless the syslog format was changed) |
| Client IP | `client` |
| Request host | `host` |
| URI (path + query) | `uri`, always last on the line, so parse it as "rest of line". Split at the first `?` for path and query |
| Status to client | 403 if `action=block`; otherwise equal to `origin_status` on the matching `NEMESIIS-RESP` line |
| Origin status | `origin_status` on the `NEMESIIS-RESP` line (join on `client`, `vs` and time) |
| Action | `action` (`log` or `block`) |
| Rule | `rule` (comma-separated IDs) |

### Fields: Request Logging profile (all requests, not just hits)

Use this to get every request for the investigation window, not only the ones a rule flagged.
Template parameters documented by F5:

| Meaning | Parameter |
|---|---|
| Timestamp | `$DATE_NCSA`. F5's table also lists other `DATE_*` and `TIME_*` parts (including UNIX time and milliseconds); take the exact names from the F5 page for your version |
| Client IP | `$CLIENT_IP` (and `$CLIENT_PORT`) |
| Request host | the Host header, referenced as `${Host}` (header-reference syntax, see (e)); `$VIRTUAL_NAME`, `$VIRTUAL_IP` |
| URI | `$HTTP_URI`; request line `$HTTP_REQUEST` |
| Path | `$HTTP_PATH` |
| Query string | `$HTTP_QUERY` |
| Status | `$HTTP_STATCODE` (response-side template only) |
| Origin | `$SERVER_IP`, `$SERVER_PORT`, `$VIRTUAL_POOL_NAME` |
| Other | `$HTTP_METHOD`, `$HTTP_VERSION`, `$RESPONSE_MSECS`, `$RESPONSE_SIZE`, `$SNAT_IP` |

There is **one status**, the one sent to the client. BIG-IP has no separate "origin status"
parameter; they differ only when the BIG-IP itself answers (as our iRule's 403 does). There is
no "action" parameter either: that comes from the iRule line or from ASM.

Suggested response template (one line, key=value):

```
ts="$DATE_NCSA" client_ip=$CLIENT_IP vs=$VIRTUAL_NAME host="${Host}" method=$HTTP_METHOD path="$HTTP_PATH" query="$HTTP_QUERY" status=$HTTP_STATCODE server_ip=$SERVER_IP ms=$RESPONSE_MSECS
```

Create it under Local Traffic > Profiles > Other > Request Logging, point it at a pool of syslog
servers, then select it on the virtual server (Configuration: Advanced > Request Logging
Profile).

### Fields: Advanced WAF / ASM remote logging

Security > Event Logs > Logging Profiles > (profile) > Application Security: Storage Destination
Remote Storage, Logging Format one of Comma-Separated Values, Key-Value Pairs, Common Event
Format (ArcSight) or BIG-IQ; protocol TCP (default), TCP-RFC3195 or UDP; default port 514. Set
Request Type to "All requests" for the investigation window, or "Illegal requests" for steady
state. Key names in key-value and CSV formats:

| Meaning | Key | Confirmed today? |
|---|---|---|
| Timestamp | `date_time` | Yes (third-party parser docs and F5 community) |
| Client IP | `ip_client` | Yes (same) |
| XFF client | `x_forwarded_for_header_value` | No |
| Request host | none as its own key; it is inside `request` (the raw request with headers) | No |
| Path | `uri` | Yes (same) |
| Query string | `query_string` | No |
| Status | `response_code` | No |
| Origin status | none | - |
| Action | `request_status`, values `passed`, `alerted`, `blocked` | No |
| Rule | `sig_ids`, `sig_names`, `violations`, `attack_type`, `policy_name`, `support_id` | `violations`, `policy_name` yes; others no |

The keys marked "No" are from general knowledge of the ASM storage format. Send one test request
through and read the actual line before coding against them.

### iControl REST: what is useful, read-only

Authenticate with a token (`POST /mgmt/shared/authn/login`, then header `X-F5-Auth-Token`), using
an account with the **Auditor** role (read-only). All GET:

| Question | Endpoint |
|---|---|
| Which virtual servers exist, with their iRules, policies and profiles | `/mgmt/tm/ltm/virtual?expandSubcollections=true` (look at `rules`, `policiesReference`, `profilesReference`, `sourceAddressTranslation`, `pool`) |
| iRule source | `/mgmt/tm/ltm/rule` and `/mgmt/tm/ltm/rule/~Common~nemesiis_edge` |
| LTM policies | `/mgmt/tm/ltm/policy?expandSubcollections=true` |
| Pools and members (the origins) | `/mgmt/tm/ltm/pool?expandSubcollections=true` |
| HTTP/2 profiles; is server-side HTTP/2 possible | `/mgmt/tm/ltm/profile/http2`, and the virtual server's own properties for the MRF router flag |
| Request logging profiles | `/mgmt/tm/ltm/profile/request-log` |
| ASM policies and enforcement mode | `/mgmt/tm/asm/policies` (field `enforcementMode`) |
| User-defined signatures | `/mgmt/tm/asm/signatures?$filter=isUserDefined eq true` |
| Security logging profiles | `/mgmt/tm/security/log/profile` |
| Software version | `/mgmt/tm/sys/version` |

**Logs are not retrievable through iControl REST in any supported, read-only way.** Plainly:

- `/var/log/ltm` (where the iRule writes) has no log-query endpoint. The only REST way to read
  it is to run a shell command through `/mgmt/tm/util/bash`, which needs an administrator, is
  not read-only, and should not be used for audit.
- ASM's on-box request log can be read at `/mgmt/tm/asm/events/requests` (OData `$filter`,
  `$top`, `$select`). It exists, but it is a small rolling store meant for the GUI, the community
  reports version-dependent filter behaviour, and it holds only what the local logging profile
  kept. Treat it as a spot check.
- The supported routes for getting request logs off a BIG-IP are: **remote syslog / High Speed
  Logging** to a collector or SIEM (iRule HSL, Request Logging profile, ASM remote logging
  profile); **BIG-IQ**; **Telemetry Streaming** (check its current support status before
  building on it); or copying the files in `/var/log/` with scp for a one-off.
- Whatever was not being logged before today cannot be recovered. If no Request Logging profile
  or remote logging existed on 8 Dec, the BIG-IP has no record of those requests; the IIS logs on
  the origin are then the only source.

## (e) Confidence and caveats

Confirmed against F5 documentation on 15 Dec 2026:

| Item | Page |
|---|---|
| `HTTP::uri` syntax, valid in `HTTP_REQUEST`, `-normalized` option, `HTTP::path` excludes the query | <https://clouddocs.f5.com/api/irules/HTTP__uri.html> |
| `URI::decode <uri>` | <https://clouddocs.f5.com/api/irules/URI__decode.html> |
| `HTTP::respond` syntax, `noserver` after content, valid events | <https://clouddocs.f5.com/api/irules/HTTP__respond.html> |
| Request Logging parameter names (`CLIENT_IP`, `HTTP_URI`, `HTTP_PATH`, `HTTP_QUERY`, `HTTP_STATCODE` response-only, `SERVER_IP`, `VIRTUAL_NAME`, `DATE_NCSA`, `RESPONSE_MSECS` ...), header reference example `${User-agent}`, how to attach | <https://techdocs.f5.com/en-us/bigip-16-0-0/external-monitoring-of-big-ip-systems-implementations/configuring-request-logging.html> |
| ASM remote logging formats (CSV, Key-Value Pairs, CEF ArcSight, BIG-IQ), protocols, port 514 | <https://techdocs.f5.com/en-us/bigip-17-5-0/big-ip-asm-implementations/logging-application-security-events.html> |
| Signature syntax `uricontent:"/manage/"; nocase; objonly;`, GUI path, new signatures go into staging, F5 does not update user-defined signatures | <https://techdocs.f5.com/en-us/bigip-14-1-0/big-ip-asm-attack-and-bot-signatures-14-1-0/writing-custom-attack-signatures.html> and the Signature Syntax chapter of the same manual |
| Server-side HTTP/2 requires HTTP MRF Router and HTTP/2 Profile (Server) | <https://techdocs.f5.com/en-us/bigip-15-0-0/big-ip-http2-full-proxy-configuration/http2-full-proxy-configuring.html> |
| Without it, the HTTP/2 profile is client-side and pool traffic is HTTP/1.1 | older manual, <https://techdocs.f5.com/kb/en-us/products/big-ip-aam/manuals/product/bigip-acceleration-implementations-13-0-0/9.html> (via search summary) |

From general knowledge or community posts, **must be tested**:

- The iRule as a whole. It was written carefully but never loaded: check it in the iRule editor
  (it validates on save) and on a test virtual server. In particular the two `regexp` patterns,
  the `contains` / `ends_with` operators inside the compound conditions, and `log local0.warning`.
- F5's page lists an odd valid-event value for `URI::decode` (`GLOBAL_GTM`) while its own example
  uses it in `HTTP_REQUEST`; assumed usable there.
- Variables are per connection. On an HTTP/2 client-side connection with concurrent streams the
  `NEMESIIS-RESP` line could in theory pair with the wrong request. Use the Request Logging
  profile as the authoritative status source.
- The LTM policy block (option 2): sketch only.
- `${Host}` as the Request Logging header reference (F5 shows `${User-agent}`).
- ASM keys `query_string`, `response_code`, `request_status` and its values,
  `x_forwarded_for_header_value`, `sig_ids`, `sig_names`, `support_id`: not found in an F5 page
  today. F5's full storage-format reference could not be retrieved.
- Whether `uricontent` sees the raw or the normalized URI.
- iControl REST: the endpoints are the long-standing collection paths but only
  `/mgmt/tm/asm/events/requests` was looked at today, and only in F5 community threads. The
  Auditor role's REST access and the `isUserDefined` filter are unconfirmed. The name of the
  virtual-server property that shows HTTP MRF Router in tmsh / REST is unconfirmed: check one
  virtual server in the GUI and compare its REST output.
- Transparent / Blocking enforcement mode and signature staging behaviour are standard ASM
  concepts stated from general knowledge.
- HSL example, self-IP / SNAT source behaviour for monitors, HTTP/3 being client-side only.
- Telemetry Streaming's support status.

Limits of the approach: published shapes only; raw (unencoded) UTF-8 quote bytes are not matched
by NEM-4; nothing here addresses CVE-2026-105519 beyond restricting who can reach the virtual
server.
