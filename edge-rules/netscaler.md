# Citrix ADC / NetScaler: responder policies, AppFW alternative, origin lock-down and logs

For load balancing or content switching virtual servers in front of unpatched IIS. Rule IDs
(NEM-1 .. NEM-7) are defined in [README.md](README.md). Not tested on a live appliance. Section
(e) says what was confirmed in NetScaler documentation on 15 Dec 2026 and what was not.

**Precondition:** the virtual server must be of type HTTP or SSL (TLS terminated on the ADC). An
SSL_BRIDGE or TCP virtual server sees no URLs, none of the policies below can run, and the
client's HTTP/2 goes straight to IIS.

## (a) The rules

### How NetScaler expressions treat encoding: read this first

- The text object behind `HTTP.REQ.URL` (and `.PATH`, `.QUERY`) has text mode **URLENCODED by
  default**: text operations such as `CONTAINS` run **after** `%HH` (and `%uHHHH`) sequences are
  translated. So `HTTP.REQ.URL.PATH.CONTAINS("/(x(")` already matches `/%28x%28`.
- The same default means a literal search for `%2e%2e` or `%E2%80%9C` does **not** work unless
  you turn decoding off for that test with `SET_TEXT_MODE(NOURLENCODED)`.
- `SET_TEXT_MODE(IGNORECASE)` makes the following text operations case-insensitive.
- `URL_RESERVED_CHARS_SAFE` and `HTTP_URL_SAFE` are **output encoders** (they percent-encode
  unsafe characters), not decoders. They are for writing the URL into a log line or a response
  safely. Do not use them in the match.

### Policy expressions per rule

| ID | Expression |
|---|---|
| NEM-1 | `HTTP.REQ.URL.PATH.SET_TEXT_MODE(IGNORECASE).CONTAINS("/(a(") \|\| HTTP.REQ.URL.PATH.SET_TEXT_MODE(IGNORECASE).CONTAINS("/(f(") \|\| HTTP.REQ.URL.PATH.SET_TEXT_MODE(IGNORECASE).CONTAINS("/(x(")` |
| NEM-1S (optional) | `HTTP.REQ.URL.PATH.SET_TEXT_MODE(IGNORECASE).CONTAINS("/(s(")` |
| NEM-2 | `HTTP.REQ.URL.PATH.CONTAINS("/...") \|\| HTTP.REQ.URL.SET_TEXT_MODE(NOURLENCODED).SET_TEXT_MODE(IGNORECASE).CONTAINS("%2e%2e%2e")` |
| NEM-3 | `HTTP.REQ.URL.SET_TEXT_MODE(IGNORECASE).CONTAINS("winsxs")` |
| NEM-4 | `HTTP.REQ.URL.SET_TEXT_MODE(NOURLENCODED).SET_TEXT_MODE(IGNORECASE).REGEX_MATCH(re/%e2%80%(9[89cd]\|a[89])/)` |
| NEM-5 | `(HTTP.REQ.URL.PATH.ENDSWITH("/..") && HTTP.REQ.URL.QUERY.LENGTH.GT(0)) \|\| HTTP.REQ.URL.SET_TEXT_MODE(NOURLENCODED).SET_TEXT_MODE(IGNORECASE).CONTAINS("%2e%2e")` |
| NEM-6 | `HTTP.REQ.URL.QUERY.SET_TEXT_MODE(IGNORECASE).CONTAINS("externalsource")` |
| NEM-7 (optional) | `HTTP.REQ.URL.PATH.REGEX_MATCH(re/~[0-9]/)` |

(The `\|` in the table is a plain `|`; it is escaped only so the table renders.)

NEM-2 uses `CONTAINS("/...")`, which is slightly wider than "a segment of three or more dots
followed by `/` or `\`": it also matches a segment that merely starts with three dots. That
avoids putting a backslash inside a quoted CLI expression, where the escaping rules differ by
build. Legitimate paths beginning a segment with `...` are rare; the log-only phase will show.

### Configuration, log-only

One policy per rule ID, so the hit counters and log lines say which pattern fired. Two message
actions per rule, so the log line always states the action truthfully.

```
enable ns feature RESPONDER

# What a blocked client receives
add responder action nem_act_403 respondwith "\"HTTP/1.1 403 Forbidden\r\nConnection: close\r\nContent-Length: 0\r\n\r\n\""

# Log lines (repeat the pair for each rule ID, changing the name and the rule= text)
add audit messageaction nem_log_1 WARNING "\"NEMESIIS rule=NEM-1 action=log client=\" + CLIENT.IP.SRC + \" vip=\" + CLIENT.IP.DST + \" host=\" + HTTP.REQ.HOSTNAME + \" method=\" + HTTP.REQ.METHOD + \" url=\" + HTTP.REQ.URL.HTTP_URL_SAFE"
add audit messageaction nem_blk_1 WARNING "\"NEMESIIS rule=NEM-1 action=block client=\" + CLIENT.IP.SRC + \" vip=\" + CLIENT.IP.DST + \" host=\" + HTTP.REQ.HOSTNAME + \" method=\" + HTTP.REQ.METHOD + \" url=\" + HTTP.REQ.URL.HTTP_URL_SAFE"

# Policy in log-only form: built-in action NOOP plus a log action
add responder policy nem_pol_1 "HTTP.REQ.URL.PATH.SET_TEXT_MODE(IGNORECASE).CONTAINS(\"/(a(\") || HTTP.REQ.URL.PATH.SET_TEXT_MODE(IGNORECASE).CONTAINS(\"/(f(\") || HTTP.REQ.URL.PATH.SET_TEXT_MODE(IGNORECASE).CONTAINS(\"/(x(\")" NOOP -logAction nem_log_1 -comment "NEM-1 IIS Dec 2026. Owner: TEAM. Review: YYYY-MM-DD"

# ... nem_pol_2 .. nem_pol_6 the same way, each with its own expression and message actions

# Bind to each virtual server in front of unpatched IIS. NEXT = keep evaluating later policies.
bind lb vserver vs_app1_443 -policyName nem_pol_1 -priority 110 -gotoPriorityExpression NEXT -type REQUEST
bind lb vserver vs_app1_443 -policyName nem_pol_2 -priority 120 -gotoPriorityExpression NEXT -type REQUEST

# User-defined audit messages must be allowed into the audit log
set audit syslogParams -userDefinedAuditlog YES

save ns config
```

For a content switching setup bind to the `cs vserver` instead (`bind cs vserver ...`), so the
policy runs before a target is chosen. Do not bind globally unless every application behind the
appliance is in scope.

### Switching a rule to block

```
set responder policy nem_pol_1 -action nem_act_403 -logAction nem_blk_1
save ns config
```

Back to log-only: `set responder policy nem_pol_1 -action NOOP -logAction nem_log_1`. Built-in
alternatives to a 403 are `RESET` (TCP reset) and `DROP` (silent).

### Alternative: Web App Firewall (AppFW) deny URL and start URL

Where the appliance is licensed for Web App Firewall and the application already has a profile:

- **Deny URL** check: add the patterns as deny-URL regular expressions on the profile and set the
  check's actions to `log stats` (log-only) first, then `block log stats`.

  ```
  bind appfw profile <profile> -denyURL "[(][AaFfXx][(]"
  set appfw profile <profile> -denyURLAction log stats
  ```

- **Start URL** check with URL closure is the stronger, allow-list form (only URLs the
  application actually links to are accepted). It needs a learning period and the application
  owner; it is not an emergency change.
- AppFW can run a profile with all actions set to log only: that is its monitor mode.

The AppFW route gives CEF logs with a real `act=` field (section (d)). The responder route works
on every edition and is quicker to deploy. Both can coexist.

## (b) Log-only first

Deploy exactly as in (a): action `NOOP`, `-logAction` set, `-gotoPriorityExpression NEXT`.
Nothing is blocked; each match writes one line.

What to look at before switching:

1. Hit counters: `show responder policy nem_pol_1` (Hits and Undef Hits) or
   `stat responder policy`. **Undef hits above zero mean the expression failed to evaluate** for
   some requests; fix that before relying on the policy.
2. The log lines: `shell`, then `grep NEMESIIS /var/log/ns.log` (older days in
   `/var/log/ns.log.N.gz`). Group by `client` and `rule`.
3. What IIS answered to those requests: the responder line is written at request time and has no
   status. Join on client address and time to NetScaler Web Logging (section (d)) or to the IIS
   log on the origin. A 2xx to a NEM-1..NEM-6 hit is RUNBOOK part 4.
4. Hits from real users (normal browser, normal page flow, known addresses): false positive
   candidates. NEM-1 hits on `(A(` or `(F(` mean the application uses cookieless forms-auth or
   anonymous ID.
5. One full business cycle. Then switch NEM-1..NEM-6 to block; leave NEM-1S and NEM-7 in log-only
   until separately reviewed.

## (c) Origin lock-down

- The origin sees connections from the appliance's **SNIP** (subnet IP) addresses unless USIP
  (use source IP) mode is on. Monitors also come from a SNIP. Allow-list every SNIP that can
  reach the server subnet (both nodes of an HA pair share the floating SNIPs), and nothing else,
  on TCP 80/443: network firewall plus Windows Firewall on the origin
  ([firewall.md](firewall.md)).
- If USIP is on, the origin sees real client addresses and cannot allow-list by source: enforce
  on the network path (origin reachable only through the appliance's VLAN), or turn USIP off for
  those services and pass the client address in `X-Forwarded-For` instead (application impact:
  test).
- Optional and stronger: bind a client certificate to the SSL service / service group and make
  IIS require it.
- CVE-2026-105519 has no pattern rule. If the application does not need to be public, restrict
  the virtual server: a responder policy with
  `CLIENT.IP.SRC.IN_SUBNET(203.0.113.0/24).NOT` and action `RESET` (or `nem_act_403`) at a low
  priority number, or NetScaler Gateway / AAA authentication in front.

### No HTTP/2 or HTTP/3 to the origin (IIS2Bleed)

- Server-side HTTP/2 needs **two** things: the global parameter and an HTTP profile with HTTP/2
  enabled bound to the service. The global parameter is OFF by default, and with it off HTTP/2
  is not used to servers even if a profile enables it.

  ```
  show ns httpParam                      # expect "HTTP/2 server side: OFF"
  set ns httpParam -HTTP2Serverside OFF  # if it was ON and nothing needs it
  ```

- If the global switch must stay ON for another application (gRPC), make sure the services in
  front of unpatched IIS use an HTTP profile with `-http2 DISABLED`.
- HTTP/3 on NetScaler is a client-side (front-end) feature (general knowledge).
- Clients can keep HTTP/2 to the virtual server.

## (d) Getting logs out

### What exists and where

| Source | Where it lands | Format |
|---|---|---|
| Responder `-logAction` (audit message action) | `/var/log/ns.log` on the appliance; external syslog servers if an audit syslog action/policy is configured (set `-userDefinedAuditlog YES` on that syslog action too) | syslog line with our own `key=value` payload |
| Web App Firewall | `/var/log/ns.log` by default; can be split to its own file or sent to syslog | native format, or **CEF** when enabled |
| NetScaler Web Logging (NSWL) | a separate client program on a Windows / Linux host pulls per-request records from the appliance and writes files | W3C extended (default), NCSA, or custom |

### Fields: responder log lines (ours)

```
Dec 15 10:11:12 <local0.warn> 10.0.0.5 12/15/2026:10:11:12 GMT ns1 0-PPE-1 : default RESPONDER Message 4711 0 :  "NEMESIIS rule=NEM-1 action=log client=203.0.113.9 vip=198.51.100.10 host=app1.example.com method=GET url=/(X(1))/a?x=1"
```

(Header layout is illustrative; the payload inside the quotes is what the message action builds.)

| Meaning | Field |
|---|---|
| Timestamp | the `MM/DD/YYYY:HH:MM:SS GMT` stamp in the line (also the syslog header time) |
| Client IP | `client` |
| Request host | `host` |
| URL (path + query) | `url`, last on the line; percent-encoded by `HTTP_URL_SAFE`. Split at the first `?` |
| Status to client | not in this line. 403 if `action=block`; otherwise from NSWL or the IIS log |
| Origin status | not available here |
| Action | `action` (`log` or `block`) |
| Rule | `rule` |

### Fields: Web App Firewall CEF

Enable: `set appfw settings CEFLogging on` (off by default). Line layout: syslog prefix (date,
time, facility tag, appliance IP), then
`CEF:0|Citrix|NetScaler|<build>|APPFW|<violation name>|<severity>|` and the extension keys:

| Meaning | CEF key |
|---|---|
| Timestamp | syslog prefix at the start of the line (there is no `rt=` key) |
| Client IP | `src` (port `spt`) |
| Request host + path + query | `request` (the request URL) |
| HTTP method | `method` |
| Action | `act` (`blocked`, `not blocked`, `transformed`) |
| Message | `msg` |
| Event ID / HTTP transaction ID | `cn1` / `cn2` |
| Profile | `cs1` |
| PPE, session, severity, year, signature category | `cs2`, `cs3`, `cs4`, `cs5`, `cs6` |
| Status to client, origin status | not present |

Vendor examples contain a typo (`requet=`) and a space after `act=` in places: parse leniently.

### Fields: NetScaler Web Logging (NSWL), all requests

Default format is W3C extended. Read the `#Fields:` line at the top of each file for the exact
tokens; the standard ones are:

| Meaning | W3C token | Custom-format specifier |
|---|---|---|
| Timestamp | `date` `time` | `%t`, `%{format}t` |
| Client IP | `c-ip` | `%a` (remote IPv4), `%h` |
| Virtual server IP | `s-ip` | `%A`, `%V` |
| Request host | **not in the default format** | `%v` (canonical server name); see (e) |
| Path | `cs-uri-stem` | `%U` |
| Query string | `cs-uri-query` | `%q` (with leading `?`) |
| Status to client | `sc-status` | `%s` |
| Origin status | not available | - |
| Action | not available | - |

NSWL only records from when it was set up. If it was not running on 8 Dec there is nothing to
recover from it.

### NITRO API: what is useful, read-only

Base `https://<nsip>/nitro/v1/`. Send `X-NITRO-USER` and `X-NITRO-PASS` headers per request (or
log in once for a `NITRO_AUTH_TOKEN` cookie), using an account bound to the built-in
**read-only** command policy. All GET:

| Question | Endpoint |
|---|---|
| Version / build | `config/nsversion` |
| Load balancing and content switching virtual servers | `config/lbvserver`, `config/csvserver` |
| Everything bound to one virtual server (policies, services) | `config/lbvserver_binding/<name>`, `config/csvserver_binding/<name>` |
| Responder policies, with `hits` | `config/responderpolicy`, `config/responderpolicy/<name>` |
| Where a responder policy is bound | `config/responderpolicy_binding/<name>` |
| Responder actions, message actions | `config/responderaction`, `config/auditmessageaction` |
| Live hit counters | `stat/responderpolicy` (`pipolicyhits`, `pipolicyundefhits`) |
| AppFW profiles and policies | `config/appfwprofile`, `config/appfwpolicy`, `config/appfwprofile_binding/<name>` |
| Server-side HTTP/2 switch, HTTP profiles | `config/nshttpparam`, `config/nshttpprofile` |
| Services (the origins) | `config/service`, `config/servicegroup`, `config/servicegroup_binding/<name>` |
| Syslog configuration | `config/auditsyslogparams`, `config/auditsyslogaction`, `config/auditsyslogpolicy` |

**What NITRO cannot give you:** historic request logs. There is no NITRO resource that queries
`ns.log`, responder log messages, AppFW violations or web-logging records by time, client or URL.
NITRO returns configuration and counters (how many hits), not the requests. Supported routes for
the requests themselves: **audit syslog** to an external collector, **NSWL**, **NetScaler
Console** (formerly ADM) analytics where licensed, or copying `/var/log/ns.log*` from the
appliance with scp. (NITRO also states the Application Firewall API among operations it does not
support in full; use CLI or GUI for AppFW learning data.)

## (e) Confidence and caveats

Confirmed against NetScaler documentation on 15 Dec 2026:

| Item | Page |
|---|---|
| `add responder action <name> <type> (<target> \| <htmlpage>) [-comment] [-responseStatusCode] [-reasonPhrase] [-headers]`; types; the `respondwith` example with an `"HTTP/1.1 ...\r\n\r\n"` string | <https://docs.netscaler.com/en-us/citrix-adc/current-release/appexpert/responder/configuring-responder-action.html> |
| `add responder policy <name> <expression> <action> [<undefaction>]`; `set responder policy <name> [-rule] [-action] [-undefAction]`; built-in `RESET` | <https://docs.netscaler.com/en-us/citrix-adc/current-release/appexpert/responder/configuring-responder-policy.html> |
| `add audit messageaction <name> <logLevel> <stringBuilderExpr> [-logtoNewnslog]`; a responder policy with `NOOP -logAction <name>` | NetScaler docs via site search: <https://developer-docs.netscaler.com/en-us/adc-command-reference-int/current-release/audit/audit-messageaction.html> and <https://docs.netscaler.com/us/en/citrix-adc/current-release/dns/configure-dns-logging.html> |
| URL text objects default to URLENCODED text mode; `SET_TEXT_MODE(IGNORECASE)`; `CONTAINS` | <https://developer-docs.netscaler.com/us/en/adc-advanced-policy-expression-reference/current-release/http_url_t.html> and <https://docs.netscaler.com/us/en/citrix-adc/current-release/appexpert/policies-and-expressions/advanced-policy-exp-evaluation-text/basic-text-operations.html> (via site search) |
| AppFW CEF: `set appfw settings CEFLogging on`, header layout, keys `src spt method request msg cn1 cn2 cs1..cs6 act`, `act` values, logs in `/var/log/ns.log` | <https://docs.netscaler.com/us/en/citrix-adc/current-release/application-firewall/logs.html> |
| NSWL: W3C default, custom specifiers `%a %h %A %V %v %U %q %s %t`, headers supported by `%{...}i` are User-Agent, Referer and Cookie only | <https://docs.netscaler.com/us/en/citrix-adc/current-release/system/web-server-logging/customize-logging-on-nswl-client.html> |
| Server-side HTTP/2 needs the global `HTTP2Serverside` parameter (default OFF) and an HTTP profile on the service | <https://docs.netscaler.com/us/en/citrix-adc/current-release/system/http-configurations/configuring-http2.html> (via site search) |
| NITRO: `X-NITRO-USER` / `X-NITRO-PASS`, `config/responderpolicy` with `hits`, `stat/responderpolicy` with `pipolicyhits` / `pipolicyundefhits`, `lbvserver_binding` | <https://developer-docs.netscaler.com/en-us/adc-nitro-api/current-release/configuration/responder/responderpolicy/> and the statistics page (via site search) |
| NITRO does not support the Application firewall API among others | <https://developer-docs.netscaler.com/us/en/adc-nitro-api/current-release/before-you-begin.html> |

From general knowledge, **must be tested**:

- Every expression and the configuration block as a whole: never loaded on an appliance. The CLI
  rejects a bad expression at `add` time, which is a useful first check.
- `SET_TEXT_MODE(NOURLENCODED)` to search for literal `%2e%2e` / `%e2%80%..`. If your build
  rejects it, NEM-4 and the encoded halves of NEM-2 / NEM-5 need another approach (the decoded
  halves still work because of the URLENCODED default).
- `REGEX_MATCH(re/.../)`, `ENDSWITH`, `LENGTH.GT(0)`, `HTTP.REQ.HOSTNAME`, `CLIENT.IP.DST`,
  `IN_SUBNET(...).NOT`.
- `-logAction` and `-comment` on `add` / `set responder policy` (the page read showed a shorter
  synopsis; `-logAction` on `add` is confirmed from another NetScaler page).
- The `bind lb vserver ... -gotoPriorityExpression NEXT -type REQUEST` line: the "Bind a
  responder policy" page was not read.
- `set audit syslogParams -userDefinedAuditlog YES`: not found in a page today.
- The sample responder log line header. Only the payload is ours; read a real line before
  writing a parser.
- AppFW `-denyURL` / `-denyURLAction` syntax, licensing of AppFW, start-URL closure.
- W3C token names (`c-ip`, `cs-uri-stem`, `cs-uri-query`, `sc-status`): the documentation table
  uses descriptive names; trust the `#Fields:` line. No documented way to log the Host header in
  NSWL was found; `%v` may or may not be what you need.
- NITRO resource names other than `responderpolicy`, `lbvserver_binding` and the stat resource;
  the read-only command policy name; whether a file such as `ns.log` can be fetched through the
  `systemfile` resource (it may be possible; it is a file copy, not a log query, and was not
  checked).
- SNIP / USIP source-address behaviour, HTTP/3 being front-end only, `save ns config`.

Limits of the approach: published shapes only; raw (unencoded) UTF-8 quote bytes are not matched
by NEM-4; nothing here addresses CVE-2026-105519 beyond restricting who can reach the virtual
server.
