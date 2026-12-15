# Cloudflare: WAF custom rules, origin lock-down and logs

For zones proxied (orange cloud) through Cloudflare in front of unpatched IIS. Rule IDs (NEM-1 ..
NEM-7) are defined in [README.md](README.md). Not tested on a live zone. Section (e) says what was
confirmed in Cloudflare's documentation on 15 Dec 2026 and what was not.

## (a) The rules

WAF custom rules use the Rules language. Three facts shape the expressions:

- **`contains` is case-sensitive**, so every clause wraps the field in `lower()`.
- **Use the `raw.` fields.** "Normalize incoming URLs" is on by default, and normalization
  percent-decodes unreserved characters (so `%2e` becomes `.`) and removes dot segments before
  custom rules see `http.request.uri.path`. A rule on the normalized field never sees `%2e%2e` or
  a trailing `/..`. `raw.http.request.uri`, `raw.http.request.uri.path` and
  `raw.http.request.uri.query` are documented as "without any transformation" (with the caveat in
  section (e)).
- **`matches` (regex) needs a Business or Enterprise plan.** The core rule below uses only
  `contains`, so it works on every plan. `url_decode()` gives the decoded copy, which also covers
  mixed encodings such as `/%28X%28` or `.%2e.`.

### Core rule (NEM-1 to NEM-6), one expression

```
(
  lower(url_decode(raw.http.request.uri.path)) contains "/(a(" or
  lower(url_decode(raw.http.request.uri.path)) contains "/(f(" or
  lower(url_decode(raw.http.request.uri.path)) contains "/(x(" or
  url_decode(raw.http.request.uri.path) contains "/.../" or
  url_decode(raw.http.request.uri.path) contains "/...\\" or
  lower(url_decode(raw.http.request.uri)) contains "winsxs" or
  lower(raw.http.request.uri) contains "%e2%80%9c" or
  lower(raw.http.request.uri) contains "%e2%80%9d" or
  lower(raw.http.request.uri) contains "%e2%80%98" or
  lower(raw.http.request.uri) contains "%e2%80%99" or
  lower(raw.http.request.uri) contains "%e2%80%a8" or
  lower(raw.http.request.uri) contains "%e2%80%a9" or
  raw.http.request.uri contains "/..?" or
  lower(raw.http.request.uri) contains "%2e%2e" or
  lower(url_decode(raw.http.request.uri.query)) contains "externalsource"
)
```

Which clause is which rule:

| ID | Clauses |
|---|---|
| NEM-1 | the three `/(a(`, `/(f(`, `/(x(` lines |
| NEM-2 | `/.../`, `/...\` (written `"/...\\"`), and `%2e%2e` (which also matches `%2e%2e%2e`) |
| NEM-3 | `winsxs` |
| NEM-4 | the six `%e2%80%..` lines |
| NEM-5 | `/..?` and `%2e%2e` |
| NEM-6 | `externalsource` in the query |

If your plan has rule slots to spare (Free 5, Pro 20, Business 100, Enterprise 1,000), deploy one
rule per ID instead: the rule ID and description then tell you in the logs which pattern fired.
On Free, use the combined rule.

Scope it. Add `and http.host in {"app1.example.com" "app2.example.com"}` so the rule only applies
to hostnames whose origin is IIS. Put the owner and review date in the description, for example
`NEM core - IIS Dec 2026 - owner: web platform team - review 2027-01-31`.

### Optional rule NEM-1S (cookieless session marker), separate rule

```
(lower(url_decode(raw.http.request.uri.path)) contains "/(s(")
```

### Optional rule NEM-7 (8.3 short-name probe), separate rule, noisy

Business / Enterprise (regex):

```
(raw.http.request.uri.path matches "(~|%7[eE])[0-9]")
```

Other plans, without regex: `raw.http.request.uri.path contains "~1"` or-ed with `"~2"` through
`"~9"`. Short names almost always end `~1`.

### Creating it through the API

```bash
curl "https://api.cloudflare.com/client/v4/zones/$ZONE_ID/rulesets/$RULESET_ID/rules" \
  --request POST \
  --header "Authorization: Bearer $CLOUDFLARE_API_TOKEN" \
  --json '{
    "description": "NEM core - IIS Dec 2026 - owner: TEAM - review YYYY-MM-DD",
    "expression": "(lower(url_decode(raw.http.request.uri.path)) contains \"/(x(\")",
    "action": "log"
  }'
```

`$RULESET_ID` is the zone's entry point ruleset for phase `http_request_firewall_custom`. The
expression above is shortened; paste the full one, with JSON escaping (`\"` and `\\\\` for the
backslash clause). Creating rules needs a token with WAF edit rights; that is a change token, keep
it apart from the read-only token in section (d).

## (b) Log-only first

| Plan | How to run without blocking |
|---|---|
| Enterprise | Action **Log**. The request continues to later rules and the origin; a security event is recorded |
| Free, Pro, Business | **The Log action is not available.** Cloudflare's own suggestion is to start with **Managed Challenge**, review the matches in Security Events, then switch to Block. Be clear what that means: a managed challenge is already a mitigation. Browsers pass it; API clients, scripts and monitoring do not |
| Any plan, before deploying anything | Search existing traffic: Security > Analytics, filter on path and query with the same strings. Zero legitimate matches over the last days is the evidence you want before a challenge or block |

What to look at before switching to Block:

1. **Who matched.** Group by client IP and user agent. Scanners show many paths and few sessions.
   A hit from an office address or a logged-in user is a false positive candidate.
2. **What the origin answered** while the rule was in Log: `OriginResponseStatus` (Logpush) or
   `originResponseStatus` (GraphQL). A 2xx or a 500 to an exploit-shaped request is a RUNBOOK
   part 4 matter, not a tuning matter.
3. **Any `(A(` / `(F(` hits from real sessions**: that application uses cookieless forms-auth or
   anonymous ID. Exclude that hostname from NEM-1 and record it as an accepted risk.
4. One full business cycle (include month-end batch jobs, partner integrations, health checks).

Then change the action to Block. Keep NEM-1S and NEM-7 in Log / challenge until separately
reviewed.

## (c) Origin lock-down

A WAF rule only applies to traffic that goes through Cloudflare. Unpatched origins must refuse
everything else. Cloudflare's guidance, strongest first:

1. **Cloudflare Tunnel.** `cloudflared` makes outbound-only connections, so the origin needs no
   inbound rule at all and can sit behind a deny-all inbound firewall. Run `cloudflared` on a
   patched neighbouring host that forwards to the legacy server; do not add new software to a
   2012 R2 box you are trying to retire. Not compatible with Authenticated Origin Pulls.
2. **Authenticated Origin Pulls (mTLS), zone-level or per-hostname, with your own certificate.**
   Requires SSL/TLS mode Full or Full (strict). The origin must require a client certificate and
   reject anything else. Two warnings from Cloudflare's documentation:
   - Global AOP uses a certificate shared by all Cloudflare accounts: it proves "Cloudflare's
     network", not "your zone". Another Cloudflare customer could point a zone at your origin.
     Use zone-level or per-hostname AOP with a CA dedicated to you.
   - Turning AOP on in the dashboard does not enforce anything. The origin has to validate.
   On IIS that means requiring client certificates on the binding and restricting which issuer
   is accepted; IIS trusts the machine root store by default, so plain "require client
   certificate" is not enough (general knowledge, test it).
3. **Allow-list Cloudflare IP ranges** on the firewall in front of the origin and in Windows
   Firewall on the origin ([firewall.md](firewall.md)). Ranges:
   <https://www.cloudflare.com/ips/> (also `GET https://api.cloudflare.com/client/v4/ips`).
   Cloudflare rates this "moderately secure" on its own, for the same reason as global AOP: the
   ranges are shared by every customer. Combine it with option 2, or with a secret request
   header added by a Transform Rule and checked at the origin. Re-pull the list on a schedule.

Also remove DNS records that expose the origin address (grey-cloud `direct.`, `origin.`, mail
records pointing at the same IP), and assume the origin IP is already known: it is in certificate
transparency and historical DNS data.

### Do not speak HTTP/2 to the origin (IIS2Bleed)

- Dashboard: **Speed > Settings > Protocol Optimization > HTTP/2 to Origin: Off.**
- API: zone setting `origin_max_http_version`, values `"1"` or `"2"`. Documented default is `"2"`
  on all plans except Enterprise, where it is `"1"`.

  ```bash
  curl "https://api.cloudflare.com/client/v4/zones/$ZONE_ID/settings/origin_max_http_version" \
    --request PATCH \
    --header "Authorization: Bearer $CLOUDFLARE_API_TOKEN" \
    --json '{ "value": "1" }'
  ```

- Cloudflare negotiates HTTP/2 to the origin through ALPN and falls back to HTTP/1.1, so the
  setting matters only if the origin offers `h2`. Visitors can keep using HTTP/2 and HTTP/3 to
  Cloudflare.
- This is worth nothing if the origin is reachable directly: an attacker simply speaks HTTP/2 to
  the origin address. Lock down first.

## (d) Getting logs out

Three routes. Field names are exact and case-sensitive.

### 1. Logpush / Logpull, dataset `http_requests` (every request)

Format: newline-delimited JSON, one request per line (Logpush files are normally gzip).

| Meaning | Field | Notes |
|---|---|---|
| Timestamp | `EdgeStartTimestamp` | int or string; unix nanoseconds by default, RFC 3339 on request |
| Client IP | `ClientIP` | |
| Request host | `ClientRequestHost` | |
| Path + query | `ClientRequestURI` | "full path and query string" |
| Path only | `ClientRequestPath` | |
| Query string | (none) | No separate field in this dataset: split `ClientRequestURI` at the first `?` |
| Status to client | `EdgeResponseStatus` | int |
| Origin status | `OriginResponseStatus` | int; 0 when the origin was not contacted (general knowledge) |
| Security action | `SecurityAction` | action of the terminating rule, if any |
| All actions | `SecurityActions` | array, includes non-terminating `log` |
| Rule | `SecurityRuleID`, `SecurityRuleIDs`, `SecurityRuleDescription`, `SecuritySources` | |
| Other useful | `RayID`, `ClientRequestMethod`, `ClientRequestUserAgent`, `ClientRequestProtocol`, `OriginIP` | |

**Logpull** (pull over the API, where log retention has been enabled on the zone):

```bash
curl "https://api.cloudflare.com/client/v4/zones/$ZONE_ID/logs/received?start=2026-12-08T00:00:00Z&end=2026-12-08T01:00:00Z&timestamps=rfc3339&fields=EdgeStartTimestamp,ClientIP,ClientRequestHost,ClientRequestURI,ClientRequestPath,EdgeResponseStatus,OriginResponseStatus,SecurityAction,SecurityActions,SecurityRuleID,RayID" \
  --header "Authorization: Bearer $CLOUDFLARE_API_TOKEN"
```

Documented limits: `start` no more than 7 days back, `end` at least 1 minute in the past, a
window of at most 1 hour per call (loop over hours). `GET .../logs/received/fields` lists the
fields. **Seven days does not reach back to 8 Dec for long: pull now.**

**Logpush** pushes the same dataset continuously to storage or a SIEM. It only delivers from the
moment the job is created; it cannot backfill.

### 2. Logpush dataset `firewall_events` (only requests a security rule matched)

| Meaning | Field |
|---|---|
| Timestamp | `Datetime` |
| Client IP | `ClientIP` |
| Request host | `ClientRequestHost` |
| Path | `ClientRequestPath` |
| Query string | `ClientRequestQuery` |
| Status to client | `EdgeResponseStatus` |
| Origin status | `OriginResponseStatus` |
| Action | `Action` (values include `allow`, `block`, `challenge`, `log`, and challenge-solved / bypassed variants) |
| Rule | `RuleID`, `Description`, `Source`, `MatchIndex`, `RayID` |

### 3. GraphQL Analytics API, dataset `firewallEventsAdaptive` (works without Logpush)

Endpoint: `POST https://api.cloudflare.com/client/v4/graphql`, header
`Authorization: Bearer <API_TOKEN>`.

```graphql
query NemesiisEvents($zoneTag: string, $filter: FirewallEventsAdaptiveFilter_InputObject) {
  viewer {
    zones(filter: { zoneTag: $zoneTag }) {
      firewallEventsAdaptive(filter: $filter, limit: 1000, orderBy: [datetime_ASC]) {
        datetime
        action
        source
        clientIP
        clientAsn
        clientCountryName
        clientRequestHTTPHost
        clientRequestPath
        clientRequestQuery
        userAgent
        edgeResponseStatus
        originResponseStatus
        ruleId
        rayName
      }
    }
  }
}
```

Variables:

```json
{
  "zoneTag": "<ZONE_ID>",
  "filter": { "datetime_geq": "2026-12-08T00:00:00Z", "datetime_leq": "2026-12-08T06:00:00Z" }
}
```

| Meaning | Field | Confirmed today? |
|---|---|---|
| Timestamp | `datetime` | Yes |
| Client IP | `clientIP` | Yes |
| Request host | `clientRequestHTTPHost` | Yes |
| Path | `clientRequestPath` | Yes |
| Query string | `clientRequestQuery` | Yes |
| Action | `action` (`log`, `block`, ...) | Yes |
| Source product | `source` | Yes |
| Status to client | `edgeResponseStatus` | No: general knowledge |
| Origin status | `originResponseStatus` | No: general knowledge |
| Rule, ray | `ruleId`, `rayName` | No: general knowledge |

If the API rejects one of the unconfirmed fields, remove it; the schema is browsable (GraphiQL or
Altair, type `ZoneFirewallEventsAdaptive`). Limits are per plan: query the `settings` node for
`maxDuration`, `maxPageSize` and `notOlderThan`. Out-of-range requests fail with "cannot request
data older than ...". Page with `limit` plus a moving `datetime_geq`. This dataset holds matched
events only; it cannot show requests that no rule matched, so it starts being useful for these
patterns from the moment the Log / challenge rule exists.

### Read-only API token

Create a custom token (My Profile > API Tokens) scoped to the one zone / account:

| Purpose | Permission |
|---|---|
| GraphQL Analytics API | **Account > Account Analytics > Read** |
| Logpull (and reading via Instant Logs) | **Logs: Read** |
| Reading the zone's rulesets to audit what is deployed | a read-level WAF / zone permission (name not confirmed today, see (e)) |

Do not give the analysis token `Logs: Write` (needed only to create Logpush jobs) or any WAF edit
right.

## (e) Confidence and caveats

Confirmed against Cloudflare documentation on 15 Dec 2026:

| Item | Page |
|---|---|
| `http_requests` field names and descriptions; no separate query field | <https://developers.cloudflare.com/logs/logpush/logpush-job/datasets/zone/http_requests/> |
| `firewall_events` field names, `Action` values | <https://developers.cloudflare.com/logs/logpush/logpush-job/datasets/zone/firewall_events/> |
| GraphQL endpoint, example query, the fields marked "Yes" above (except host), retention error text, `settings` node | <https://developers.cloudflare.com/analytics/graphql-api/tutorials/querying-firewall-events/> |
| `clientRequestHTTPHost` | Cloudflare GraphQL docs via site search, <https://developers.cloudflare.com/analytics/graphql-api/getting-started/querying-basics/> |
| GraphQL token permission "Account Analytics: Read" | <https://developers.cloudflare.com/analytics/graphql-api/getting-started/authentication/api-token-auth/> |
| Logpull endpoints, parameters, 7-day / 1-hour / 1-minute limits, "Logs Read" | <https://developers.cloudflare.com/logs/logpull/requesting-logs/> |
| "Logs: Read" vs "Logs: Write" | <https://developers.cloudflare.com/logs/logpush/permissions/> |
| `raw.` fields exist, not deprecated, "without any transformation" | <https://developers.cloudflare.com/ruleset-engine/rules-language/fields/reference/> |
| `lower()`, `url_decode()` signatures and options | <https://developers.cloudflare.com/ruleset-engine/rules-language/functions/> |
| String operators case-sensitive; `matches` needs Business or Enterprise; Rust regex engine | <https://developers.cloudflare.com/ruleset-engine/rules-language/operators/> |
| Normalization: what it does, on by default for incoming URLs | <https://developers.cloudflare.com/rules/normalization/how-it-works/> and `/settings/` |
| Log action is Enterprise only; rules per plan | <https://developers.cloudflare.com/waf/custom-rules/> |
| Rule-creation API endpoint and phase name | <https://developers.cloudflare.com/waf/custom-rules/create-api/> |
| Authenticated Origin Pulls levels, warnings, incompatibility with Tunnel | <https://developers.cloudflare.com/ssl/origin-configuration/authenticated-origin-pull/> |
| Origin protection options and the shared-IP caveat | <https://developers.cloudflare.com/fundamentals/security/protect-your-origin-server/> |
| HTTP/2 to Origin dashboard toggle, ALPN negotiation, fallback | <https://developers.cloudflare.com/speed/optimization/protocol/http2-to-origin/> |
| `origin_max_http_version` values and defaults | Cloudflare API reference, zone settings: <https://developers.cloudflare.com/api/resources/zones/subresources/settings/> |

From general knowledge or inference, **must be tested**:

- The expressions themselves. Not run on a zone. In particular: nesting `lower(url_decode(...))`,
  applying `url_decode()` to `raw.` fields, and the `"/...\\"` backslash escape. Paste into the
  expression editor; it validates on save.
- Cloudflare says the raw fields "may include some basic normalization done by Cloudflare's HTTP
  server" and that this "can change in the future". Whether a literal `/..?` or a backslash
  survives to the raw field is not documented. Test with a harmless request against a test
  hostname and read the event back.
- `"action": "log"` as the API value (the page read showed `block` and `challenge` only).
- The PATCH body for `origin_max_http_version` (copied from the sibling setting's example).
- Whether Cloudflare ever uses HTTP/3 to an origin: the page read does not mention it. Believed
  not; unconfirmed.
- GraphQL fields `edgeResponseStatus`, `originResponseStatus`, `ruleId`, `rayName`.
- NDJSON as the Logpush output format, `0` as the not-contacted origin status, the need to enable
  log retention before Logpull works, and plan availability of Logpush / Logpull (historically
  Enterprise).
- The name of the read-only permission for listing rulesets.
- IIS-side configuration for Authenticated Origin Pulls.
- `https://www.cloudflare.com/ips/` and the `/client/v4/ips` endpoint were not opened today.

Limits of the approach: the rule matches published shapes only; double-encoded input (`%252e`)
is not decoded unless you add the `"r"` option to `url_decode()`; raw (unencoded) UTF-8 quote
bytes are not matched by NEM-4; and none of this touches CVE-2026-105519.
