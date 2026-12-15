# Other edges: Azure, AWS WAF, nginx, HAProxy, ModSecurity / CRS, IIS ARR

Shorter sections for products not covered by their own file. Rule IDs (NEM-1 .. NEM-7) are
defined in [README.md](README.md). Nothing here was tested on a live system. Each section ends
with what was confirmed in vendor documentation on 15 Dec 2026 and what was not; the last section
collects the caveats.

## Shared pattern set (regular expressions, case-insensitive)

Used by the nginx, HAProxy, ModSecurity, IIS ARR and AWS sections. Written against the **raw**
request URI (as the client sent it), with the encoded alternatives spelled out, because most of
these products cannot loop-decode.

```
NEM-1            /(\(|%28)[afx](\(|%28)
NEM-1S optional  /(\(|%28)s(\(|%28)
NEM-2            (/|\\|%2f|%5c)(\.|%2e){3,}(/|\\|%2f|%5c|\?|$)
NEM-3            winsxs
NEM-4            %e2%80%(9[89cd]|a[89])
NEM-5            (/\.\.\?|%2e%2e)
NEM-6            \?.*externalsource        (or plain "externalsource" on the query string)
NEM-7  optional  ^[^?]*(~|%7e)[0-9]
```

All are applied to the raw URI (path plus query). `\\` is one literal backslash in regex
notation; each product section shows how that has to be written in its own config syntax.
`%2e%2e` in NEM-5 also covers `%2e%2e%2e`. Not covered: double encoding (`%252e`), letters of
`winsxs` / `externalsource` themselves percent-encoded (`%77insxs`), and raw UTF-8 quote bytes.
Where a product offers a URL-decode transform, the section uses it as well.

---

## 1. Azure Application Gateway WAF (v2) and Azure Front Door WAF

The briefing for this toolkit says Microsoft's guidance points customers at Azure WAF custom
rules. We did not read rule text published by Microsoft (the blog page was truncated, see
ref_docs/sources.md), so the rules below are ours, built from the same pattern set.

### (a) Rule: Application Gateway WAF policy custom rule

Conditions inside one rule are AND-ed and values inside one condition are OR-ed, so each field
needs its own rule. `Contains` takes explicit strings only (no wildcard, no regex).

```json
"customRules": [
  {
    "name": "NemCoreUriDecoded",
    "priority": 10,
    "ruleType": "MatchRule",
    "action": "Log",
    "state": "Enabled",
    "matchConditions": [
      {
        "matchVariables": [ { "variableName": "RequestUri" } ],
        "operator": "Contains",
        "negationCondition": false,
        "matchValues": [ "/(a(", "/(f(", "/(x(", "/.../", "/...\\", "winsxs" ],
        "transforms": [ "UrlDecode", "Lowercase" ]
      }
    ]
  },
  {
    "name": "NemCoreUriRaw",
    "priority": 11,
    "ruleType": "MatchRule",
    "action": "Log",
    "state": "Enabled",
    "matchConditions": [
      {
        "matchVariables": [ { "variableName": "RequestUri" } ],
        "operator": "Contains",
        "negationCondition": false,
        "matchValues": [ "%2e%2e", "/..?", "%e2%80%9c", "%e2%80%9d", "%e2%80%98", "%e2%80%99", "%e2%80%a8", "%e2%80%a9" ],
        "transforms": [ "Lowercase" ]
      }
    ]
  },
  {
    "name": "NemCoreQuery",
    "priority": 12,
    "ruleType": "MatchRule",
    "action": "Log",
    "state": "Enabled",
    "matchConditions": [
      {
        "matchVariables": [ { "variableName": "QueryString" } ],
        "operator": "Contains",
        "negationCondition": false,
        "matchValues": [ "externalsource", "winsxs" ],
        "transforms": [ "UrlDecode", "Lowercase" ]
      }
    ]
  }
]
```

Optional, as separate rules at priorities 20 and 21: `RequestUri` `Contains` `"/(s("`
(NEM-1S), and `RequestUri` operator `Regex` with `(~|%7e)[0-9]` (NEM-7). Priority range is 1 to
100, unique per rule; at most 100 custom rules. On policies still running CRS 3.1 or earlier,
match values accept only letters, numbers and punctuation.

**Azure Front Door** uses the same idea with slightly different property names
(`matchVariable`, `matchValue`, `negateCondition`, `transforms`; variables `RequestUri`,
`QueryString`, `RequestHeader`; actions `Allow`, `Block`, `Log`, `Redirect`):

```json
{
  "name": "NemCoreUriDecoded",
  "priority": 10,
  "ruleType": "MatchRule",
  "matchConditions": [
    {
      "matchVariable": "RequestUri",
      "selector": null,
      "operator": "Contains",
      "negateCondition": false,
      "matchValue": [ "/(a(", "/(f(", "/(x(", "/.../", "winsxs" ],
      "transforms": [ "UrlDecode", "Lowercase" ]
    }
  ],
  "action": "Log"
}
```

### (b) Log-only first

- Per rule: action **Log**. On both products a Log rule writes to the WAF log and evaluation
  continues to the next rule.
- Whole policy: **Detection** mode. On Application Gateway, in detection mode a custom rule is
  always only logged whatever its action says. Detection mode also stops the managed rules
  blocking, so prefer the per-rule Log action if the policy is already in Prevention.
- Look at: firewall-log entries for the rule names, grouped by client IP; and for the same
  requests the access log's backend status (`serverStatus`). A 2xx is RUNBOOK part 4.
- Then change `"action": "Log"` to `"Block"`. Note that a redirect rule on the Application
  Gateway bypasses WAF custom rules.

### (c) Origin lock-down

- Application Gateway: NSG on the backend subnet / VM NIC allowing TCP 80/443 only from the
  Application Gateway subnet; no public IP on the IIS VM. For on-premises backends, allow only
  the gateway's outbound addresses on your firewall.
- Front Door: allow only the `AzureFrontDoor.Backend` service tag **and** check the
  `X-Azure-FDID` header equals your Front Door ID at the origin (the service tag alone admits any
  Front Door customer); or use Private Link origins on Premium.
- HTTP/2 to the backend: both services are understood to speak HTTP/1.1 to backends by default.
  Confirm in the backend settings that no HTTP/2-to-backend option is enabled.

### (d) Logs

Diagnostic settings send logs to a Log Analytics workspace, a storage account (JSON files) or an
Event Hub. API: the Log Analytics query API (`POST
https://api.loganalytics.azure.com/v1/workspaces/<workspace-id>/query` with a KQL body) with the
Log Analytics Reader role, or read the JSON blobs from storage.

Application Gateway v2, JSON property names (inside `properties`; in the `AzureDiagnostics` table
they appear with type suffixes such as `clientIP_s`, `requestUri_s`, `requestQuery_s`; in
resource-specific mode the tables are `AGWAccessLogs` and `AGWFirewallLogs`):

| Meaning | Access log (`ApplicationGatewayAccessLog`) | Firewall log (`ApplicationGatewayFirewallLog`) |
|---|---|---|
| Timestamp | `timeStamp` (top level) / `TimeGenerated` in Log Analytics | same |
| Client IP | `clientIP` | `clientIp` (note the different capitalisation) |
| Request host | `originalHost` (what the client asked for); `host` is the name sent to the backend | `hostname` (documented as the gateway's hostname or IP) |
| Path | `requestUri`; `originalRequestUriWithArgs` holds the original URL before rewrites | `requestUri` |
| Query string | `requestQuery` | - |
| Status to client | `httpStatus` | - |
| Origin status | `serverStatus` (backend server in `serverRouted`) | - |
| Action | - | `action`: `Blocked`, `Allowed` (custom rules), `Matched`, `Detected` |
| Rule | - | `ruleId`, `message` |

On the older v1 SKU, `requestQuery` instead carries `SERVER-ROUTED=...&SERVER-STATUS=...`.

Front Door (Standard / Premium), log categories `FrontDoorAccessLog` and
`FrontDoorWebApplicationFirewallLog`, in the `AzureDiagnostics` table:

| Meaning | WAF log | Access log |
|---|---|---|
| Timestamp | `TimeGenerated` | `TimeGenerated` |
| Client IP | `clientIP` (from X-Forwarded-For if present), `socketIP` (TCP peer) | `clientIp`, `socketIp` (not confirmed) |
| Request host | `host` | `hostName` (not confirmed) |
| Full URI | `requestUri` | `requestUri` (not confirmed) |
| Status to client | - | `httpStatusCode` |
| Origin status | - | no dedicated field found |
| Action | `action`: `Allow`, `Block`, `Log`, `AnomalyScoring`, challenge variants | - |
| Rule / mode | `ruleName`, `policy`, `policyMode` (`Prevention` / `Detection`), `trackingReference` | `trackingReference` |

Confirmed today: Application Gateway custom-rule schema, operators, transforms, actions, priority
and limits (<https://learn.microsoft.com/en-us/azure/web-application-firewall/ag/custom-waf-rules-overview>);
Application Gateway access- and firewall-log property names
(<https://learn.microsoft.com/en-us/azure/application-gateway/monitor-application-gateway-reference>);
Front Door custom-rule schema and actions
(<https://learn.microsoft.com/en-us/azure/web-application-firewall/afds/waf-front-door-custom-rules>);
Front Door WAF-log field meanings
(<https://learn.microsoft.com/en-us/azure/web-application-firewall/afds/waf-front-door-monitor>, via
site search). Not confirmed: whether `RequestUri` includes the query string or is normalized
before matching (hence the separate `QueryString` rule); Front Door access-log names other than
`httpStatusCode`; `AzureDiagnostics` suffix forms other than the three shown; the lock-down and
HTTP/2-to-backend statements; the query API path.

---

## 2. AWS WAF (web ACL on an ALB, CloudFront or API Gateway)

### (a) Rule: regex pattern sets plus one rule

Two pattern sets (create with `aws wafv2 create-regex-pattern-set --cli-input-json file://...`;
use `"Scope": "CLOUDFRONT"` in us-east-1 for CloudFront).

```json
{
  "Name": "nemesiis-raw",
  "Scope": "REGIONAL",
  "Description": "IIS Dec 2026, encoded literals. Owner: TEAM. Review: YYYY-MM-DD",
  "RegularExpressionList": [
    { "RegexString": "%2e%2e" },
    { "RegexString": "%e2%80%(9[89cd]|a[89])" },
    { "RegexString": "/(\\(|%28)[afx](\\(|%28)" }
  ]
}
```

```json
{
  "Name": "nemesiis-decoded",
  "Scope": "REGIONAL",
  "Description": "IIS Dec 2026, matched after URL_DECODE + LOWERCASE",
  "RegularExpressionList": [
    { "RegexString": "/\\([afx]\\(" },
    { "RegexString": "[/\\\\]\\.{3,}([/\\\\]|$)" },
    { "RegexString": "/\\.\\.$" },
    { "RegexString": "winsxs" }
  ]
}
```

The rule (start with `Count`):

```json
{
  "Name": "nemesiis-core",
  "Priority": 0,
  "Statement": {
    "OrStatement": {
      "Statements": [
        {
          "RegexPatternSetReferenceStatement": {
            "ARN": "arn:aws:wafv2:REGION:ACCOUNT:regional/regexpatternset/nemesiis-raw/ID",
            "FieldToMatch": { "UriPath": {} },
            "TextTransformations": [ { "Priority": 0, "Type": "LOWERCASE" } ]
          }
        },
        {
          "RegexPatternSetReferenceStatement": {
            "ARN": "arn:aws:wafv2:REGION:ACCOUNT:regional/regexpatternset/nemesiis-raw/ID",
            "FieldToMatch": { "QueryString": {} },
            "TextTransformations": [ { "Priority": 0, "Type": "LOWERCASE" } ]
          }
        },
        {
          "RegexPatternSetReferenceStatement": {
            "ARN": "arn:aws:wafv2:REGION:ACCOUNT:regional/regexpatternset/nemesiis-decoded/ID",
            "FieldToMatch": { "UriPath": {} },
            "TextTransformations": [
              { "Priority": 0, "Type": "URL_DECODE" },
              { "Priority": 1, "Type": "LOWERCASE" }
            ]
          }
        },
        {
          "ByteMatchStatement": {
            "SearchString": "externalsource",
            "FieldToMatch": { "QueryString": {} },
            "TextTransformations": [
              { "Priority": 0, "Type": "URL_DECODE" },
              { "Priority": 1, "Type": "LOWERCASE" }
            ],
            "PositionalConstraint": "CONTAINS"
          }
        },
        {
          "ByteMatchStatement": {
            "SearchString": "winsxs",
            "FieldToMatch": { "QueryString": {} },
            "TextTransformations": [
              { "Priority": 0, "Type": "URL_DECODE" },
              { "Priority": 1, "Type": "LOWERCASE" }
            ],
            "PositionalConstraint": "CONTAINS"
          }
        }
      ]
    }
  },
  "Action": { "Count": {} },
  "VisibilityConfig": {
    "SampledRequestsEnabled": true,
    "CloudWatchMetricsEnabled": true,
    "MetricName": "nemesiis-core"
  }
}
```

`UriPath` is the path only and `QueryString` the part after `?`, so "path ends in `/..` followed
by a query" becomes simply "path ends in `/..`" (`/\.\.$`), which no legitimate request does.
NEM-1S (`/\(s\(`) and NEM-7 (`~[0-9]` on `UriPath`) go in **separate rules** with their own
metric names.

### (b) Log-only first

`"Action": { "Count": {} }`. Counted matches do not end evaluation; they appear in the logs under
`nonTerminatingMatchingRules` and in the CloudWatch metric. Review the matches and the ALB's
`target_status_code` for those requests, then change to `"Action": { "Block": {} }`.

### (c) Origin lock-down

- ALB: the instance security group allows 80/443 only from the ALB's security group. No public
  IP on the instance.
- CloudFront in front of an ALB or instance: allow only the AWS-managed prefix list for
  CloudFront origin-facing addresses, plus a secret custom origin header checked by an ALB rule
  (the prefix list alone admits any CloudFront customer).
- Do not speak HTTP/2 to the target: keep the ALB target group **protocol version HTTP1** (not
  HTTP2 or gRPC). CloudFront connects to custom origins with HTTP/1.1.

### (d) Logs

AWS WAF logs go to CloudWatch Logs (log group name must start `aws-waf-logs-`), S3 or Data
Firehose. Format: JSON, one record per line. API: CloudWatch Logs `FilterLogEvents` /
`StartQuery` (Logs Insights), or Athena over the S3 objects. Read-only IAM:
`logs:FilterLogEvents`, `logs:StartQuery`, `logs:GetQueryResults`, `wafv2:Get*`, `wafv2:List*`.

| Meaning | WAF log field |
|---|---|
| Timestamp | `timestamp` (milliseconds since epoch) |
| Client IP | `httpRequest.clientIp` |
| Request host | no dedicated field: the entry of `httpRequest.headers[]` whose `name` is `Host` (case varies) |
| Path | `httpRequest.uri` |
| Query string | `httpRequest.args` |
| Status to client | `responseCodeSent` only when a custom response was sent; otherwise not in the WAF log |
| Origin status | not in the WAF log |
| Action | `action` (terminating action: allow, block, CAPTCHA, challenge) and `terminatingRuleId` (`Default_Action` if none) |
| Count-mode matches | `nonTerminatingMatchingRules[].ruleId` with `action` `COUNT` |
| Other | `httpRequest.httpMethod`, `httpRequest.httpVersion`, `httpRequest.requestId`, `httpSourceName`, `httpSourceId`, `webaclId`, `labels` |

Statuses come from the **ALB access log** (S3, space-delimited, gzip, quoted fields), joined on
`httpRequest.requestId` = the ALB trace ID:

| Meaning | ALB access-log field (position) |
|---|---|
| Timestamp | `time` (2), ISO 8601; `request_creation_time` (22) |
| Client IP | `client:port` (4) |
| Host, path, query | all inside `"request_line"` (13): `METHOD scheme://host:port/uri HTTP/x`, URL preserved as sent |
| Status to client | `elb_status_code` (9) |
| Origin status | `target_status_code` (10), `-` if no target answered or WAF blocked |
| Action | `"actions_executed"` (23): contains `waf`; if `waf` is last, WAF rejected the request |

Confirmed today: WAF log field names and meanings
(<https://docs.aws.amazon.com/waf/latest/developerguide/logging-fields.html>); `FieldToMatch`
options `UriPath`, `QueryString` and their JSON
(<https://docs.aws.amazon.com/waf/latest/APIReference/API_FieldToMatch.html>); ALB access-log
fields, positions and the `waf` action
(<https://docs.aws.amazon.com/elasticloadbalancing/latest/application/load-balancer-access-logs.html>).
Not confirmed today: the rule and pattern-set JSON as a whole (standard WAFv2 shapes from general
knowledge: `OrStatement`, `RegexPatternSetReferenceStatement`, `ByteMatchStatement`,
`TextTransformations` types, `Count` action), regex-set limits, whether `httpRequest.uri`
excludes the query, the upper-case `COUNT` / `BLOCK` values, the `aws-waf-logs-` prefix, whether
the ALB or CloudFront normalizes the path before WAF inspects it, the lock-down items and the
target-group protocol-version statement.

---

## 3. nginx (reverse proxy)

### (a) Rule

In the `http {}` block. `$request_uri` is the full original request URI with arguments, not
normalized; `$uri` is normalized and decoded, so do not use `$uri` for this. Regexes are tried
in order of appearance; the first match wins.

```nginx
# Core rules NEM-1..NEM-6. Owner: TEAM. Review: YYYY-MM-DD.
map $request_uri $nem_hit {
    default "";
    "~*/(\(|%28)[afx](\(|%28)"                              "NEM-1";
    "~*(/|\x5c|%2f|%5c)(\.|%2e){3,}(/|\x5c|%2f|%5c|\?|$)"    "NEM-2";
    "~*winsxs"                                               "NEM-3";
    "~*%e2%80%(9[89cd]|a[89])"                               "NEM-4";
    "~*(/\.\.\?|%2e%2e)"                                     "NEM-5";
    "~*\?.*externalsource"                                   "NEM-6";
}

# Optional rules, separate switch
map $request_uri $nem_opt_hit {
    default "";
    "~*/(\(|%28)s(\(|%28)"      "NEM-1S";
    "~*^[^?]*(~|%7e)[0-9]"      "NEM-7";
}

# Change "log" to "block" here when the return 403 line below is enabled
map $nem_hit $nem_action {
    ""      "";
    default "log";
}

log_format nemesiis escape=json
    '{"time":"$time_iso8601","client_ip":"$remote_addr","host":"$host",'
    '"method":"$request_method","request_uri":"$request_uri","args":"$args",'
    '"status":"$status","upstream_status":"$upstream_status",'
    '"upstream_addr":"$upstream_addr","nem_hit":"$nem_hit",'
    '"nem_opt_hit":"$nem_opt_hit","nem_action":"$nem_action"}';
```

In each `server {}` that proxies to unpatched IIS:

```nginx
    # Log every flagged request (in addition to the normal access log)
    access_log /var/log/nginx/nemesiis.log nemesiis if=$nem_hit;
    access_log /var/log/nginx/nemesiis-optional.log nemesiis if=$nem_opt_hit;

    # BLOCK: leave commented out for the log-only phase
    # if ($nem_hit) { return 403; }
    # if ($nem_opt_hit) { return 403; }     # only after a separate review
```

`\x5c` is a literal backslash, written that way to stay clear of nginx's own string escaping.
Patterns containing `{` must be quoted, as above. Run `nginx -t` before `nginx -s reload`.

### (b) Log-only first

Leave the `return 403` lines commented. Read `/var/log/nginx/nemesiis.log`: group by `client_ip`
and `nem_hit`, and check `upstream_status` (what IIS answered; a 2xx is RUNBOOK part 4). After a
full business cycle, uncomment the core `return 403` line, change `"log"` to `"block"` in the
`$nem_action` map, `nginx -t`, reload.

### (c) Origin lock-down and upstream protocol

- Origin accepts 80/443 only from the nginx hosts ([firewall.md](firewall.md)). Optionally
  `proxy_ssl_certificate` / `proxy_ssl_certificate_key` on nginx and "require client certificate"
  on IIS.
- `proxy_http_version` accepts `1.0`, `1.1` and, from nginx 1.29.4, `2`. The default is `1.1`
  from 1.29.7 (it was `1.0` before). **Make sure no `proxy_http_version 2;` applies to these
  upstreams**, and that they are not reached through `grpc_pass`.

### (d) Logs

A file of JSON lines, as defined above; ship it with your normal log agent. nginx open source has
no log API.

| Meaning | Variable (our JSON key) |
|---|---|
| Timestamp | `$time_iso8601` (`time`), local time ISO 8601; `$msec` for epoch |
| Client IP | `$remote_addr` (`client_ip`); behind another proxy use the real-IP module |
| Request host | `$host` (`host`) |
| Path + query, raw | `$request_uri` (`request_uri`) |
| Query string | `$args` (`args`) |
| Status to client | `$status` (`status`) |
| Origin status | `$upstream_status` (`upstream_status`); can hold several comma-separated values after retries; empty when nginx answered itself |
| Action | `nem_action` (ours) with `nem_hit` |

In the stock `combined` format the same data is `$remote_addr`, `[$time_local]`, `"$request"`
and `$status`, with no host and no upstream status.

Confirmed today: `$request_uri`, `$uri`, `$args`, `$host`, `$remote_addr`, `$status`,
`$time_iso8601`, `$msec` (<https://nginx.org/en/docs/http/ngx_http_core_module.html>);
`proxy_http_version` values and defaults
(<https://nginx.org/en/docs/http/ngx_http_proxy_module.html>). Not confirmed today (general
knowledge of long-standing behaviour): `map` regex ordering, `access_log ... if=`,
`escape=json`, `$upstream_status`, the `\x5c` escape passing through nginx's parser, `if` with
`return` at server level.

---

## 4. HAProxy

### (a) Rule

In the `frontend` (or `listen`) that serves the IIS applications. Single quotes keep HAProxy from
interpreting the backslashes. `url` is the request URI as presented (path and query, not
normalized unless you use `http-request normalize-uri`).

```haproxy
    # Core NEM-1..NEM-6. Owner: TEAM. Review: YYYY-MM-DD.
    acl nem_1 url -i -m reg '/(\(|%28)[afx](\(|%28)'
    acl nem_2 url -i -m reg '(/|\\|%2f|%5c)(\.|%2e){3,}(/|\\|%2f|%5c|\?|$)'
    acl nem_3 url -i -m sub winsxs
    acl nem_4 url -i -m reg '%e2%80%(9[89cd]|a[89])'
    acl nem_5 url -i -m reg '(/\.\.\?|%2e%2e)'
    acl nem_6 query -i -m sub externalsource
    acl nem_6 url,url_dec,lower -m reg '\?.*externalsource'
    # Optional, separate
    acl nem_1s url -i -m reg '/(\(|%28)s(\(|%28)'
    acl nem_7  path -i -m reg '(~|%7e)[0-9]'

    # Tag for the log (log-only phase needs nothing more than this)
    http-request set-var(txn.nem) str(NEM-1) if nem_1
    http-request set-var(txn.nem) str(NEM-2) if nem_2
    http-request set-var(txn.nem) str(NEM-3) if nem_3
    http-request set-var(txn.nem) str(NEM-4) if nem_4
    http-request set-var(txn.nem) str(NEM-5) if nem_5
    http-request set-var(txn.nem) str(NEM-6) if nem_6
    http-request set-var(txn.nem_opt) str(NEM-1S) if nem_1s
    http-request set-var(txn.nem_opt) str(NEM-7) if nem_7

    http-request capture req.hdr(Host) len 128

    # BLOCK: leave commented out for the log-only phase
    # http-request deny deny_status 403 if nem_1 or nem_2 or nem_3 or nem_4 or nem_5 or nem_6
    # http-request deny deny_status 403 if nem_1s     # only after a separate review
    # http-request deny deny_status 403 if nem_7      # only after a separate review

    log-format '{"time":"%tr","client_ip":"%ci","host":"%[capture.req.hdr(0)]","method":"%HM","path":"%HP","query":"%HQ","uri":"%HU","status":%ST,"term_state":"%tsc","backend":"%b","server":"%s","nem":"%[var(txn.nem)]","nem_opt":"%[var(txn.nem_opt)]"}'
```

Two `acl` lines with the same name are OR-ed. Check with `haproxy -c -f <file>` before reload.

### (b) Log-only first

Keep the `deny` lines commented. Filter the log for a `nem` value that is set (an unset variable
is logged as `-` or empty, depending on version); group by
`client_ip`; a `status` of 2xx on those lines came from IIS (RUNBOOK part 4). After a business
cycle, uncomment the core `deny` line and reload.

### (c) Origin lock-down and server-side protocol

- Origin accepts 80/443 only from the HAProxy addresses ([firewall.md](firewall.md)); optionally
  a client certificate on the `server` line (`ssl crt ...`) that IIS requires.
- HAProxy speaks HTTP/1.1 to a server unless the `server` line says otherwise. Make sure the
  lines for unpatched IIS carry **no `proto h2` and no `alpn h2...`**.

### (d) Logs

HAProxy logs to syslog (the `log` directive); there is no log-retrieval API. The Runtime API and
stats socket give counters, not requests. With the `log-format` above each line is syslog header
plus one JSON object.

| Meaning | Alias / expression (our JSON key) |
|---|---|
| Timestamp | `%tr` (`time`), request date, local time, millisecond resolution |
| Client IP | `%ci` (`client_ip`) |
| Request host | `%[capture.req.hdr(0)]` (`host`), needs the `http-request capture` line |
| Path | `%HP` (`path`) |
| Query string | `%HQ` (`query`) |
| Path + query | `%HU` (`uri`) |
| Status to client | `%ST` (`status`) |
| Origin status | no separate alias. `%ST` is the server's status unless HAProxy answered; the termination state `%tsc` starting `PR` with a 403 means HAProxy denied it |
| Action | derive: `nem` set and `term_state` starts `PR` = blocked; `nem` set otherwise = logged only |

Confirmed today: HAProxy returns 403 for a request refused by `http-request deny`, `%tr` and
`%ST` are log-format aliases (<https://docs.haproxy.org/3.0/configuration.html>, partly via site
search; the page was too long to read to the alias table). Everything else in this section is
from general knowledge of HAProxy 2.x / 3.x and **not confirmed today**: the `acl` flags, `url`,
`query`, `path`, `url_dec,lower`, `set-var`, `capture`, `%ci %HM %HP %HQ %HU %tsc %b %s`,
`deny_status`, `proto h2` / `alpn`.

---

## 5. ModSecurity / OWASP CRS

### (a) Rules

Load before the CRS rules (for example in `REQUEST-900-EXCLUSION-RULES-BEFORE-CRS.conf` or your
own include). `REQUEST_URI_RAW` is the URI exactly as sent, including the query string. IDs below
100000 are for local use; pick a free block.

```apache
# Core NEM-1..NEM-6. Owner: TEAM. Review: YYYY-MM-DD.
SecRule REQUEST_URI_RAW "@rx (?i)/(?:\(|%28)[afx](?:\(|%28)" \
    "id:26101,phase:1,t:none,pass,log,auditlog,msg:'NEM-1 ASP.NET cookieless marker A/F/X',tag:'nemesiis'"
SecRule REQUEST_URI_RAW "@rx (?i)(?:/|\x5c|%2f|%5c)(?:\.|%2e){3,}(?:/|\x5c|%2f|%5c|\?|$)" \
    "id:26102,phase:1,t:none,pass,log,auditlog,msg:'NEM-2 dot segment',tag:'nemesiis'"
SecRule REQUEST_URI_RAW "@contains winsxs" \
    "id:26103,phase:1,t:none,t:urlDecodeUni,t:lowercase,pass,log,auditlog,msg:'NEM-3 winsxs',tag:'nemesiis'"
SecRule REQUEST_URI_RAW "@rx (?i)%e2%80%(?:9[89cd]|a[89])" \
    "id:26104,phase:1,t:none,pass,log,auditlog,msg:'NEM-4 encoded Unicode quote or separator',tag:'nemesiis'"
SecRule REQUEST_URI_RAW "@rx (?i)(?:/\.\.\?|%2e%2e)" \
    "id:26105,phase:1,t:none,pass,log,auditlog,msg:'NEM-5 dot-dot before query or encoded',tag:'nemesiis'"
SecRule QUERY_STRING "@contains externalsource" \
    "id:26106,phase:1,t:none,t:urlDecodeUni,t:lowercase,pass,log,auditlog,msg:'NEM-6 externalsource',tag:'nemesiis'"

# Optional, separate
SecRule REQUEST_URI_RAW "@rx (?i)/(?:\(|%28)s(?:\(|%28)" \
    "id:26111,phase:1,t:none,pass,log,auditlog,msg:'NEM-1S cookieless session marker',tag:'nemesiis-optional'"
SecRule REQUEST_FILENAME "@rx ~[0-9]" \
    "id:26117,phase:1,t:none,t:urlDecodeUni,pass,log,auditlog,msg:'NEM-7 short-name probe',tag:'nemesiis-optional'"
```

### (b) Log-only first

As written the rules use `pass`: they log and let the request through whatever `SecRuleEngine`
says. (`SecRuleEngine DetectionOnly` is the engine-wide equivalent and also disarms CRS.) Review
the audit log, then for the core rules replace `pass` with `deny,status:403`. With CRS in anomaly
mode you can instead add to the paranoia-level score, but a plain `deny` is clearer for an
emergency rule.

### (c) Origin lock-down

ModSecurity runs inside a web server or proxy (Apache, nginx, or an appliance built on it):
lock the origin to that host as in the nginx section, and make sure that proxy does not speak
HTTP/2 to IIS.

### (d) Logs

The audit log (`SecAuditLog`), serial or concurrent files; `SecAuditLogFormat JSON` gives one
JSON object per transaction. There is no API. Typical JSON keys in ModSecurity v3 (check your
version; v2 differs): `transaction.time_stamp`, `transaction.client_ip`,
`transaction.request.uri`, `transaction.request.headers.Host`,
`transaction.response.http_code`, `transaction.messages[].details.ruleId`,
`transaction.messages[].message`. In the native format: section A (timestamp, unique ID, client
IP and port), B (request line and headers, where host, path and query are), F (response status),
H (rule messages and whether access was denied). The status is the one sent to the client;
origin status is not recorded.

Nothing in this section was confirmed against documentation today; it is general knowledge of
ModSecurity 2.9 / 3.x and CRS 3.x / 4.x. Rule 26102 writes the literal backslash as `\x5c` to
stay clear of the config parser's own escaping; it is still the part most likely to need
adjusting.

---

## 6. IIS with ARR / URL Rewrite as the reverse proxy

**Read first:** an ARR server is itself IIS on http.sys. It is exposed to CVE-2026-145705 before
URL Rewrite sees anything, and to CVE-2026-105519; if .NET Framework ASP.NET is enabled on it,
to NemesIIS as well. **Patch and reboot the ARR host first** (RUNBOOK part 2), remove the ASP.NET
feature from it if it only proxies, and only then treat it as a place to put rules. An unpatched
ARR server in front of an unpatched origin is two exposed servers.

### (a) Rule

Global rule (server level, `applicationHost.config`, section `system.webServer/rewrite/globalRules`),
so it runs for every site before proxying. `{UNENCODED_URL}` is the raw URL as received,
including the query string; the `match url` attribute sees a decoded, canonicalized path and
must not be relied on here.

```xml
<rewrite>
  <globalRules>
    <!-- Owner: TEAM. Review: YYYY-MM-DD. IIS Dec 2026 core rules NEM-1..NEM-6 -->
    <rule name="NEM core" patternSyntax="ECMAScript" stopProcessing="true">
      <match url=".*" />
      <conditions logicalGrouping="MatchAny" trackAllCaptures="false">
        <add input="{UNENCODED_URL}" pattern="/(\(|%28)[afx](\(|%28)" ignoreCase="true" />
        <add input="{UNENCODED_URL}" pattern="(/|\\|%2f|%5c)(\.|%2e){3,}(/|\\|%2f|%5c|\?|$)" ignoreCase="true" />
        <add input="{UNENCODED_URL}" pattern="winsxs" ignoreCase="true" />
        <add input="{UNENCODED_URL}" pattern="%e2%80%(9[89cd]|a[89])" ignoreCase="true" />
        <add input="{UNENCODED_URL}" pattern="(/\.\.\?|%2e%2e)" ignoreCase="true" />
        <add input="{QUERY_STRING}" pattern="externalsource" ignoreCase="true" />
      </conditions>
      <action type="CustomResponse" statusCode="403" subStatusCode="0"
              statusReason="Forbidden" statusDescription="Blocked by edge rule NEM core" />
    </rule>
    <!-- Optional rules NEM-1S and NEM-7: copy the rule, one condition each, own name -->
  </globalRules>
</rewrite>
```

### (b) Log-only first

URL Rewrite has no log-only action. Two workable substitutes:

- Run the patterns over the ARR server's existing IIS logs first (the sweep does this:
  `..\Invoke-IisSweep.ps1 -LogPath <folder> -SkipFiles -SkipEvents`). That shows who would have
  been blocked, without changing anything.
- Or deploy the rule with `<action type="None" />` plus a `<serverVariables>` entry that sets a
  marker request header (for example `HTTP_X_NEM_HIT`), and add that header as a custom field in
  IIS enhanced logging. Untested; the first option is simpler.

Then switch the action to `CustomResponse` 403 as shown.

### (c) Origin lock-down

Origin accepts 80/443 only from the ARR servers ([firewall.md](firewall.md)). ARR forwards over
HTTP/1.1 as far as we know; confirm on your version that no HTTP/2-to-backend option is enabled.

### (d) Logs

IIS W3C logs on the ARR server (`%SystemDrive%\inetpub\logs\LogFiles\W3SVC<n>\`), space-delimited
with a `#Fields:` header. No API; copy the files off and run the sweep over them with `-LogPath`.

| Meaning | W3C field |
|---|---|
| Timestamp | `date` `time` (UTC by default) |
| Client IP | `c-ip` |
| Request host | `cs-host` (not enabled by default on older IIS: enable it) |
| Path | `cs-uri-stem` |
| Query string | `cs-uri-query` |
| Status to client | `sc-status` (`sc-substatus`, `sc-win32-status`) |
| Origin status | not logged separately |
| Action | derive: 403 with the rule's substatus = blocked by URL Rewrite |

`cs-uri-stem` is logged after IIS has canonicalized the path, so some raw shapes (`%2e%2e`) may
not appear literally; the HTTPERR log holds requests http.sys itself rejected.

Nothing in this section was confirmed against documentation today; it is general knowledge of
URL Rewrite 2.x and IIS logging.

---

## Confidence and caveats (all sections)

- **Nothing was run.** Every block above is syntax written from documentation and experience, to
  be validated by the product's own config check (`nginx -t`, `haproxy -c`, the portal or CLI
  rejecting a bad rule) and then by a harmless test request.
- **Confirmed today, with URL, is stated at the end of each section.** Sections 5 and 6 have no
  confirmation at all; section 4 very little.
- **Normalization is the main unknown.** Whether Azure's `RequestUri`, AWS WAF's `UriPath` and
  IIS's `{UNENCODED_URL}` deliver exactly what the client sent was not confirmed. If a product
  normalizes before matching, the raw-form clauses (`%2e%2e`, `/..?`) silently never fire while
  the decoded clauses still do. Test each clause separately.
- **Backslash escaping differs per product** and is the most likely syntax error: JSON needs
  `\\` per backslash (so a regex backslash-backslash is `\\\\`), nginx and ModSecurity were given
  `\x5c`, HAProxy needs single quotes, XML attributes take the regex as is.
- These patterns come from published request shapes (medium confidence in ref_docs/sources.md)
  and miss variants by construction. They do not replace patching and do nothing for
  CVE-2026-105519.
