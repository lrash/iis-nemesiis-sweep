# HANDOFF (2026-12-15)

Read this first when picking the project up cold. `README.md` says what each file does,
`CLAUDE.md` how to run the tests and what not to break, `RUNBOOK.md` what a team follows.

## Goal
Give a team a way to work through the December 2026 IIS / ASP.NET CVEs (CVE-2026-142748
NemesIIS, CVE-2026-105519, CVE-2026-145705 IIS2Bleed) across an estate that mixes servers that
can be patched with ones that cannot:

1. discover, read-only: patch state, mitigation state, signs of compromise, on hosts and in
   WAF / load balancer / firewall logs;
2. turn findings into a prioritized action list that says what needs a reboot;
3. track remediation over time as the footprint changes;
4. walk a person through the fixes on one host, safely.

## Status
- **Everything is on `main`** (public repo, MIT). v0.1 was the sweep, fleet wrapper, compensating
  controls, baseline and runbook. v0.2 (merged through PR 1, commit `6cc2240`) added the action
  plan, tracker, guided walkthrough, edge log sweep with a Cloudflare API pull, `edge-rules/`,
  `detections/`, and more sweep checks.
- **Nothing has ever run on Windows, on IIS, against a real Cloudflare account, or against a real
  edge device or SIEM.** Every result so far comes from fake evidence under pwsh 7 on Linux.
- Offline suite: `tests/run-tests.sh`, 59 checks, stable over repeated runs. It covers the sweep,
  the plan, a three-run tracker lifecycle, hand edits to the tracker file, edge logs in eight
  formats including lines built to mislead the parser, the Cloudflare pull against a local
  stand-in server, and a scripted operator driving the walkthrough.
- An independent review of the v0.2 code found 15 defects, several of them "reports fixed when
  it is not" cases in the coverage and tracker logic. All fixed; each one reproducible offline
  has a regression test.
- Written from memory and never executed: the host firewall check
  (`Get-NetFirewall* -PolicyStore ActiveStore`, port ranges, all-port rules), the Windows Update
  history COM call, the WMI subscription query. Read their output line by line on the first
  Windows run.

## Where things are
- **What each script does:** the table in `README.md`.
- **Facts and how sure we are of each:** `ref_docs/sources.md`. It also records what was taken
  from, and what was rejected from, an earlier AI-generated session on the same topic.
- **Per-product edge rules and log formats:** `edge-rules/`. Part (e) of each file lists what
  was confirmed against vendor documentation and what was not.
- **Finding-to-action mapping:** `actions.json`. KBs, fixed builds, known-bad addresses:
  `baseline.json`.
- **Tests:** `tests/run-tests.sh`, fixtures in `tests/fx` (`edge-tricky` holds the hostile log
  lines), `tests/tools/mock-cloudflare.py` is the stand-in API. Output goes to `tests/out`.
- **Not in the repository on purpose:** everything in `ref_docs/` except `sources.md`
  (private reference material), and run output (`tests/out`, `sweep-out`, `fleet-out`,
  `tracker`, `plan`). A tracker lists an organisation's weak points: never commit one.
- **Branches:** `main` is the only branch. The v0.2 feature branch was deleted after the merge;
  pull request 1 keeps its record.

## Next steps
1. Run `Invoke-IisSweep.ps1` elevated on one real Windows Server with IIS, ideally one 2012 R2
   and one 2019 or later. Fix whatever the Windows-only paths throw. Until this happens nothing
   else on the list matters much.
2. On a test IIS host: `Set-IisCompensatingControls.ps1` preview, then `-Apply`, then rollback.
   Confirm the appcmd quoting for the `...\` and `(S(` rules. Then drive
   `Start-IisRemediation.ps1` by hand on the same host.
3. Run `Invoke-EdgeLogSweep.ps1` on one real log export per edge product in use and check the
   Format and Disposition columns of `edge-hits.csv`. Try the Cloudflare pull with a read-only
   Analytics token against one real zone.
4. Confirm the Windows KBs and builds at MSRC (the Update Guide page would not render for the
   fetch tool). Add January's superseding KBs to `baseline.json` when they ship (Patch Tuesday
   is 12 January 2027), or patched hosts will be reported as HIGH.
5. Re-read the vendor pages listed in `ref_docs/sources.md`; update the runbook and baseline.
6. Build the live-triage evidence collector for runbook part 4 (network connections, process
   tree, loaded modules, services; written to a share, not to the suspect host).

## Open questions
1. Server 2016 with .NET 4.8 plus 3.5: does it need both KB5137295 and KB5134786? The sweep
   passes on either.
2. The http.sys registry value names for disabling HTTP/2 and HTTP/3 are from general knowledge,
   not from the advisory.
3. Do the request-filtering deny rules stop the exploit URL at all (does IIS filter before
   ASP.NET rewrites the URL)? Unverified; labelled defence in depth.
4. Edge log field names for F5, NetScaler and firewalls come from vendor documentation, not from
   real exports.
5. Who is the team and what do they run it against? That decides whether WinRM fan-out is
   usable or the sweep has to go out through SCCM, Intune or EDR.

## Traps
`CLAUDE.md` has the full list. The ones that matter most when resuming:
- A clean sweep is not proof of a clean host. Keep that sentence in every summary.
- GAP is not OK. A host with no process auditing, no logs, or a non-elevated sweep is unknown.
- The `Sweep coverage` row decides what the tracker may close. A part that did not run
  completely must report 0, and evidence of compromise is closed by a person, never by a sweep.
- Log lines are attacker-influenced. Do not loosen the edge parser's first-value-wins rule or
  its CEF and `uri=` handling.
- Do not add "disable cookieless sessions" as a control: not vendor-backed.
- Facts move daily. Re-check vendor pages before changing `baseline.json` or the runbook.
- Public repository: ask before every push.
