# Vendor Script Changed At Source

Detection content for one class: **a trusted third-party script modified at the vendor, running
with first-party trust on the operator's pages.** Written from the website operator's side.

Defensive only. Apache-2.0. Part of [saluca-labs/detection-content](https://github.com/saluca-labs/detection-content).

---

## What you cannot detect here

Written first, before any rule or template, per the house procedure. It decided what was worth
building. Facts are current to 2026-11-30.

- **A malicious change that stays on hosts your policy already allows.** CSP keys on where a
  request goes, not on what a script does. The PCI SSC's own guidance: "CSP is not inherently able
  to ... confirm whether a malicious script changed its internal functionality unless it also
  contacts disallowed domains." If a changed vendor script sends data to a host you allow, every CSP
  rule in this pack is silent. Only the served-content join (D1) sees the change itself.
- **Anything that happens entirely inside the page.** The Optimizely payload swapped crypto wallet
  addresses in the page. Report URI: restricting where the page can send data "doesn't stop
  address swapping, which happens inside the page." No request, no violation report, no rule here.
  Only in-page behaviour monitoring (D7) could see it, and this pack ships none.
- **What a visitor's browser actually captured.** The vendor: "We can't see what it captured inside a
  visitor's browser". The researcher: "We cannot see how many cards or cookies reached" the
  exfiltration host. No operator-side telemetry recovers this.
- **Stages gated on device, time or role, from a scheduled fetch or crawl.** The Optimizely second
  stage targeted iPhones and iPads; polyfill.io (2024) gated on device, hour and admin presence. The
  monitor in this pack fetches the vendor file itself, not what that file later chooses to load for
  one class of visitor. A clean fetch is not proof that no visitor received anything else.
- **A change that lives shorter than your check interval.** About 16 hours here, with the payload
  rebuilt 26 times. A weekly check (the PCI DSS 11.6.1 minimum) would most likely have seen a clean
  file before and after. Run D1 at minutes, not days.
- **Who published, when the vendor let someone act as your user.** Every vendor-side record names
  your user. Per the vendor's own account, the attacker found real users at customers and acted as
  them through an impersonation feature: "Impersonation was a legacy feature and has been removed."
  The vendor's change log cannot tell you the user did not do it; only your
  own change process can. D1 therefore asks "did WE authorise this", never "is the publisher a
  known user".
- **Evidence after cleanup.** Once the vendor restores a clean version, the served file is clean.
  Report URI on affected organisations: they "couldn't answer a fundamental question:" "What
  JavaScript code had actually run in their visitors' browsers?" If you were not archiving every
  served version before the incident (D4), that evidence "might even be gone forever".
- **A second stage loaded by the trusted script under 'strict-dynamic'.** Under a nonce plus
  'strict-dynamic' policy the host allowlist is ignored, so script-src will not stop it (CSP3
  section 8.2; confirmed in Chrome 158 by this pack's harness, test T2). This is the specification
  working as designed, and it is the shape of the vendor's own documented example policy. The CSP
  templates here do not use 'strict-dynamic' on pages that carry vendor scripts, for that reason.
- **Whether the vendor's change webhook can be relied on.** Optimizely documents a "Snippet updated"
  webhook that "Fires when the project snippet is republished." Whether it fires for a publish made
  through impersonation or by reopening an archived project, what it carries, whether it is signed,
  and whether the same role can delete it are **not documented and not tested by us** (assessment
  claim T1). Nothing here depends on the webhook alone; D1 runs from your own served-content fetch
  and polls the change history as the fallback.
- **Violation reports you never receive.** Reports are sent by visitors' browsers, best effort, and
  some never arrive; this pack could not even observe Reporting API delivery in its own headless
  test (see the harness limits). Report volume is a sample, not a census. A quiet report stream may mean no violations, or a broken endpoint; the
  KQL and SPL include a silence check for that reason.
- **Indicators.** The published hosts, IP addresses and file hashes are in `iocs/indicators.csv`
  because the primaries published them, but they are the least durable part of this pack: the
  payload was rebuilt 26 times in a day, and the domains were suspended within hours of the cleanup.
  A clean IOC sweep is not coverage.

**Hunts versus alerts.** Every rule is marked. Anything that fires on ordinary publishing (a vendor
script changing, a new host in report-only mode) is a hunt until joined to your own change record
or baselined. The alerts are: a served change with no authorisation on your side, and a violation in
an enforcing policy naming a host never seen before.

## The short version

The class: a script you load from a vendor is changed at the vendor, and your visitors' browsers
run the changed version with everything your own page has. Nothing on your systems is touched. The
anchor case, current to 2026-11-30:

- **Optimizely Web Experimentation, 16 November 2026.** Per the vendor (primary), an unauthorised
  party exploited "a flaw in a legacy free-trial sign-up flow" and a legacy impersonation feature,
  both since removed, to act as real users at customers and write JavaScript into the **Project
  JavaScript** of their projects. "This was not a credentials breach" (vendor status page). Report
  URI (primary): "Optimizely's CDN served exactly what it was given; this was not a CDN
  cache-poisoning attack." Report URI checked 1,611 snippets and found 188 infected across 178
  organisations, a lower bound from a partial sample. The payload, as the primaries summarise it:
  crypto wallet address swapping, card skimming of on-page form fields, cookie and screenshot
  theft, and a second stage delivered to iPhones and iPads ("delivered", not "infected": the vendor
  has had "no reports of an infected device"). Cards in cross-origin hosted payment iframes were
  out of reach. The vendor's PCI host served the change too. Mandiant's report is pending and the
  vendor's investigation is continuing.
- **Ticketmaster / Inbenta, 2018** (ICO penalty notice, primary): a vendor-hosted chat widget,
  included on the payment page, modified at the vendor.
- **polyfill.io, 2024** (Sansec, primary vendor research): the domain and repository changed hands;
  no break-in at all.

| | What caught it, per the primary sources |
|---|---|
| Optimizely | "A customer reports a malicious script on its website. This is how we found out." The first report came "almost six hours after the main attack began" (vendor) |
| Ticketmaster / Inbenta | Card issuers' fraud correlation, a member of the public diffing the vendor file, customers' antivirus (ICO) |
| polyfill.io | Public research, months after a public domain sale (Sansec) |

**In no primary was it the site operator's own monitoring.** Of 256 affected hosts Report URI
evaluated, 24 had a CSP that blocked the payload and 17 blocked the data theft but not the payload;
no primary says any of them noticed. Afterwards, affected brands could not say what code had run on
their pages. This pack is built so that next time something of your own fires, and you keep the
evidence.

## Ranked, and the ranking argued

The ranking rule, from the assessment: (a) does it watch something the attacker **must** do (write
to the vendor project; load from or send to a host) rather than something the payload may do; (b)
on the primaries' own accounts, how many of the cases it would have fired on; (c) whether it leaves
evidence that answers "what ran"; (d) cost and dependence on the vendor.

| Rank | Detection or control | Kind | Files |
|---|---|---|---|
| **D1 (P0)** | The authorised-change join: the served vendor script changed, or the vendor recorded a publish, and **your own** change record does not cover it. Also: a served change with no vendor publish near it; content that differs by user agent; the watch itself going blind | Unauthorised change: alert. User-agent split: hunt. Watch failure: operational alert | `hunt/vendor_script_watch.py` (repository root); `sigma/d1-unauthorised-vendor-script-change.yml` (3 rules); KQL Q1a-Q1c; SPL S1a-S1c |
| **D2 (P1)** | Enforced, host-restricted script-src **without 'strict-dynamic' and without 'unsafe-eval'**, reports on; alert on blocked script hosts, hunt on blocked eval | Enforced block of a new host: alert. Eval: hunt. Report-only: hunt | `csp/01`, `csp/02`; `sigma/d2-csp-script-violation.yml` (3 rules); KQL Q2a, Q2b, Q3b, Q5; SPL S2a, S2b, S3b, S5 |
| **D3 (P2)** | Enforced outbound restriction with **default-src set**, not connect-src alone; alert on blocked requests to unlisted hosts | Alert | `csp/02`; `sigma/d3-csp-outbound-violation.yml`; KQL Q3a, Q3b; SPL S3a, S3b |
| **D4 (P3)** | Evidence retention: every distinct version of every watched script, as served, with headers, hash and time | Control, not a detection | `hunt/vendor_script_watch.py fetch` (the archive) |
| **D5 (P4)** | No vendor script on payment and login pages; hosted payment fields | Control | `csp/03` |
| **D6 (P5)** | SRI or Integrity-Policy with self-hosting and a re-pin step tied to your own authorised publish | Control | **Documented, not shipped** (see "Left out") |
| **D7 (P6)** | In-page behaviour monitoring | Control | **Documented, not shipped** |
| ops | Report stream silence | Operational alert | KQL Q4; SPL S4 |
| IOC | Published hosts, retrospective only | Alert for 13-17 Nov 2026 | `sigma/iocs-published-hosts.yml` (2 rules); KQL Q6; SPL S6; `iocs/indicators.csv` |

Why this order:

- **D1 first** because it watches the write, not the payload. It would have fired on every
  Optimizely injection and rebuild, on the reopened archived projects and on the PCI host, because
  each of those changed what was served; on Ticketmaster / Inbenta, where the vendor file changed
  with no change record on the operator's side; and on polyfill.io, where the file changed with no
  vendor publish at all. It is payload-independent and host-independent. Its cost is a discipline:
  your change process has to record every legitimate publish (an approved hash, or an approved
  window) before or as it happens. **The join asks "did WE authorise this", never "is the publisher
  a known user"**, because under impersonation the vendor's log names your user.
- **D2 second** because it is measured: "What separated the 24 protected sites from the rest was a
  restrictive script-src." It is defeated by a change that stays on allowed hosts, and by common
  policy shapes (see the lessons below).
- **D3 third** because it stops the data leaving, not the code running, and does nothing for the
  in-page wallet-address swap. High precision when it fires.
- **D4** is not a detection but the precondition for answering "what ran". It is the control whose
  absence the primaries record directly, and PCI DSS 11.6.1 asks for script contents "as received
  by the consumer browser".
- **D5** prevents rather than detects; both primaries agree hosted payment fields were out of reach.

### PCI DSS scope, stated once

PCI DSS 6.4.3 and 11.6.1 reach payment pages, the parent pages of payment iframes, and every view of
a single-page application (PCI SSC guidance, March 2025, read from a third-party-hosted copy; the
requirement text was not re-read against the Council's own copy, assessment claim T7). The wallet
swap and cookie theft here ran on ordinary pages, which PCI DSS does not reach. A merchant who kept
the vendor snippet off checkout was compliant and still served the payload. The documented 11.6.1
minimum is weekly, and the Council itself says "malicious modifications could persist without
detection between those times"; this window was about 16 hours. Deploy D1 on every page that
carries a vendor script, at minutes.

## CSP: the lessons built into every template

Confirmed in headless Google Chrome 158.0.8127.37 by `tests/csp_harness.py`, and re-proved against
the shipped files by `tests/csp_template_test.py`.

1. **A nonce plus 'strict-dynamic' policy does not stop a second stage loaded by the trusted
   loader.** Under 'strict-dynamic' the host allowlist is ignored (CSP3 section 8.2), so a script
   inserted by a nonced vendor loader runs from any host. Harness T2: with a nonce, 'strict-dynamic'
   and a host allowlist (the shape of the vendor's documented example policy), a script inserted
   from an unlisted host ran; the same policy without 'strict-dynamic' blocked it. This is the
   specification working as designed. **The templates use a host allowlist and no
   'strict-dynamic' on pages that carry vendor scripts.** Their nonce covers only your own inline
   scripts.
2. **Set default-src, or every fetch directive, not connect-src alone.** Harness T4: connect-src
   'self' stopped fetch and sendBeacon from leaving the browser, but did not govern every request
   class tested; default-src 'self' did. CSP3 section 8.6: a policy "which lacks the default-src
   directive cannot mitigate exfiltration". This pack does not list request types that CSP does not
   govern.
3. **No 'unsafe-eval'.** Harness T3: with a host-restricted script-src plus 'unsafe-eval', a string
   passed to eval ran. Report URI says the payload's inline fallback "ran through eval" where it was
   allowed. Whether the vendor's documentation ever required 'unsafe-eval' is **unverified**
   (assessment claim T3: the page as read on 2026-11-30 does not mention it; an archived copy was not
   checked).

### The templates

| File | Headers | Use |
|---|---|---|
| `csp/01-vendor-pages-report-only.csp` | `Content-Security-Policy-Report-Only`, `Reporting-Endpoints` | First, on every page that carries a vendor script. Build the allowlist from the reports |
| `csp/02-vendor-pages-enforcing.csp` | `Content-Security-Policy`, `Reporting-Endpoints` | After at least one full release cycle in report-only. D2 and D3 |
| `csp/03-payment-and-login-pages-enforcing.csp` | `Content-Security-Policy`, `Reporting-Endpoints` | Payment and login pages, with no vendor script. D5 |

Each file is comment lines, then one header per line exactly as sent, with `{{PLACEHOLDERS}}`
documented in the file. List **exact** vendor hosts, not wildcards; the vendor's own advice after
the incident is to allow only the exact sources used. Report URI: "Allowing cdn.optimizely.com was
never going to help", because the payload lived inside the allowed file.

## The reproducible evidence: the CSP harness and the template test

Both use a benign harness we wrote, never the payload: the "second stage" only sets a marker, and
every outbound request goes to a path on our own local server. Evidence is the outside server's own
request log (did the request leave the browser?), a DOM marker (did the script run?), and the
violation reports the browser sends. **Every case is paired with a control whose expected result is
the opposite**, so a harness that cannot tell blocked from allowed fails.

```bash
python campaigns/2026-11-vendor-script-at-source/tests/csp_harness.py         # T2-T4, hand-written policies
python campaigns/2026-11-vendor-script-at-source/tests/csp_template_test.py   # the shipped templates
# both take --json; set CHROME to the browser binary if it is not at the default Windows path
```

| Test | What it proves | Result (2026-11-30, Chrome 158.0.8127.37 headless, Windows) |
|---|---|---|
| `csp_harness.py` T2 (3 cases) | nonce + 'strict-dynamic' lets a nonced loader insert a script from an unlisted host; without 'strict-dynamic' it is blocked; a parser-inserted tag from that host is still blocked | 3 of 3 as expected |
| `csp_harness.py` T3 (2 cases) | 'unsafe-eval' lets eval of a string run under a host-restricted script-src; without it, blocked | 2 of 2 |
| `csp_harness.py` T4 (5 cases) | connect-src stops fetch and sendBeacon; connect-src alone does not govern every request class tested; default-src does | 5 of 5 |
| `csp_template_test.py`, template 02 (6 cases) | the allowed vendor still runs; a second stage from an unlisted host, eval, fetch, sendBeacon and an image request from the vendor script are all stopped. Controls: no policy, or the vendor-example shape with 'strict-dynamic' | 6 of 6 |
| `csp_template_test.py`, template 03 (1 case) | a vendor tag left on the page is blocked; your own nonced script runs | 1 of 1 |
| `csp_template_test.py`, template 01 (3 cases) | nothing is blocked, and the browser raises the violation for the second stage, eval and the image request. Control: no policy, no violation | 3 of 3 |
| `csp_template_test.py`, delivery (3 cases) | with report-to removed, a report-uri JSON body reaches the collector with the field names the hunts read: disposition `report` (01) and `enforce` (02), and `blocked-uri` `eval` for a blocked eval (02) | 3 of 3 |

**The template test was shown to fail.** With 'strict-dynamic' and 'unsafe-eval' added to template
02 and default-src removed, four of its cases failed (the allowed vendor no longer ran without the
nonce, the second stage and eval ran, and the delivery case saw no report) and the run exited 1.
The template was then restored and the run passed again.

**Limits of this evidence.**

- **Chrome only.** One browser, one version, headless, on Windows. Firefox and Safari were not
  tested. The iOS second stage in this incident was delivered to Safari, where these templates are
  untested.
- **Reporting API delivery was not observed.** When a policy names both report-to and report-uri,
  Chrome sends to report-to and ignores report-uri. In headless Chrome 158 no Reporting API report
  reached our collector inside the test window, with or without `--short-reporting-delay`, so the
  report-to path is proved only up to the browser's violation decision (the in-page
  `securitypolicyviolation` event). Delivery and field names are proved on the report-uri path, by
  stripping report-to in the three delivery cases. Check that your collector receives
  `application/reports+json` from real browsers before relying on it.
- **Local origins over http.** Real deployments are https; mixed content, HSTS and certificate
  behaviour were not exercised.
- **Request classes tested, only.** The tests prove what the policy blocks for fetch, sendBeacon, an
  image request, a script load and eval. They say nothing about request types not tested.

## Data each rule needs

| Input | What it is | Caveat |
|---|---|---|
| **CSP violation reports** | Browser reports from templates 01-03, normalised to one flat schema (below) | Best effort, sampled by whichever browsers report. Fires only when something is blocked or would be |
| **Watch events and observations** | `events.jsonl` and `<archive>/<script>/observations.jsonl` written by `hunt/vendor_script_watch.py` | Pack-defined. Only as frequent as you schedule it |
| **Authorised-change ledger** | JSON lines your change process writes: `{"script", "sha256"}` to pin an approved version, or `{"script", "from", "to"}` for an approved publish window, plus `approved_by` and `ticket` | The whole of D1's precision. Never written from the vendor's log |
| **Vendor change records** | `vendor-changes.jsonl`, written by `poll-vendor` or by a webhook receiver you operate | Endpoint and fields are vendor-specific and **not verified by us**; webhook coverage is **unverified** (T1) |

### Violation report schema

The Sigma rules, KQL and SPL read one pack-defined flat schema. Map both wire formats to it:

| Pack field | report-uri body (`application/csp-report`) | Reporting API body (`application/reports+json`, `type: csp-violation`) |
|---|---|---|
| `document_url` | `csp-report.document-uri` | `body.documentURL` |
| `blocked_url` | `csp-report.blocked-uri` | `body.blockedURL` |
| `effective_directive` | `csp-report.effective-directive` | `body.effectiveDirective` |
| `disposition` | `csp-report.disposition` | `body.disposition` |
| `original_policy` | `csp-report.original-policy` | `body.originalPolicy` |
| `user_agent` | the delivering request's User-Agent header | `user_agent` (report envelope) |
| `received_at` | collector receive time | collector receive time |

The report-uri column is **verified**: Chrome 158 sent these keys in the delivery cases (plus
`violated-directive`, `referrer`, `status-code` and `script-sample`), with `blocked-uri` set to the
full URL of a blocked request and to `eval` for a blocked eval. The test asserts their presence, so
a browser change fails it. The Reporting API column is from the W3C drafts and is **not
verified** by delivery (see the limits above).

### Running the watch (D1, D4)

```json
{
  "scripts": [
    {"name": "experimentation-snippet",
     "url": "https://cdn.vendor.example/js/0000000000.js",
     "user_agents": ["<a current desktop browser UA>", "<a current iPhone Safari UA>"]}
  ],
  "authorised_changes": "authorised-changes.jsonl",
  "vendor_changes": "vendor-changes.jsonl",
  "vendor_poll": {"url": "https://<the vendor's change-history endpoint for your project>",
                  "token_env": "VENDOR_API_TOKEN", "script": "experimentation-snippet",
                  "records_path": "<path to the list in the response>",
                  "id_field": "id", "time_field": "<timestamp field>", "actor_field": "<user field>"},
  "state_dir": "state",
  "archive_dir": "archive",
  "join_window_minutes": 60
}
```

```bash
python hunt/vendor_script_watch.py fetch --config watch.json         # every few minutes
python hunt/vendor_script_watch.py poll-vendor --config watch.json   # the webhook fallback
```

Every request is a GET to a URL written in that file. Script URLs inside fetched files are never
followed, redirects are recorded and not followed, fetched JavaScript is hashed and stored and never
parsed or executed, and the API token is read from an environment variable, never from the file.
Exit 0 clean, 1 flagged, 2 could not evaluate. **Schedule it outside any interactive session, alert
on exit 2 and on a run that does not happen**, and keep the archive somewhere the vendor cannot
clean.

The vendor recommends the same pair after the incident: "Automate change alerts with a project
webhook or a scheduled check against our API, sent to a channel someone watches." The webhook
("Snippet updated": "Fires when the project snippet is republished") is the faster path if it
holds; feed its deliveries into `vendor-changes.jsonl` with `"source": "webhook"`. Whether it fires
for a publish made through impersonation or a reopened archived project, what it carries, whether it
is signed, and whether the same role can delete it are **unverified** (T1). Run the poll regardless.

## Deploy these first

1. **D1 and D4 together: run the watch on every vendor script your pages load, every few minutes,
   and start the authorised-change ledger today.** The archive is not retroactive; the evidence of
   what ran exists only from the day you start keeping it.
2. **Template 01 (report-only) on every page that carries a vendor script**, with a report collector
   someone watches. Then template 02 once the allowlist is settled.
3. **Template 03 on payment and login pages**, after removing the vendor script from them.
4. **KQL Q5 / SPL S5 against the reports you already receive.** It shows which pages serve a policy
   with 'strict-dynamic', 'unsafe-eval' or no default-src, where D2 or D3 cannot fire as designed.

## Limitations

- Every threshold (pages and user agents per window in Q3b, the 30-day first-seen history, the
  silence baseline) is illustrative, not measured. Baseline them.
- First-seen logic needs 30 days of reports. In the first month every host is new.
- D1's precision is the ledger's precision. Vendor platform releases that change the loader without
  a customer publish will fire until you record them as authorised windows.
- The watch fetches from one place. Geographic or per-session variation in what a CDN serves is not
  sampled.
- D1 compares consecutive fetches: a change that appears and is reverted between two fetches is
  invisible. The fetch interval is the detection window.
- Removing 'strict-dynamic' from pages that carry vendor scripts means maintaining a host allowlist,
  the cost 'strict-dynamic' was designed to remove. The templates choose the allowlist on those
  pages because the measured result favours it.

## What was actually validated

- `python tools/validate.py` (whole repository, 2026-11-30): all checks passed, 10 campaigns, 92
  unique rule ids; this pack contributes 9 Sigma rules and 17 indicator rows. Covers Sigma schema,
  UUID uniqueness across the repository, the indicator CSV, house style and the secret sweep.
- `sigma check` (sigma-cli 4.1.0, pySigma 2.2.0 and its bundled ATT&CK data) over
  `detections/sigma/`: 0 errors, 0 condition errors, 0 issues. The checker was shown to fail on this
  pack: a copy of `d3-csp-outbound-violation.yml` with an undefined condition term produced a
  condition error, and one with a non-existent technique tag produced `InvalidATTACKTagIssue`.
- `sigma convert -t splunk --without-pipeline` (pysigma-backend-splunk 3.0.1): all 9 rules
  convert. That proves they are expressible, not that the output is the right search for your index.
- `hunt/tests/test_vendor_script_watch.py`: 18 unit tests against a local server playing the vendor
  CDN and change-history API, every alerting case paired with a case that must not alert. Shown to
  fail: three deliberately broken copies of the tool (a ledger that authorises everything, alerts
  never flagged, the user-agent split disabled) each failed the suite.
- The CSP harness and the template test: see the table above. The harness was first committed
  separately; this pack changes one line of it (its Chrome profile directory now comes from
  `tempfile.gettempdir()` rather than a `/tmp` fallback, which the merge gate's bandit check
  blocked). It was re-run after the change: 10 of 10.
- **The KQL and SPL have not been executed or parsed by any engine.** They are written against the
  adapter schema above.
- **No rule has been run against real violation reports or real watch output from any incident.**
  None of the primaries published violation reports, and no affected site's reports are public.

| Item | Status |
|---|---|
| `csp/01`, `csp/02`, `csp/03` | proved in Chrome 158 against controls (template test); Chrome only |
| Sigma, 9 rules in 4 files | `sigma check` clean; Splunk conversion clean; not run against events |
| `hunt/vendor_script_watch.py fetch` | unit-tested and mutation-smoked against a local server; not run against a live vendor |
| `hunt/vendor_script_watch.py poll-vendor` | unit-tested against a local server; **not run against any real vendor API** |
| KQL Q1a-Q6, SPL S1a-S6 | written, not parsed, not run |
| report-uri field names | verified (Chrome 158) |
| Reporting API delivery and field names | **not verified** |

## Left out, and why

- **The payload, any approximation of it, and its mechanics.** Never fetched, saved or reproduced.
  The harness's "second stage" sets a marker.
- **A list of request types CSP does not govern.** Deliberately not written, here or in the
  templates. The templates set default-src so that the directives that exist cover what they cover.
- **Exfiltration endpoint paths and wallet addresses** from the primaries. Published, but the hosts
  already identify the infrastructure, the paths are generic names, and wallets are not an operator
  control.
- **D6 (SRI or Integrity-Policy) as a template.** Whether a self-hosted copy can be re-pinned
  automatically on each authorised publish without breaking experiments is untested (T5), and
  browser support for Integrity-Policy is unverified (T6). The regulator's position (ICO,
  Ticketmaster) is that a script being dynamic is not by itself a reason against integrity checks;
  the operable form is a re-pin step driven by the same ledger D1 uses. Not shipped until tested.
- **D7 (in-page behaviour monitoring).** It is the only control that could see the wallet swap, and
  it is a third-party script watching third-party scripts, with the same trust problem. The
  primaries contain no evidence of it firing here. Described, not shipped.
- **A webhook receiver.** The webhook's coverage is unverified (T1). The vendor change file accepts
  webhook deliveries if you build one; the poll is the path this pack ships.
- **Suricata and YARA.** The operator's network does not carry the visitor's traffic to the
  exfiltration host, and no payload sample is kept. The proxy form of the IOC rule covers staff
  browsing.
- **Named organisations.** Being on Report URI's list means a site served the script, not that the
  organisation was breached or any visitor harmed. No affected organisation is named in this pack.
- **A CVE.** One appears only in a third-party URL slug; the vendor names none. Not cited.

## Scope and intent

Defensive. These controls and rules protect a website operator's visitors from a vendor script
changed at the source. Nothing here describes how to gain write access to a vendor project or how to
exfiltrate; the payload is named only at the level the primaries summarise it.

This pack names product properties, not blame: a vendor configuration plane that can write code into
every customer's pages, a nonce plus 'strict-dynamic' policy that trusts what a trusted script loads,
a report-only policy that blocks nothing, a weekly check interval. Each is documented behaviour.
Optimizely published a minute-level account that includes how it found out and two ways its own
controls fell short; that candour is what made this pack possible.

ATT&CK mappings on the rules are **our inference** (inferred); no primary supplies one.

"The assessment" is Saluca's internal candidate assessment of 30 November 2026, which ranked these
detections and listed the testable claims T1-T7. It is not published; every fact this pack relies on
from it is restated here with its public source.

## Sources

- Optimizely, "Web Experimentation security incident update" (field notes), Shafqat Islam and Christian Stanton, 25 November 2026; Optimizely status page, incident ftw0fh9wx43z (primaries)
- Optimizely documentation, "Update your site's Content Security Policies (CSP)" and "Create a webhook" (Web Experimentation), read 2026-11-30 (primary)
- Report URI, Scott Helme, "World's largest brands infected with malware via Optimizely", 16 November 2026, updated 17 November (primary; Report URI sells CSP reporting and script monitoring)
- Report URI, Scott Helme, "Get The Evidence Before The Attack: Just Give Us 30 Seconds", 19 November 2026 (primary for one fact; otherwise product marketing)
- StepSecurity, Owais Shaikh, "OPTIMJACK", 17 November 2026, updated 20 November (primary vendor research; StepSecurity sells supply-chain security)
- Socket and Sophos X-Ops posts on the incident (supporting)
- W3C, Content Security Policy Level 3, Working Draft 27 October 2026; Subresource Integrity, Working Draft 20 March 2026
- PCI SSC, "Payment Page Security and Preventing E-Skimming: Guidance for PCI DSS Requirements 6.4.3 and 11.6.1", March 2025 (read from a third-party-hosted copy)
- ICO penalty notice, Ticketmaster UK Limited, 13 November 2020 (primary)
- Sansec, polyfill.io supply chain research, 25 June 2024 (primary vendor research)

Credit first to Optimizely for the candour of its account; to Scott Helme and Report URI for the
measured CSP result, the only empirical evidence of what worked; to StepSecurity, Socket, Sophos,
Zscaler and Hudson Rock; and to the ICO for findings of fact in the 2018 case.

## AI disclosure

Written by Claude (an AI agent, Anthropic) from a human-directed assessment. The harness, the
template test and the watch were written and run by the agent; the rules, rankings and limitations
are to be reviewed by a human before release.

## License

Apache-2.0.
