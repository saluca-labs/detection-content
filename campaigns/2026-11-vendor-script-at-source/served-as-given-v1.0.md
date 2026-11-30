# Served As Given: A Detection Engineering Analysis of a Vendor Script Changed at the Source, and Why the Site Owner Could Not Say What Ran

**Cristian Ruvalcaba and the Saluca Agentic AI Research Team, Saluca LLC**

Working paper, version 1.0 - 30 November 2026 - current to 30 November 2026

Part of the Saluca detection engineering series, and the browser-side companion to *Bearer
Authorship* (forthcoming), which treats stolen developer tokens against source repositories. That
paper is about who can write your code. This one is about who can write your page. It also bears
on *Detection Without Indicators* (concept DOI 10.5281/zenodo.21770780): here too, the write came
through a legitimate identity and the designed mechanism.

Defensive material only. This paper contains no exploitation guidance, no payload code and no
description of exfiltration channels beyond what the primary sources summarise.

---

## Scope and provenance

**What this paper is about.** A class of attack: a third-party script that a website loads from a
vendor (an experimentation tool, a tag manager, a chat widget, an analytics library) is changed at
the vendor, so every customer's page runs the changed code with the page's own trust. The defender
here is the **website operator**, not the vendor. The question is what the operator could see, and
what it could have enforced.

**The anchor incident**, Optimizely Web Experimentation, 16 November 2026, read from:

- Optimizely's incident record on its status page, and its 25 November post-incident account
  signed by its President and its CISO. A minute-level timeline written by the vendor, including how
  it found out and two ways its own controls did not hold. Our text extraction of the 25 November
  account split some long sentences; quotes used here were matched against the saved copy.
- Scott Helme / Report URI, 16 November (updated 17 November) and 19 November. First-hand
  measurement: copies of every infected file, a count of infected snippets, and an evaluation of the
  Content Security Policy (CSP) of 256 affected sites against what the payload needed.
- StepSecurity, 17 November, on the payload and its infrastructure.

**The class precedents:** the Information Commissioner's Office (ICO) penalty notices for
Ticketmaster UK (13 November 2020; a vendor-hosted chat widget modified at the vendor) and British
Airways (16 October 2020; not the same class, used only for what caught it), and Sansec on the
polyfill.io takeover (25 June 2024).

**The standards:** the W3C CSP Level 3 and Subresource Integrity drafts, and the PCI Security
Standards Council's guidance on PCI DSS requirements 6.4.3 and 11.6.1. **We read that guidance from
a third-party-hosted copy**, not the Council's own site.

**Browser behaviour** the ranking depends on was tested by us, in Google Chrome 158, with a benign
harness we wrote (section 6). No part of the incident's code was loaded, reproduced or approximated.

**Interests, stated.** Report URI, StepSecurity, Socket, Sansec and Zscaler all sell products in this
space. Report URI's measurement is first-hand and is the best evidence available of what worked; it
is credited as theirs.

---

## 1. The defender question nobody is answering

Coverage asks which brands were on the list, and whether iPhones were hit. The operator's question is
different:

> **If a vendor's script on our pages was changed at the vendor last Sunday, would anything we run
> have told us, and could we say today what code our visitors' browsers actually ran?**

For most of the affected sites, the primaries say "no, and no":

- The vendor learned of it from a customer: "A customer reports a malicious script on its website.
  This is how we found out." And: "The first report came almost six hours after the main attack
  began." (Optimizely)
- Afterwards, affected brands "couldn't answer a fundamental question": what JavaScript had actually
  run in their visitors' browsers (Report URI, 19 November). The vendor cleaned the projects the same
  day. If the operator was not archiving what was served, "that evidence might even be gone forever."
- Of 256 affected sites Report URI evaluated, 68 had no CSP at all, 50 had a policy that let both
  the payload and the data theft through, 17 blocked the theft but not the payload, and 24 blocked
  the payload. "What separated the 24 protected sites from the rest was a restrictive script-src."
  And: "Allowing cdn.optimizely.com was never going to help."

---

## 2. The structural cause: delegated authorship

When a page includes a vendor's script, the page delegates authorship of itself to whoever can
write that script. The browser gives the script everything the page has: its forms, its cookies, its
DOM, its network. The operator's controls mostly key on **where** a script comes from, not **what it
does** or **who last changed it**.

We call this **delegated authorship**. It is the browser-side twin of bearer authorship: there, a
token makes whoever holds it the author of a repository; here, a vendor's configuration plane makes
whoever can write to it the author of every customer's page. It is not a defect in any one vendor.
It is how third-party scripts work.

In this incident the write did not touch any customer's systems. Socket: "The affected organizations
did not need to have their own websites or servers compromised." The vendor's CDN, per Report URI,
"served exactly what it was given; this was not a CDN cache-poisoning attack."

---

## 3. What happened, and what is only reported

| Fact | Status, current to 30 November 2026 |
|---|---|
| An unauthorised party exploited "a flaw in the Optimizely Web Experimentation account signup flow" and used it "to impersonate users on targeted customer accounts" | Vendor, primary |
| "Impersonation was a legacy feature and has been removed." | Vendor, primary |
| "This was not a credentials breach." | Vendor, primary |
| Code was written into each project's Project JavaScript field; some archived projects were reopened, so stale snippets served code again | Researcher and vendor, primary |
| 1,611 snippets checked, 188 infected, 178 organisations | Researcher, primary; a partial sample and a lower bound |
| "Less than 5% of our customers" | Vendor, primary; a percentage, not reconcilable with the count above |
| Vendor timeline (UTC, 16 November): probing from 00:37, main attack 07:51, first customer report 13:34, fix 16:10, all malicious code removed 22:24 | Vendor, primary |
| First injection observed 04:21 UTC; payload rebuilt 26 times; all clean by 23:11 UTC | Researcher, primary. **04:21 precedes the vendor's 07:51 "main attack". We carry both and do not resolve them.** |
| Payload: swapped cryptocurrency addresses in the page, skimmed card numbers from on-page forms (added at 13:43 UTC), took cookies and screenshots, and loaded a second stage on iPhones and iPads | Researcher and vendor, primary, at summary level |
| Card fields hosted in payment-provider iframes were out of reach | Researcher and vendor, primary |
| iOS exploit kits were **delivered**. Compromise of any device is **not established**: the vendor is "still assessing whether those kits actually compromised any devices" | Researcher and vendor, primary |
| Losses | Unknown. Vendor: "we don't know how many cards, wallets or cookies were accessed" |
| Mandiant engaged; final report "in a few weeks" | Vendor, primary; pending |

**Named sites.** Being on Report URI's list means a site served the script, not that the
organisation was breached or that any visitor was harmed. **On HSBC specifically:** the list carries
HSBC websites in eleven markets, including the UAE, and **none in the UK**. HSBC declined to comment
on the record. Coverage that says "HSBC UK" has no primary support; coverage that says "HSBC UAE" is
supported but incomplete.

**Not cited:** a CVE number that appears only in one security-ratings company's URL. The vendor names
no CVE.

---

## 4. The class, from its primaries

**A. Optimizely, November 2026.** Precondition: write access to the vendor's per-customer
configuration, obtained through the vendor's sign-up and impersonation features. Section 3.

**B. Ticketmaster and Inbenta, 2018.** The closest precedent, in a regulator's findings of fact.
"The JavaScript for the chat bot was hosted on the Inbenta server. However, Ticketmaster decided to
include the chat bot on various pages of its website, including the payment page." Then: "An attacker
directed its attack at the Inbenta servers and inserted malicious code into the JavaScript for the
chat bot."

**C. polyfill.io, 2024 (supporting).** No break-in at all: "in February this year, a Chinese company
bought the domain and the Github account." The library's new owner changed what it served. Sansec
records the payload as gated on device and conditions, which matters for section 7.

**British Airways, 2018, is not this class.** The attacker was inside BA's own network and edited a
script on BA's own website. It appears here only in section 8.

---

## 5. What the site operator actually has

| Control or signal | What it would see here | Limit |
|---|---|---|
| The vendor's change history and notifications (Optimizely documents a "Snippet updated" webhook that "Fires when the project snippet is republished") | The step the attacker had to take: a write to the project | What the notification carries, whether it is signed, and who can delete it are **not documented**. It fires on every legitimate publish too. **We could not test it** |
| Enforced `script-src`, host-restricted | The second stage loading from an outside host | Defeated by `'strict-dynamic'` (section 6) and by in-file changes that stay on allowed hosts |
| Enforced outbound limits (`default-src`, or every fetch directive) | Theft of cards, cookies and screenshots to an outside host | Cannot see address swapping inside the page |
| CSP violation reports | The outside host, by name, when something is blocked or would be | Silent when everything stays on allowed hosts. The PCI guidance: "CSP does not maintain a baseline" |
| Report-only CSP | The same signal, without protection | The vendor's own login page shows the failure mode (section 9) |
| Subresource Integrity, with self-hosting | Refuses a changed file | Needs re-pinning on every legitimate publish; fails closed and silently |
| Fetching the served script and comparing hashes | That the file changed | Legitimate publishes change it constantly, so a diff alone is noise |
| Synthetic browser crawls | Scripts and requests on the paths crawled | Scheduled, and blind to stages gated on device or conditions |
| Payment fields in a provider-hosted iframe | Prevents card capture rather than detecting it | Does nothing for the address swapping or cookie theft |
| Server-side file integrity monitoring | Nothing | The changed file never sat on the operator's server |

**The PCI scope gap.** Requirements 6.4.3 (script inventory and authorisation) and 11.6.1 (change
and tamper detection) apply to payment pages and the pages that host payment iframes. The address
swapping, cookie theft and iOS stage ran on ordinary pages, where PCI does not reach. A merchant who
kept the vendor script off checkout was compliant, and still served the payload. And the vendor's own
separate PCI host: "the attacker's change was deployed via the PCI host too."

**The interval gap.** The PCI guidance concedes that periodic checks leave a window: "malicious
modifications could persist without detection between those times." The payload was rebuilt 26 times
inside one day and gone by the end of it. A weekly check, the documented minimum, would most likely
have run before and after and seen two clean pages.

---

## 6. What we tested

Three claims the ranking depends on can be settled in a browser, so we settled them rather than
inferring them. The harness serves pages from one local origin playing the website, with a CSP
header, and records requests on a second origin playing an unlisted outside host. Evidence is the
outside server's own request log, plus a marker the page writes. Every case is paired with a control
whose expected result is the opposite. All ten cases matched in Google Chrome 158.0.8127.37, and the
controls produced the opposite outcomes, so the harness can tell the difference. **One browser
only.** Firefox and Safari were not tested.

**`'strict-dynamic'` and the host allowlist.** With a nonce, `'strict-dynamic'` and a host
allowlist (the shape of the vendor's own documented example policy), a script inserted by the
trusted, nonced loader from an **unlisted** host ran. The same policy without `'strict-dynamic'`
blocked it. A plain `<script src>` from the unlisted host was still blocked. This is the CSP Level 3
specification working as designed: under `'strict-dynamic'` the host allowlist is ignored and trust
propagates from the nonced script. **Consequence:** under that policy shape, `script-src` cannot stop
a second stage loaded by the vendor's own trusted snippet. What remains is the outbound side.

**`'unsafe-eval'`.** With a host-restricted `script-src` plus `'unsafe-eval'`, a string passed to
`eval` ran; without it, it was blocked. Report URI says the vendor's documentation once told
customers to allow `'unsafe-eval'`; the page as we read it on 30 November does not mention it, and we
did not check an archived copy.

**Outbound limits.** `connect-src 'self'` stopped `fetch` and `sendBeacon` from leaving the browser:
no request reached the outside server. Without it, the same request arrived. `connect-src` alone did
**not** stop every outbound request type; `default-src 'self'` did. The practical rule: **set
`default-src`, or every fetch directive, not `connect-src` alone.**

The harness ships with the detection pack, so anyone can rerun it against their own browser.

---

## 7. Detection, ranked

**Ranking rule.** (a) Does it watch something the attacker *must* do: write to the vendor project,
load from a host, or send to one? (b) On the primaries' own accounts, on how many of A, B and C
would it have fired? (c) Does it leave evidence that answers "what ran"? (d) What does it cost, and
how much does it depend on the vendor? The deployable configurations, queries and validation status
are in the accompanying pack (Saluca Labs detection-content, campaign
`2026-11-vendor-script-at-source`).

**D1 (P0). The authorised-change join.** Alert when the script a browser receives from a vendor
changes and there is no matching publish **by your own people, through your own change process**.
Neither half works alone: vendor notifications fire on every legitimate publish, and a served-content
diff fires on every experiment. Joined, the alert means "a change nobody on our side made". It must
ask "did we publish this?" against your own process, not "is the publisher a known user", because
when the vendor lets someone act as your user, every vendor-side log names your user. Would have
fired on A (every injection, every rebuild, the reopened projects, the PCI host), B (the vendor file
changed with no change on Ticketmaster's side) and C (a change with no publish at all). Ranked first
because it watches the write and does not depend on what the payload does. **Conditional** on vendor
change notifications we could not test; the fallback is polling the vendor's change history.

**D2 (P1). Enforced, host-restricted `script-src`, without `'strict-dynamic'` and without
`'unsafe-eval'`, on pages that carry vendor scripts, with reporting on.** This is the shape that
protected the 24. Would have fired on A's outside-host second stage and on C. Ranked below D1 because
an in-file change that stays on allowed hosts defeats it, and because some vendor features may need
what it forbids. Our test shows why `'strict-dynamic'` must go for this to work.

**D3 (P2). Enforced outbound limits: `default-src` set, reports on.** Blocks theft to an outside
host; Report URI's 17 "partial" sites did exactly this. Cannot see address swapping inside the page.
High precision when it fires.

**D4 (P3). Keep every version of every third-party script as it was served, with headers, hash and
time.** Not a detection: the precondition for answering "what ran". Ranked here because it is the one
control whose absence the primaries record directly, and because 11.6.1 already asks for monitoring
of content "as received by the consumer browser".

**D5 (P4). Keep vendor scripts off payment and login pages; host payment fields in the provider's
iframe.** Both primaries say iframe-hosted card fields were out of reach. The vendor now gives the
same advice.

**D6 (P5). Subresource Integrity with self-hosting and an automatic re-pin on authorised publishes**,
for the pages that matter. Fails closed. The objection that vendor scripts change too often to pin
was put to a regulator, which did not accept it as a bare assertion: "The Commissioner does not
consider the mere fact that JavaScript may be used as a dynamic scripting language is, of itself, a
proper reason not to implement SRI." Operable only with a re-pin step tied to the authorised publish,
which is D1's change record again. Untested by us.

**D7 (P6). Behaviour monitoring inside the page.** Named in the PCI guidance, and the only control
that could see address swapping. Ranked last because it is a third-party script watching third-party
scripts, so it inherits the same trust problem, and no primary here shows it firing.

---

## 8. What actually found it

| Incident | What caught it |
|---|---|
| A Optimizely | A customer reported a malicious script, almost six hours after the vendor's "main attack" (vendor). Report URI's sweep counted it independently; how Report URI first noticed is not stated |
| B Ticketmaster and Inbenta | Card issuers' fraud correlation, card-scheme indicators, a member of the public comparing the vendor's file, customers' antivirus. The operator's own team "analysed Visa's indicators of compromise and failed to identify the malicious code" (ICO) |
| British Airways (not this class) | A third party told BA data was leaving its site. The ICO: "it is unclear whether or when BA itself would ever have detected the breach" |
| C polyfill.io | Public research; the domain sale itself was public months earlier |

As far as any primary says, never the site operator's own monitoring. The 24 sites whose policy
blocked the payload were protected; no primary says any of them noticed. That is stated structurally,
not as criticism of anyone named here.

---

## 9. The sentences written against interest

From the vendor, about its own detection:

> "A customer reports a malicious script on its website. This is how we found out."

> "it took too long to find it."

About its own login page:

> "On login.optimizely.com, that policy was in report-only mode, so the code was served."

About its own hardened PCI host: "the attacker's change was deployed via the PCI host too", and of
that hardening, "It doesn't replace change controls".

The first sentence is the spine of this paper, and it is generous to cite: the vendor did not have to
publish how it found out. Optimizely's account is the reason this analysis can be checked line by
line. Credit to Scott Helme and Report URI for the only measured evidence of which policies worked.

---

## 10. What this makes undetectable from the operator's side

1. **Changes that never leave the page.** Swapping a cryptocurrency address happens in the page and
   sends nothing out. Report URI: outbound limits do not stop it.
2. **A malicious change that stays on allowed hosts.** The PCI guidance: CSP cannot confirm whether a
   script changed its behaviour "unless it also contacts disallowed domains".
3. **What the visitor's browser captured.** The vendor: "We can't see what it captured inside a
   visitor's browser." No operator telemetry recovers it.
4. **Stages gated on device or conditions, from a crawler.** iOS-only here; device and condition gates
   in polyfill.io. A scheduled crawl that presents as a desktop sees a clean page.
5. **A change shorter than one check interval.** Weekly checks are compliant and can miss a one-day
   window entirely.
6. **Who published, when the vendor lets someone act as your user.** Every vendor log names your
   user. Only your own change process can say it was not them.
7. **Evidence after cleanup,** unless you kept the served copies (D4).
8. **A second stage under `'strict-dynamic'`.** By design, and demonstrated in section 6.

---

## 11. Limitations

- We had no access to any affected site's telemetry, CSP reports or logs, and no victim forensics.
- The vendor's account and Report URI disagree on when the attack began (07:51 and 04:21 UTC). We do
  not compute detection delays from either.
- Browser tests ran in one browser, Chrome 158. Results may differ in Firefox or Safari.
- Violation-report delivery is proven only on the older `report-uri` path. When a policy names both,
  Chrome uses `report-to`, and in headless Chrome 158 no `report-to` report reached our collector. The
  pack's report hunts are therefore checked against `report-uri` field names; the `report-to` path is
  proven only up to the browser deciding there was a violation.
- The vendor's change-notification webhook was not tested (no account). D1 is conditional on it.
- Whether the vendor's documentation ever required `'unsafe-eval'` was not verified against an
  archived copy.
- The PCI guidance was read from a third-party-hosted copy.
- The 178 organisations is a lower bound from a partial sample. Other counts (for example, more than
  450 domains, from another vendor) use different units and methods.
- Mandiant's report is pending. When it arrives, this paper gets a revision.

---

## 12. What would falsify this

- If a primary shows an affected operator's own monitoring detecting the change first, section 8's
  pattern weakens, and we will record it.
- If the vendor's change notifications cannot be relied on for every write, including by an
  impersonated user or on a reopened project, D1 falls back to polling and its rank holds only on the
  join.
- If Firefox or Safari treat `'strict-dynamic'` differently from section 6, the D2 guidance becomes
  browser-specific.
- If Mandiant's findings change the route or the window, sections 3 and 5 are revised.

---

## 13. What we are not claiming

- Not that Optimizely's snippet or CDN were defective. The CDN served what it was given. The route
  was a legacy sign-up flow and a legacy impersonation feature, both now removed in the vendor's own
  words.
- Not that any listed organisation was breached, that any visitor lost money, or that any device was
  compromised. No primary establishes those.
- Not that CSP "would have stopped it". A specific policy shape stopped the second stage on 24 of 256
  sites measured, and no policy stops in-page address swapping.
- Not that Subresource Integrity is unusable for vendor scripts. A regulator has said otherwise; it is
  costly and needs a re-pin process.
- Not that the September infrastructure proves one actor behind every wave. StepSecurity says it does
  not.

---

## 14. AI disclosure

Written with AI assistance, using Anthropic's Claude (Opus 5.5). The browser tests were run with a
harness written with the same assistance, and its source ships with the pack so the results can be
checked independently. The human researcher originated the analysis, made every go or no-go decision,
and is solely accountable for the claims. Section 10 exists because generated detection content tends
to overstate coverage.

---

## References

- Optimizely, incident record, November 2026. https://status.optimizely.com/incidents/ftw0fh9wx43z
- Optimizely, *Web Experimentation security incident update*, signed by its President and CISO, 25 November 2026. https://www.optimizely.com/field-notes/articles/web-experimentation-security-incident-update
- Optimizely documentation, *Update your site's Content Security Policies*, read 30 November 2026. https://docs.optimizely.com/web-experimentation/docs/update-your-site-s-content-security-policies-csp ; *Create a webhook*. https://support.optimizely.com/hc/en-us/articles/4410289675149
- Scott Helme / Report URI, *World's largest brands infected with malware via Optimizely*, 16 November 2026, updated 17 November. https://blog.report-uri.com/worlds-largest-brands-infected-with-malware-via-optimizely/
- Report URI, *Get the evidence before the attack*, 19 November 2026. https://blog.report-uri.com/get-the-evidence-before-the-attack-just-give-us-30-seconds/
- StepSecurity, *OptimJack: Optimizely-hosted scripts*, 17 November 2026. https://www.stepsecurity.io/blog/optimjack-optimizely-hosted-scripts-crypto-clipper-card-skimmer
- Socket, November 2026. https://socket.dev/blog/optimizely-supply-chain-attack ; Sophos X-Ops, November 2026. https://www.sophos.com/blog/hijacked-optimizely-snippets-served-malicious-code
- Information Commissioner's Office, penalty notice, Ticketmaster UK Limited, 13 November 2020. https://ico.org.uk/media2/migrated/2618609/ticketmaster-uk-limited-mpn.pdf
- Information Commissioner's Office, penalty notice, British Airways plc, 16 October 2020. https://ico.org.uk/media2/migrated/2618421/ba-penalty-20201016.pdf
- Sansec, *Polyfill supply chain attack*, 25 June 2024. https://sansec.io/research/polyfill-supply-chain-attack
- W3C, *Content Security Policy Level 3*, Working Draft, 27 October 2026. https://www.w3.org/TR/CSP3/ ; *Subresource Integrity*, Working Draft, 20 March 2026. https://www.w3.org/TR/SRI/
- PCI Security Standards Council, information supplement on requirements 6.4.3 and 11.6.1, March 2025, read from a third-party-hosted copy. https://developer.swedbankpay.com/assets/documents/guidance-for-pci-dss-points.pdf
- iTnews, AFP/France 24 and BleepingComputer, November 2026 (coverage, for named sites and HSBC's response).
- Saluca Labs, *Detection Without Indicators: Agent-Originated Intrusion*, concept DOI 10.5281/zenodo.21770780.
- Saluca Labs, *Bearer Authorship*, working paper, forthcoming.
