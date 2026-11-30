# Bearer Authorship: A Detection Engineering Analysis of Stolen Developer Tokens Against Source Repositories, and Why the Evidence Can Expire Before the Incident Is Found

**Cristian Ruvalcaba and the Saluca Agentic AI Research Team, Saluca LLC**

Working paper, version 1.0 - 30 November 2026 - current to 30 November 2026

Part of the Saluca detection engineering series. It applies the argument of *Detection Without
Indicators* (concept DOI 10.5281/zenodo.21770780) to source repositories: a legitimate credential,
used through the designed mechanism, with nothing malformed to find. The hook is SAP's reported
GitHub incident of late November 2026. The analysis does not depend on it.

Defensive material only. This paper contains no exploitation guidance, no targeting data and no
offensive code.

---

## Scope and provenance

**What this paper is about.** A class of intrusion: a developer or CI token, already stolen, used to
read and write source repositories on GitHub. How the token was stolen is out of scope, and in most
of the cases below it is unknown.

**What it is anchored on.** Five incidents whose own accounts carry forensic detail, read in full:

- Grafana Labs, *Post-incident review for the TanStack npm supply chain ransom incident*, May 2026.
  A minute-level timeline written by the victim.
- Aikido Security, research on the "wfx-loot" campaign, November 2026: compromised GitHub accounts
  pushing a CI secret stealer into tens of thousands of repositories.
- The tj-actions/changed-files and reviewdog compromise, March 2025: GitHub advisory
  GHSA-mrrh-fwg8-r2c3 and Unit 42's analysis.
- The Nx "s1ngularity" compromise, August 2025: Nx advisory GHSA-cxm3-wv7p-598c and Wiz's analysis.
- The Salesloft GitHub access of March to June 2025. **Salesloft's own trust-centre update could not
  be retrieved** (it requires JavaScript); its words are quoted here as reproduced by SecurityWeek.

Supporting: the Shai-Hulud npm worms of September and November 2025 (GitHub's blog, Unit 42), and
SAP's own April 2026 cap-js incident (GitHub advisory GHSA-pvw4-cvr4-97p8 / CVE-2026-46421, the
commits themselves, and Mend.io's reading of them).

**Platform facts** come from GitHub's documentation (Enterprise Cloud and organization audit-log
pages), read 30 November 2026.

**The SAP facts** come from SAP's statements to the press and from reporting. **None of them is
primary forensic material**, and each is labelled at the point of use. Der Spiegel broke the story on
26 November 2026; its article body is behind a paywall and was not read by us. Only the headline,
teaser and metadata were. A Handelsblatt report is cited by others for SAP's containment steps; the
copy of it we retrieved did not contain them.

---

## 1. The defender question nobody is answering

Coverage of SAP asks two questions: what did SAP lose, and was it AI. Neither can be answered from
public material, and neither helps the person who runs a GitHub organisation.

This question can be answered:

> **If someone used a stolen developer token against our GitHub organisation last week, to copy code
> and change it, would the evidence still exist today, and would anything we run have noticed?**

From the primaries, the honest default answer is "possibly not, and probably not". Three documented
platform properties drive it:

- Git clone, fetch and push events are not shown in the web interface. GitHub's documentation: "For
  GitHub Enterprise Cloud, access Git events via the REST API only with 7-day retention." A defender
  who was not already streaming or exporting the audit log may be unable to say, a week later, what
  was copied.
- Tag moves "are not recorded in the GitHub audit log for organizations and repositories using
  GitHub's free tier" (Unit 42, on the tj-actions chain).
- An attacker with write access can delete workflow runs. Aikido, on wfx-loot: "A missing run number
  in the workflow's history is often the only trace."

And one structural property, which is the subject of this paper.

---

## 2. The structural cause: bearer authorship

A bearer token makes whoever holds it the author of record. GitHub attributes every action to the
token's owner. Commit author fields are free text. Nothing in the platform's telemetry distinguishes
the owner, a thief, a script, or an AI agent using the same token.

We call this **bearer authorship**. It is not a GitHub defect. Bearer credentials work this way by
design, everywhere. It has three consequences for a defender:

1. **The anomaly has to be behavioural.** A stolen token used the way its owner uses it is, in the
   logs, the owner. Detection only exists where the thief's goals force behaviour the owner does not
   show: breadth, timing, or touching the build path.
2. **Attribution of the tool is out of reach.** Whether a person, a script or an AI agent drove the
   token cannot be settled from GitHub's logs, with any level of access. This bears directly on the
   SAP reporting (section 3).
3. **Rotation is judged by inventory, and the inventory can be wrong.** Section 6 returns to this,
   because it is where the one sentence in these primaries written against the author's own interest
   lands.

---

## 3. What is known about SAP, and what is not

| Fact | Status, current to 30 November 2026 |
|---|---|
| SAP "has identified suspicious activity and promptly implemented the necessary measures to protect its customers" | SAP statement to the press |
| "Based on our investigation to date, we have found no evidence of unauthorized access to customer business data" | SAP statement to the press |
| Employees' authentication tokens were stolen and used to copy and modify source code on GitHub | Reporting only, from anonymous insiders via Der Spiegel |
| Internal name "Project Granite" | Reporting (Der Spiegel) |
| AI agents may have assisted | Reporting only, anonymous, and hedged by Der Spiegel itself: "Womöglich" (possibly) |
| GitHub access limited, automated builds stopped, signing keys replaced | Reporting only, attributed to Handelsblatt; not found in the copy we retrieved |
| Tampered code reached a customer release | **No report says so.** SecurityWeek: "None of the reports indicate that tampered code was incorporated into software delivered to SAP customers." |
| Date of detection | Unknown. A 22 November date circulating in some summaries appears to be an index page's edit stamp, not a detection date |

**Read the scope of SAP's denial.** It covers "customer business data". It does not address source
code, tokens, builds or signing keys, which is what is alleged. That is precision, not evasion, and
this paper says only what the statement says.

**On the AI claim.** It rests on anonymous sources and the outlet that broke it hedged it. Under
bearer authorship it is also a claim that SAP's GitHub logs could not settle even with full access.
It may be true. It is not, today, a fact, and nothing in this paper depends on it.

**Do not conflate** three unrelated SAP items: the NetWeaver Enterprise Portal flaw CISA added to its
Known Exploited Vulnerabilities catalogue on 20 November 2026 (patched in 2025); SAP's separate
cap-js incident of April 2026 (section 4.F); and an October 2026 ransomware listing of an SAP
regional subsidiary, which SecurityWeek reports as not connected.

---

## 4. The class, from its primaries

Each case below begins after a token was stolen. The precondition is stated first, as the sources
state it.

**A. Grafana Labs, May 2026.** Precondition: malicious code ran on Grafana's self-hosted runners on
11 May and leaked credentials, which Grafana rotated. One was missed. Grafana's timeline (UTC): first
malicious commit through a bot identity at 07:21 on 14 May; "Data exfiltration of repos begins" at
13:28 the same day; the attacker publishes an extortion demand at 20:57 on 15 May; Grafana's security
team becomes aware at 08:30 on 16 May. In Grafana's words, the attacker "utilized that overlooked
credential to clone our entire repository collection", and "while our codebase was downloaded, it
was not altered." The same timeline records the malicious commit and, on 17 May, "All code changes
made by GitHub application accounts associated with the threat actor identified and reverted." Both
statements are true at once: attacker changes were made, found and reverted, and the delivered code
was not altered.

**B. wfx-loot, November 2026 (Aikido).** Precondition: stolen GitHub credentials; how they were
obtained is not stated. Scope, per Aikido: 4,837 accounts used to open probe pull requests into
61,764 repositories, of which at least 1,835 ran the payload. The campaign wrote to workflow files and
then cleaned up after itself, which is why the missing run number is "often the only trace."

**C. tj-actions and reviewdog, March 2025.** "We now know that reviewdog was compromised due to a
reviewdog maintainer's leaked PAT." The attacker "used the reviewdog maintainer's stolen PAT to
override reviewdog/action-setup's v1 tag". Unit 42 notes "a three-month gap between when the
attackers leaked" the token and its use, and that the tag move lets an attacker "almost completely
evade detection". It was caught by "StepSecurity when anomaly detection flagged" unexpected network
egress from build runners.

**D. Nx "s1ngularity", August 2025.** A CI token was stolen through a workflow triggered by external
pull requests; developer tokens were then harvested from infected machines and used in bulk to make
private repositories public. Wiz documents that the malware "leveraged AI command-line tools
(including Claude, Gemini, and Q)" already installed on developers' machines to search for secrets.
**This is the primary-sourced precedent for AI tooling in this class. It is not evidence about SAP.**
In it, the AI tool was driven by malware already running on the endpoint.

**E. Salesloft, March to June 2025.** Via SecurityWeek, Salesloft's update: "In March through June
2025, the threat actor accessed the Salesloft GitHub account", and was able to "download content from
multiple repositories, add a guest user and establish workflows." Read access, a membership change
and a workflow write, months before the downstream data theft through which it was found.

**F. SAP cap-js, April 2026 (supporting; not Project Granite).** Two unsigned commits, authored as
`claude <claude@users.noreply.github.com>` and 49 minutes apart, modified workflow files in SAP's
cap-js repository, including the release workflow (GHSA-pvw4-cvr4-97p8 / CVE-2026-46421). Mend.io
reads this as abuse of a developer's Claude Code GitHub integration. That reading is Mend's. Our own
reading of the commit objects is narrower: the author string is free text and proves nothing about
which tool or credential pushed. That is bearer authorship in a single commit.

**G. Shai-Hulud 1.0 and 2.0, September and November 2025 (supporting).** Repository creation and
workflow writes in victims' own accounts; the second wave also registered a self-hosted runner.
GitHub's response moved toward tokens with "a limited lifetime of seven days" and the deprecation of
legacy classic tokens. That is a statement about where the platform places the exposure: the token
itself.

---

## 5. Detection, ranked

**Ranking rule.** (a) Does the detection watch something the attacker *must* do to cause the harm,
rather than something they *may* do? (b) On how many of the cases A to G would it have fired, taking
each primary's own account of what happened? (c) What does it cost, and what must already be in
place? Modification ranks above copying, because modification is the harm that reaches customers.
Copying harms only the victim.

The deployable rules and hunts are in the accompanying detection pack (Saluca Labs
detection-content, campaign `2026-11-stolen-token-repo-write`), each with its validation status
stated. They run over GitHub audit-log exports or streams, and over commit data where noted. ATT&CK
mappings in the pack are inferred; no primary here supplies one.

**What the data costs you first.** On Enterprise Cloud, `git.clone`, `git.fetch` and `git.push` are
available "only via the REST API, audit log streaming, or JSON/CSV exports", and through the REST API
only for seven days. Streaming "exports audit and Git events data ... for activity from the time the
stream is enabled onwards", and GitHub's guidance is to "Keep your exported audit logs and Git events
data as long as you need to." **Streaming is therefore the precondition for P1, and it is not
retroactive.** Organisations on GitHub's Team plan have no audit-log API at all; for them several of
these detections reduce to webhook and commit data.

**P0. Writes to the build and release path.** Pushes that touch `.github/workflows/`, release
configuration, package install hooks or build scripts, by any identity, on any branch, and especially
on a non-default branch that a workflow triggers on, followed within minutes by
`workflows.created_workflow_run` on that branch. This watches the step an attacker cannot skip to get
code execution in CI or a publishing credential. Would have fired on B, D, E, F and G: five of seven.
Data: push and commit data (the push webhook carries up to 2,048 commits; the touched paths come from
the Commits API), plus workflow events.

**P1. Repository breadth per credential.** Group `git.clone`, `git.fetch` and `repo.download_zip`
by `hashed_token` (falling back to the actor) and alert when the number of distinct repositories per
token in a window exceeds that token's own history. Would have fired on A ("entire repository
collection"), E ("multiple repositories"), and on SAP as reported. Ranked below P0 because it catches
the lesser harm, and because it needs streaming already running. Token attribution on Git events is
in public preview.

**P2. Unsigned or unattributable commits on release branches.** Requiring signed commits on release
branches turns the attack into a `protected_branch.rejected_ref_update`, which is a detection at no
cost. Separately, flag pushes where the commit author does not correspond to the authenticated pusher
on `git.push`. Would have fired on F. Cheap, precise and narrow.

**P3. Evidence destruction.** `workflows.delete_workflow_run`, `checks.delete_logs`,
`artifact.destroy`, gaps in a workflow's run numbers, and reverts within minutes of a workflow-file
push. Rare in normal operation, so precise when it fires. Would have fired on B by design. **This
rank is conditional.** GitHub lists run creation and run deletion as separate audit events, but its
documentation does not say whether deleting a run leaves the earlier creation event in the audit log,
and we could not test it (our organisation is not on Enterprise Cloud). The run-number gap does not
depend on that answer.

**P4. Governance and exposure changes.** `protected_branch.destroy` and `.policy_override`,
`repository_ruleset.update` and `.destroy`, visibility changes (`repo.access`; the pack fires on
every change, because the field giving the direction is not confirmed in GitHub's documentation),
outside collaborators added (`repo.add_member`) and app installations (`integration_installation.*`).
Would have fired on D and E. Self-hosted runner registration, which G used, has no event name in the
documentation we read, so the pack does not guess one. Well covered elsewhere, so it is brief here.

**P5. Rotation verified by observation.** After a rotation, any `hashed_token` from the rotated set,
or any token of the affected identities issued before the rotation time, that still appears in the
audit log is the alert. Would have fired on A. It is worth the space because it inverts the usual
check: instead of trusting the inventory of what was rotated, it watches for what is still in use.

**P6. Consumer side: pinned actions and tag integrity.** Pin third-party actions by commit SHA, and
alert when a consumed tag's resolved SHA changes. Would have fired on C. Needed because the producer's
free-tier audit log does not record the tag move.

**P7. Runner egress.** Outside GitHub's telemetry, and documented rather than ruled in the pack. It
is named because it is what actually caught C.

---

## 6. The sentence written against interest

Grafana, about its own rotation:

> "At the time, we believed we had successfully rotated every credential involved in this incident.
> We missed one. I won't blame this oversight on hubris; the data we had at the time simply led us to
> believe our rotation was exhaustive. We were mistaken."

This is the spine of the response half of the class. Rotation is declared complete on the evidence
of an inventory, and the inventory is what was wrong. Grafana is not unusual in this; it is unusual in
saying so, with timestamps. P5 exists because of this sentence, and this paper exists in part because
Grafana published an unflattering account of its own incident.

---

## 7. What this makes undetectable

1. **A stolen token used the way its owner uses it.** Same repositories, same hours, same volume.
   The credential is the identity, and there is no anomaly to find.
2. **Copying that happened before you were streaming.** Seven days of Git events through the REST
   API on Enterprise Cloud; none at all on plans without the audit-log API. An incident found after a
   week may leave the defender unable to say what was copied.
3. **Copying that never touches GitHub.** A token stolen from a developer's machine sits beside that
   developer's working copies. Taking the local clones produces no GitHub event.
4. **Tag moves on the free tier** (Unit 42). Whether anonymous clones of public repositories appear
   in the owner's audit log is not established by GitHub's documentation, and we do not claim it.
5. **The contents of deleted run logs.** The deletion may be visible; what the run did is gone.
6. **Which tool held the token.** GitHub sees a token, not a client, and commit author strings are
   free text. Whether an AI agent was involved, at SAP or anywhere else in this class, cannot be
   confirmed or refuted from the platform's telemetry.
7. **Whether modified code reached a build, without provenance.** Without build attestations the
   defender cannot tell clean from tampered after the fact except by review, which is what Grafana
   did and what SAP reportedly did.

---

## 8. What actually found it

| Case | What caught it |
|---|---|
| A Grafana | The attacker's public extortion demand |
| B wfx-loot | A third-party malware feed, per Aikido; the first detection is not described |
| C tj-actions | A third party's runner-egress anomaly detection |
| D Nx | Outside reports: a social media post, a user's report to npm, GitHub issues |
| E Salesloft | Found in retrospect, investigating the downstream theft |
| F SAP cap-js | Public package analysis by researchers |
| SAP, November 2026 | Not disclosed |

As far as any primary says, it was never the victim's own GitHub audit telemetry. That is stated
structurally, not as criticism of anyone named here: the telemetry that could have caught these was
either not retained, not collected, or not watched for the behaviour that mattered.

---

## 9. Credit

This paper is possible only because others published accounts that do them no favours: Grafana Labs'
minute-level review; Nx's advisory; Salesloft's update; and the researchers at Unit 42, Wiz, Aikido,
Mend.io and StepSecurity who did the forensic work. GitHub's documentation is unusually explicit
about what its audit log does and does not retain, which is what makes section 7 checkable.

---

## 10. Limitations

- We had no victim forensic artefacts and no independent verification of any incident.
- Nothing about SAP's November incident is primary. Der Spiegel's article body was not read. The
  containment steps attributed to Handelsblatt were not found in the copy we retrieved.
- Salesloft's primary could not be retrieved; it is quoted through SecurityWeek.
- Whether deleting a workflow run removes the earlier run-creation event from the audit log is not
  documented and was not tested (P3).
- Whether `api.request` events carry a client identifier was not verified. We make no claim that any
  field identifies an AI agent.
- The detection pack's rules have been syntax-checked where stated in the pack, and have not been run
  against a live Enterprise Cloud audit stream.
- Platform behaviour, retention windows and preview features change. Current to 30 November 2026.

---

## 11. What would falsify this

- If GitHub's audit log, in some configuration, records which client or tool used a token, the claim
  in section 7, item 6 weakens, and the SAP AI question becomes answerable from logs.
- If a primary account of an incident in this class shows the victim's own GitHub audit telemetry
  finding it first, section 8's pattern weakens. We will add it.
- If deleting a workflow run is shown to remove its creation event, P3 drops to the run-number gap
  alone.
- If SAP publishes a technical account, this paper gets a revision (v1.1), whatever it shows.

---

## 12. What we are not claiming

- Not that SAP was breached as reported. SAP has confirmed suspicious activity and nothing more.
- Not that AI agents were involved at SAP, nor that they were not.
- Not that GitHub is at fault. Bearer tokens act as their holder by design; the seven-day REST window
  and the free-tier tag gap are documented product properties.
- Not that Claude Code, or any AI coding tool, is unsafe. In D the tool was driven by malware
  already on the machine; in F the evidence is an identity string in a commit. The precondition in
  both is a compromised endpoint or credential.

---

## 13. AI disclosure

Written with AI assistance, using Anthropic's Claude (Opus 5.5). Two of the cases discussed name
Claude: in D as one of the AI command-line tools malware abused, and in F as the free-text author of
two malicious commits. Readers should weigh that, and every factual claim here traces to a quoted
primary source or is labelled as reporting for that reason. The human researcher originated the
analysis, made every go or no-go decision, and is solely accountable for the claims. Section 7 exists
because generated detection content tends to overstate coverage.

---

## References

- Grafana Labs, *Post-incident review for the TanStack npm supply chain ransom incident*, May 2026. https://grafana.com/blog/post-incident-review-for-tanstack-npm-supply-chain-ransom-incident/
- Aikido Security, *Compromised GitHub accounts push CI secret stealer to tens of thousands of repositories*, November 2026. https://www.aikido.dev/blog/compromised-github-accounts-push-ci-secret-stealer-to-tens-of-thousands-of-repositories
- GitHub, advisory GHSA-mrrh-fwg8-r2c3 (tj-actions/changed-files). https://github.com/advisories/GHSA-mrrh-fwg8-r2c3
- Unit 42, *GitHub Actions supply chain attack*, 2025. https://unit42.paloaltonetworks.com/github-actions-supply-chain-attack/
- Nx, advisory GHSA-cxm3-wv7p-598c. https://github.com/nrwl/nx/security/advisories/GHSA-cxm3-wv7p-598c
- Wiz, *s1ngularity supply chain attack*, 2025. https://www.wiz.io/blog/s1ngularity-supply-chain-attack
- Salesloft, Drift/Salesloft application update (not retrievable by us). https://trust.salesloft.com/?uid=Drift%2FSalesloft+Application+Update ; as quoted in SecurityWeek, *Salesloft GitHub account compromised months before Salesforce attack*. https://www.securityweek.com/salesloft-github-account-compromised-months-before-salesforce-attack/
- GitHub, *Our plan for a more secure npm supply chain*. https://github.blog/security/supply-chain-security/our-plan-for-a-more-secure-npm-supply-chain/
- Unit 42, *npm supply chain attack* (Shai-Hulud). https://unit42.paloaltonetworks.com/npm-supply-chain-attack/
- GitHub, advisory GHSA-pvw4-cvr4-97p8 / CVE-2026-46421 (cap-js). https://github.com/advisories/GHSA-pvw4-cvr4-97p8
- GitHub Docs, *About the audit log for your enterprise*; *Streaming the audit log for your enterprise*; *Audit log events for your enterprise*; *Audit log events for your organization*; *Identifying audit log events performed by an access token*; *Webhook events and payloads* (push); *Deleting a workflow run*. https://docs.github.com/en/enterprise-cloud@latest/admin/monitoring-activity-in-your-enterprise/reviewing-audit-logs-for-your-enterprise
- Der Spiegel, *SAP wird Opfer von Hackerangriff*, 26 November 2026 (headline and teaser only). https://www.spiegel.de/netzwelt/sap-wird-opfer-von-hackerangriff-a-6648b5ce-5d74-48dc-86ea-9469705bb91d
- Help Net Security, *SAP stays tight-lipped on breach of its GitHub environment*, 30 November 2026. https://www.helpnetsecurity.com/2026/11/30/sap-breach-github/
- SecurityWeek, *SAP confirms cyberattack, source code reportedly compromised*, 27 November 2026. https://www.securityweek.com/sap-confirms-cyberattack-source-code-reportedly-compromised/
- Handelsblatt, 27 November 2026. https://www.handelsblatt.com/technik/ki/sap-it-sicherheitsvorfall-kunden-fordern-lueckenlose-aufklaerung/100273138.html
- Saluca Labs, *Detection Without Indicators: Agent-Originated Intrusion*, concept DOI 10.5281/zenodo.21770780.
