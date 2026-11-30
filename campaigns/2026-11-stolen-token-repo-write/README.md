# Stolen Token, Repository Write

Detection content for one class: **a stolen developer or CI token used to read and write GitHub
repositories.** Built from five primary accounts of that class (Grafana Labs, Aikido's wfx-loot,
tj-actions / reviewdog, Nx s1ngularity, SAP's own cap-js advisory and commits) plus Salesloft's
account via SecurityWeek and the 2025 Shai-Hulud primaries, and from GitHub's own documentation of
what its audit log records. The hook was SAP "Project Granite" (reported 26 November 2026); nothing
in this pack depends on SAP, and nothing here is evidence about it.

Defensive only. Apache-2.0. Part of [saluca-labs/detection-content](https://github.com/saluca-labs/detection-content).

"The assessment" below is Saluca's internal candidate assessment of 30 November 2026, which ranked
these detections and recorded which platform claims were verified (its section 13). It is not
published; every fact this pack relies on from it is restated here with its public source.

---

## What you cannot detect here

Written first, before any rule, per the house procedure. It decided which rules were worth writing.

- **A stolen token used the way its owner uses it.** Same repositories, same hours, same volume.
  A bearer token makes whoever holds it the actor of record; the credential is the identity, and
  there is no anomaly to find. Every rule here needs the thief to do something the owner does not:
  touch more repositories, write to the build path, delete evidence, weaken a control, or use a
  token that was supposed to be dead. A thief who reads one repository the owner reads daily is
  invisible to this pack and, as far as we can tell, to anything built on GitHub telemetry.
- **Which tool held the token.** GitHub sees a token, not a client. **No rule in this pack can
  identify an AI agent, and none claims to.** Commit author and committer fields are free text
  written by the client: SAP's April 2026 cap-js commits carry the author
  `claude <claude@users.noreply.github.com>`, which proves only that something wrote that string.
  Whether `api.request` carries a user agent is unverified (assessment section 13, claim 5), and a
  user agent would also be free text. Reports that an incident was AI-assisted cannot be settled
  from a defender's GitHub logs, even with full access.
- **Copying that happened before you were streaming.** GitHub Docs: "For GitHub Enterprise Cloud,
  access Git events via the REST API only with 7-day retention." Audit log streaming keeps Git
  events "for activity from the time the stream is enabled onwards", so it is not retroactive. An
  incident found after a week, without a stream already running, may leave you unable to say what
  was cloned. P1 (breadth) is a rule you deploy before the incident or not at all.
- **Copying that never touches GitHub.** A token stolen from a developer machine sits next to that
  developer's working copies. Exfiltrating local clones produces no GitHub event.
- **Organisations without the audit log API.** On the Team plan `GET /orgs/{org}/audit-log`
  returns 404 (we measured this on our own organisation; the endpoint is Enterprise Cloud only).
  Git events, `hashed_token` and streaming are Enterprise features. On Free and Team plans most of
  this pack has no input. P0 and P2 can still run from the Commits API; P6 runs entirely on the
  consumer side.
- **Tag moves on the free tier.** Unit 42, on the tj-actions chain: tag changes pushed to GitHub
  "are not recorded in the GitHub audit log for organizations and repositories using GitHub's free
  tier". The producer's log cannot show it, which is why P6 watches from the consumer side.
- **Anonymous clones of public repositories.** Whether these produce `git.clone` in the owning
  organisation's log is unverified. Do not read a quiet P1 as "nobody copied our public code".
- **Run-log content after deletion.** If an attacker deletes a workflow run, the log content is
  gone. Whether the audit log keeps `workflows.created_workflow_run` after
  `workflows.delete_workflow_run` is **not stated in GitHub Docs and not tested by us** (section 13,
  claim 1). P3 is written so that it does not depend on it: the deletion event itself and the
  run-number gap are the signals.
- **Which files a push touched, from the audit log.** `git.push` records that a push happened, by
  whom. It does not carry the file list as far as we read, and GitHub's push webhook page does not
  describe per-commit file lists either. P0 and P2 therefore need commit data you collect from the
  Commits API. Without that collector, P0 cannot run.
- **Whether modified code reached a build.** Without build provenance (attestations), nothing in
  GitHub telemetry tells clean from tampered after the fact. Review is the only answer, which is
  what Grafana did.
- **How the token was stolen.** Every rule here is post-theft. Endpoint compromise, CI workflow
  injection and leaked tokens are upstream of this pack and are covered (where they are covered at
  all) by other packs and other telemetry.
- **Self-hosted runner registration.** Shai-Hulud 2.0 registered self-hosted runners, and the
  assessment names this under P4, but no runner-registration event name appears in the GitHub Docs
  pages we checked. It is left out rather than guessed.

**Hunts versus alerts.** Every rule is marked. Anything keyed on ordinary developer activity
(editing a workflow, cloning many repositories, changing repository visibility, installing an app)
is a hunt until baselined in your organisation. The alerts are the rare events: evidence
destruction, a rotated token seen again, a signature-required branch rejecting a push.

## The short version

The class: an attacker holds a valid GitHub token (a personal access token, an OAuth token, a CI
token) and uses it to copy repositories and to change them. No exploit at GitHub is involved; the
platform does what the token allows. Documented cases:

| | Incident | What the token was used for | What caught it |
|---|---|---|---|
| A | Grafana Labs, May 2026 (own post-incident review) | "clone our entire repository collection"; a malicious commit via a bot identity, later reverted | The attacker's public extortion demand |
| B | wfx-loot, Nov 2026 (Aikido) | probe PRs into 61,764 repositories from 4,837 accounts; workflow and install-hook writes; changes reverted and runs deleted | A third-party malware feed; first detection not described |
| C | tj-actions / reviewdog, Mar 2025 (GitHub advisory, Unit 42) | a maintainer's leaked PAT used to move a release tag | A third party's runner egress anomaly detection |
| D | Nx s1ngularity, Aug 2025 (Nx advisory, Wiz) | publish pipeline altered; harvested tokens used to flip private repositories public | Outside reports |
| E | Salesloft, Mar-Jun 2025 (Salesloft via SecurityWeek; primary failed to fetch) | "download content from multiple repositories, add a guest user and establish workflows" | Found in retrospect, investigating the downstream theft |
| F | SAP cap-js, Apr 2026 (GitHub advisory, the commits themselves) | two unsigned commits to workflow files, 49 minutes apart | Public package analysis by researchers |
| G | Shai-Hulud 1.0 / 2.0, 2025 (GitHub blog, Unit 42) | repository creation and workflow writes in victims' accounts | Ecosystem researchers |

**In no documented case did the victim's own GitHub audit telemetry catch it**, as far as any
primary says. This pack is an attempt to make that sentence false for the next one, and it is
honest that the evidence it needs often did not exist in time.

## Data each rule needs, and what limits it

| Input | What it is | Availability caveat |
|---|---|---|
| **Audit log, streamed** | `git.clone`, `git.fetch`, `git.push`, `workflows.*`, `protected_branch.*`, `repo.*` and the rest, plus `hashed_token`, `programmatic_access_type`, `token_scopes` | Enterprise Cloud. Git events are not in the web UI; REST access to them has **7-day retention**. Streaming keeps them **only from when it is enabled**. `api.request` is streaming only and only if API Request Events is enabled. **Token data on Git events and for SSH and deploy keys is public preview** and may change. Team plan: no audit log API at all |
| **Commit files** | one row per (commit, file path) with the commit's signature status and author / committer emails | Collected by you from the REST Commits API. Not in the audit log; not described on the push webhook payload page. Field names in this pack are ours (see the schema below) |
| **Workflow runs** | one row per run with its run number | Collected by you from the Actions API. Field names are ours. Runs removed by your retention policy produce gaps too |
| **Action resolutions** | for each third-party action you consume, the tag you reference and the commit SHA it resolved to, observed over time | Collected by you, on the consumer side. Needed for P6 only |
| **Rotated tokens** | SHA-256 (base64) hashes of tokens you revoked, with the revocation time | Built by you at rotation time. Hash locally; never put a token value in a SIEM |

### Field names: what is verified and what is not

- **Event names** (`git.clone`, `workflows.delete_workflow_run`, `protected_branch.rejected_ref_update`
  and every other `action` value used here) and the token fields **`hashed_token`,
  `programmatic_access_type`, `token_scopes`** were read on GitHub Docs pages on 2026-11-30
  (assessment dossier 10). `hashed_token` is documented as the SHA-256 hash of the token, base64.
- **The envelope fields `action`, `actor`, `repo` and the timestamp** are the names SigmaHQ's
  existing `product: github, service: audit` rules use, and the names in exports we have seen. The
  assessment did **not** verify them against GitHub Docs. Check them against one line of your own
  export before deploying anything.
- **`repo.access`** is documented as a visibility change (description paraphrased in our capture).
  The field that would say "to public" is **unverified**, so no rule here filters on it; the rules
  fire on every visibility change.
- **The workflow event's branch field** and **the run-number field** are **unverified** names. They
  appear in the KQL and SPL as adapter columns (`head_branch`, `run_number`) that you map.
- **The commit, workflow-run and action-resolution schemas are pack-defined.** They are what your
  collector should emit, not GitHub field names.

The KQL assumes Sentinel functions named `GitHubAudit`, `GitHubCommitFiles`, `GitHubWorkflowRuns`
and `GitHubActionResolutions`, and a watchlist or table `RotatedTokens`, each returning the columns
in this table. The SPL assumes macros of the same names in snake case and a lookup
`rotated_tokens.csv`. Write those adapters once against your own ingestion.

| Adapter | Columns |
|---|---|
| `GitHubAudit` | `TimeGenerated`, `action`, `actor`, `repo`, `hashed_token`, `programmatic_access_type`, `token_scopes`, `head_branch` (unverified) |
| `GitHubCommitFiles` | `TimeGenerated` (first observed), `repo`, `ref`, `sha`, `path`, `author_email`, `committer_email`, `signature_verified` |
| `GitHubWorkflowRuns` | `repo`, `workflow`, `run_number` (unverified source field), `created_at`, `head_branch` |
| `GitHubActionResolutions` | `observed_at`, `consumer_repo`, `action`, `ref`, `resolved_sha` |
| `RotatedTokens` | `hashed_token`, `rotated_at`, `identity`, `note` |

## Ranked, and the ranking argued

The ranking rule, from the assessment: (a) does it watch something the attacker **must** do to
cause the harm, rather than something they may do; (b) how many of the documented cases A to G it
would have fired on, taking each primary's own account; (c) cost and precondition. **Modification
ranks above copying**, because modification is the harm that reaches customers and copying is the
harm that reaches only the victim.

| Rank | Detection | Fires on | Kind | Files |
|---|---|---|---|---|
| **P0** | Writes to the build and release path: workflow files, composite actions, release configuration, install hooks, build scripts, repository-stored developer-tool configuration. Strongest form: such a write followed within minutes by `workflows.created_workflow_run` in the same repository, or one identity making such writes across many repositories | B, D, E, F, G (5 of 7) | Hunt; the across-many-repositories form alerts | `sigma/p0-build-path-write.yml`, KQL Q0a-Q0c, SPL S0a-S0c |
| **P1** | Per-credential repository breadth: distinct repositories cloned, fetched or downloaded per `hashed_token`, against that token's own history | A, E, and SAP as reported | Hunt until baselined; alert once a 30-day baseline exists | `sigma/p1-token-repository-breadth.yml`, KQL Q1a-Q1b, SPL S1a-S1b |
| **P2** | Signature enforcement as a tripwire (`protected_branch.rejected_ref_update`), unsigned commits on release branches, and author or committer identity that does not match the authenticated pusher | F | Rejection: alert where signing is required. The rest: hunt | `sigma/p2-signature-and-attribution.yml`, KQL Q2a-Q2b, SPL S2a-S2b |
| **P3** | Evidence destruction: `workflows.delete_workflow_run`, `checks.delete_logs`, `artifact.destroy`, `actions_cache.delete`; a push followed by a run deletion; run-number gaps; build-path edits reverted within minutes | B, by design | Run and log deletion: alert. Artifact and cache deletion: hunt | `sigma/p3-evidence-destruction.yml`, KQL Q3a-Q3c, SPL S3a-S3c |
| **P4** | Governance and exposure changes: branch protection and ruleset weakening, visibility changes (singly and in bursts), membership and app changes, secret-scanning push-protection bypass | D, E | Mixed; marked per rule | `sigma/p4-governance-exposure.yml`, KQL Q4, SPL S4 |
| **P5** | Rotation verified by observation: a rotated token seen after its rotation time, or an affected identity's pre-rotation token still in use | A | **Alert** | `sigma/p5-rotated-token-sighting.yml`, KQL Q5a-Q5b, SPL S5a-S5b |
| **P6** | Consumer-side tag integrity: a third-party action tag you consume resolves to a different commit than before; actions referenced by tag rather than SHA | C | Tag move: alert. Unpinned references: inventory | KQL Q6a-Q6b, SPL S6a-S6b |
| **P7** | Runner egress | C (what actually caught it) | **Documented, not ruled** | this README |

Why this order:

- **P0 first** because it watches the step the attacker cannot skip to turn a write token into code
  execution or a publish credential: changing what the build runs. It fires on more documented cases
  than anything else. It needs a commit collector, which is its main cost. It is a hunt on its own
  because developers edit workflows legitimately; the follow-on run and the cross-repository breadth
  make it an alert.
- **P1 second** because it detects the lesser harm, copying, and because it **requires streaming
  already running**: without it, on Enterprise Cloud, it can only look back seven days. It is the
  only rule here that answers "what did they take".
- **P2 third** because it is cheap and precise but narrow: required signatures turn the attack into
  a rejected push, which is an audit event for free, and only F is known to have been unsigned.
- **P3 fourth** because it is rare in normal operation and therefore precise, but fires on one
  documented case and leans on a platform behaviour (claim 1) we could not verify. The run-number gap
  does not depend on that claim.
- **P4 fifth** because these events are low cost and well covered elsewhere. They fire on D and E.
- **P5 sixth by coverage, not by value.** It fires on one case, A, but it is the direct answer to
  Grafana's "We missed one": instead of trusting a rotation inventory, it checks for the inventory's
  error in observed token use. Implementable from documented fields. If you rotate after an
  incident, run it.
- **P6 seventh** because it lives on the consumer side and needs a resolution collector; it exists
  because the producer's free-tier audit log does not record the tag move.
- **P7 is not a GitHub-log detection.** In C, StepSecurity's anomaly detection flagged an
  unexpected outbound request from a CI runner. That is what actually caught it. A runner that
  talks only to an allowlist of destinations, with alerting on anything else, would have caught C
  regardless of tags or tokens. It belongs in network or runner telemetry, not here, and the
  transitive-egress pack in this repository covers egress from constrained environments.

## Deploy these first

1. **Turn on audit log streaming, including Git events, today.** It is not a rule, and without it
   P1, P5 and half of P3 can only ever look back seven days. Streaming is not retroactive.
2. **P3 run and log deletion** (`sigma/p3-evidence-destruction.yml`, first rule). Cheapest alert
   in the pack, rare in normal operation.
3. **P0 build-path writes with a following run, and across many repositories** (KQL Q0a, Q0b;
   SPL S0a, S0b). Needs the commit collector.
4. **P5 whenever you rotate.** Load the hashes of what you revoked and keep the rule running for
   at least 30 days.
5. **P2 by configuration:** require signed commits on release branches, then alert on
   `protected_branch.rejected_ref_update`.

## Limitations

- Every threshold (repositories per hour in P1, repositories per day in P0b, visibility changes per
  hour in P4) is a starting point picked for illustration, not measured. Baseline them.
- Bots, CI service accounts and backup or mirroring tools clone everything by design. P1 will fire
  on them until they are excluded by `hashed_token` or actor. Exclude by token hash rather than by
  actor where you can, so that a stolen bot token is still caught when used from somewhere new.
- The P0b and P2b joins attach a pusher to a commit by matching `git.push` events in the same
  repository within a few minutes. That is an approximation; busy repositories can mismatch.
- `hashed_token` on Git events is public preview; if GitHub changes it, P1 and P5 fall back to
  actor, which loses the distinction between an owner's two tokens.
- The P2 author-versus-pusher comparison will fire on every legitimate push of someone else's
  commits (merges, cherry-picks, rebases). It is restricted to unsigned commits on release
  branches for that reason, and it is still a hunt.

## What was actually validated

- `python tools/validate.py` (whole repository, 2026-11-30): all checks passed, 10 campaigns, 100
  unique rule ids; this pack contributes 17 Sigma documents and 5 indicator rows. That covers Sigma
  schema, UUID uniqueness across the repository, correlation references, house style and the secret
  sweep.
- `sigma check` (sigma-cli 4.1.0, pySigma 2.2.0) over `detections/sigma/`: result recorded below.
- `sigma convert -t splunk --without-pipeline` (pysigma-backend-splunk 3.0.1): result recorded
  below. This proves the rules are expressible, not that the output is the right search for your
  index.
- **The KQL and SPL have not been executed or parsed by any engine.** They are written against the
  adapter schema above and have not met a live tenant or index.
- **No rule in this pack has been run against live data or against telemetry from any of the
  incidents.** None of the primaries published audit log extracts. Our own organisation is on the
  Team plan, so we could not generate test events: the audit log API returns 404 there.
- The two platform claims that matter most were checked against GitHub Docs, not tested: streaming
  keeps Git events past seven days from the day it is enabled (stated); a deleted run leaves its
  creation event (not stated, not tested).

Per-rule status:

| Rule | Status |
|---|---|
| Sigma, all files | see "sigma-cli results" below |
| KQL Q0a-Q6b | written, not parsed, not run |
| SPL S0a-S6b | written, not parsed, not run |

### sigma-cli results

Run 2026-11-30 on Windows, Python 3.12, sigma-cli 4.1.0, pySigma 2.2.0 with its bundled ATT&CK
data (v19.2), pysigma-backend-splunk 3.0.1. (pysigma-backend-kusto was tried and fails to import
against pySigma 2.2.0, so no Sigma-to-KQL conversion was attempted; the KQL here is hand-written.)

| File | `sigma check` | `sigma convert -t splunk --without-pipeline` |
|---|---|---|
| `p0-build-path-write.yml` (2 rules) | no errors, no issues | converts |
| `p1-token-repository-breadth.yml` (1 base, 2 value_count correlations) | no errors, no issues | converts (correlations to `bin` / `stats dc(repo)`) |
| `p2-signature-and-attribution.yml` (2 rules) | no errors, no issues | converts |
| `p3-evidence-destruction.yml` (3 rules, 1 temporal_ordered correlation) | no errors, no issues | converts (correlation to `multisearch`) |
| `p4-governance-exposure.yml` (4 rules, 1 event_count correlation) | no errors, no issues | converts |
| `p5-rotated-token-sighting.yml` (1 rule) | no errors, no issues | fails without a pipeline, **by design** ("unhandled placeholder"); converts to `hashed_token IN (...)` with a test pipeline supplying dummy values through a `value_placeholders` transformation |

The checker was shown to fail on this pack before it passed: the first run reported one condition
error (`1 of a, b, c` is not valid Sigma; rewritten as `1 of selection_*`) and ten invalid ATT&CK
tags (`attack.defense-evasion` and `attack.t1562.001` do not exist in ATT&CK v19, which split
Defense Evasion into Stealth and Defense Impairment; retagged to `attack.stealth`,
`attack.defense-impairment` and `attack.t1685`).

Sigma checks that a rule is well formed. It says nothing about whether the rule fires on real
GitHub events: none of these has been evaluated against an event, real or synthetic.

## Scope and intent

Defensive. These rules detect misuse of stolen credentials against source repositories. Nothing
here describes how to steal a token, inject into a workflow, or exfiltrate; payloads are named only
at the level the primaries summarise them. No indicators from the incidents are shipped: the class
is the point, and the few incident strings the primaries contain (branch and file name patterns)
are trivially changed. `iocs/indicators.csv` says so.

ATT&CK mappings on the rules are **our inference** (inferred); no primary supplies one. Tags use
ATT&CK v19 names, so Defense Evasion appears as `attack.stealth` or `attack.defense-impairment`.

This pack names no platform as at fault. Bearer tokens act as their holder by design; the 7-day
REST window and the free-tier tag gap are documented product properties.

## Sources

- Grafana Labs, Joe McManus, "Post-incident review for TanStack npm supply chain ransom incident", 23 June 2026 (primary)
- Aikido, Oliver Smith, "wfx-loot campaign pushes CI secret stealer to tens of thousands of repositories", 12 November 2026 (primary vendor research)
- GitHub Advisory GHSA-mrrh-fwg8-r2c3 (tj-actions/changed-files); Unit 42, "GitHub Actions Supply Chain Attack: A Targeted Attack on Coinbase Expanded to the Widespread tj-actions/changed-files Incident", 20 March 2025 (primaries)
- Nx, GHSA-cxm3-wv7p-598c; Wiz, "s1ngularity: supply chain attack leaks secrets on GitHub", 27 August 2025 (primaries)
- Salesloft trust center update, as quoted by SecurityWeek, 8 September 2025 (primary failed to fetch; cited via SecurityWeek)
- GitHub Advisory GHSA-pvw4-cvr4-97p8 (cap-js), SAP's emergency pull requests and the two commits read via the GitHub API; Mend.io and Wiz research, 29 April 2026
- GitHub Blog, "Our plan for a more secure npm supply chain", 22 September 2025; Unit 42, "'Shai-Hulud' Worm Compromises npm Ecosystem in Supply Chain Attack", November 2025 (primaries)
- GitHub Docs: "Audit log events for your organization", "Identifying audit log events performed by an access token", "Audit log events for your enterprise", and the audit log streaming page (Enterprise Cloud), read 2026-11-30
- SigmaHQ's `product: github, service: audit` rules, for the logsource convention

Credit first to Grafana Labs, Nx and Salesloft for publishing accounts of their own incidents, and to
the researchers at Unit 42, Wiz, Aikido, Mend and StepSecurity whose work this rests on.

## AI disclosure

Written by Claude (an AI agent, Anthropic) working from a human-directed assessment, with the
rules, rankings and limitations to be reviewed by a human before release. Saluca's own tooling
uses Claude, and one documented case in this class (F) involves a commit author string naming
Claude; this pack draws no conclusion from that string, for the reasons given above.

## License

Apache-2.0.
