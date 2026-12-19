# seo-agent

SEO agent for Indian financial-content sites. Through **milestone 16** of the
build spec: a single-page audit behind `POST /audit`, multi-tenant Postgres with
row-level security, whole-site runs that cluster URLs by shape and audit
representatives instead of every page, site crawling gated on proven ownership,
a Google connection whose credentials are encrypted at rest, a scheduler that
audits on a cadence and emails what changed, nine checks of our own that a
general SEO tool does not have, and concrete fix proposals that a human
approves one diff at a time, and per-org metering with plan caps that refuse a
run before it touches anybody's server, a provisioning command that adds a
customer without adding code, and caller authentication, so the service can
finally be exposed to the people it is for.

## Status

| Milestone | State |
|---|---|
| 1. Vendor Tier 1 engine, perf tests quarantined, `POST /audit` returns real findings | **done** |
| 2. Postgres, tenancy, RLS, cross-tenant leak test | **done** |
| 3. Crawl + URL-pattern clustering + budget | **done** |
| 4. Ownership verification | **done** |
| 5. GSC OAuth + encrypted token store | **done** |
| 6. Scheduler + fingerprint drift + digest | **done** |
| 7. `engine_ext` vertical checks | **done** (9 checks) |
| 8. Proposals + approval diff | **done** (15 generators, 9 refusals) |
| 9. Metering + caps + billing | **done** (4 plans, 6 metered kinds, no payment credential) |
| 10. Second tenant, zero code changes | **done** (one command; a test proves no module names a tenant) |
| 11. Caller auth | **done** (magic-link sessions + org API keys; no password anywhere) |
| 12. Self-serve site onboarding | **done** (add a site, prove you own it, no CLI) |
| 13. The results surface | **done** (ask for a run; read runs, findings and inventory) |
| 14. The human-review loop | **done** (dismiss a finding with a reason, and put it back) |
| 15. A second person | **done** (invite, list, promote, remove; the last owner stays) |
| 16. Site lifecycle | **done** (change the schedule, retire a site, get the slot back) |
| 17. The activity trail | **done** (16 recorded acts; the actor outlives the actor) |
| 18. Leaving | **done** (export everything, close the account; purge is an operator act) |
| 19. The catalogue | **done** (58 checks published; the framing rule is now a test) |
| 19a. Audit fix | **done** (sign-in refuses honestly with no mail provider) |
| 20. Partial answers | **done** (counts come from SQL; every list says if there is more) |
| 21. Off-page | **done** (links imported from the customer's GSC export; reclamation; flags) |
| 22. Competitor gap | **done** (one paid DataForSEO lookup, owner-only, metered) |
| 23. Spend cap | **done** (hard per-plan ceiling on paid lookups, checked before the call) |
| 24. Browser UI | **done** (server-rendered sign-in, sites and findings; httpOnly cookie, CSRF) |
| 25. Self-serve site setup | **done** (add a site, prove ownership, ask for a run — from the browser) |
| 26. Self-serve signup | **done** (a stranger can create an account; org exists only after the address is proved) |
| 27. Billing | **done** (invoices derived from usage and frozen; no provider, and the default refuses) |
| 28. Deploy config | **done** (one image, two processes; a production boot refuses while an escape hatch is open) |

There is still no caller authentication, so **do not expose this.** The
arbitrary-URL endpoint is now off unless `SEO_AGENT_ALLOW_UNVERIFIED_AUDIT` is
set (`1`, `true`, `yes` or `on`); without it `POST /audit` answers 403
`unverified_audit_disabled`, and `/health` reports which way it is set. Site
runs go through `app/runner.py`, which cannot be called at all for a site whose
ownership has not been proven.

On a real run against altstock.in: 63 URLs discovered from one page fetch (the
sitemap did the work), clustered into 17 shapes, 12 pages audited. The three
templates — `/company/{slug}` (32 pages), `/insights/{slug}` (10),
`/sector/{slug}` (7) — are reported once each rather than 49 times.

## The vertical checks

Nine checks in `engine_ext/`, each gated on page kind, in three groups.

**Compliance-adjacent flags** — disclosure, promissory language, SEBI
registration, the mutual-fund risk statement:

| Check | Fires when |
|---|---|
| `fin-promissory-return-language` | the page promises an outcome ("guaranteed returns", "risk-free return") |
| `fin-advice-without-disclaimer` | recommendation-shaped content with no disclaimer anywhere, footer included |
| `fin-advisory-registration-not-stated` | recommendation-shaped content with no SEBI registration number or capacity |
| `fin-mutual-fund-risk-statement-missing` | fund content with no market-risk statement and no scheme-document reference |

Every one of these is **a flag for human review and nothing more.** No message
says a page is compliant, non-compliant, or violates anything, because this
tool cannot know: that depends on who published the page and what they are
registered as. A customer who reads "SEBI-compliant" off a dashboard and stops
asking their lawyer has been harmed by the product, so the rule is enforced by
a test that reads every message these checks can emit and fails on
"compliant", "violates", "illegal", "penalty" and their neighbours.

The corollary is that these checks are allowed to be over-sensitive. A page
warning readers *against* schemes that promise guaranteed returns matches, and
the message says so. A false positive dismissed in five seconds is the right
trade against missing the real one.

**Trust signals** — `fin-no-author-attribution`, `fin-no-content-date`,
`fin-content-date-stale`. Finance is the canonical YMYL category and an
unsigned, undated page about where to put money is one both readers and search
engines discount. Google publishes no byline rule, so these say in their own
prose that they are heuristics.

**Data honesty** — `fin-quote-without-as-of-timestamp`,
`fin-instrument-without-structured-data`. The house rule turned outward: a page
showing a price should say when the price is from, and a page about one
instrument should identify it to a machine. The structured-data message states
that Google publishes no rich result for share prices, because claiming one
would be a lie that a customer could check.

Two mechanics matter more than the check list:

- **Gating.** A contact page is not asked for a byline and a quote page is not
  asked for a publication date. A check that fires on every page of a site is
  noise that teaches people to close the report.
- **Evidence is the matched term, never the sentence.** Evidence feeds the
  fingerprint, so a sentence would mean the finding changes identity every time
  a copywriter touches the paragraph, and the digest would report a fix and a
  regression that never happened. Term matching is whole-word and
  plural-tolerant for the same reason: "guaranteed return" and "guaranteed
  returns" are one finding, not two.

Our checks also state `is_heuristic` outright instead of having it derived from
their prose. That derivation exists because the vendored engine exposes no
flag; a check of our own knows its own status, and a compliance flag hedges in
different words ("not a legal determination") than a ranking heuristic does.

## The proposals

A finding says what is wrong. A proposal says what to write instead, as a
unified diff against the element it touches, and waits for somebody to approve
it. Three rules decide everything in `app/proposals.py`, and each is enforced
by a test rather than by a comment.

**Nothing in this system applies anything.** There is no write credential for
a customer's site and no code path that could use one, so there is
deliberately no `applied_at` for anyone to set by asserting it. A proposal is
`draft`, `approved`, `rejected` or `superseded`. The only evidence we ever
have that a change landed is the next audit finding the problem gone, which
writes `verified_fixed_at` — observed, never claimed. The deliverable is a
changeset the customer applies through their own review and deploy, which is
a change their team can see, revert and own.

**A generator may not invent a fact.** Everything in an `after` is text the
page already wrote, the page's own URL, syntax, a short reviewable boilerplate
vocabulary, or an explicit `{{placeholder}}` for something only the customer
knows. So a long title is truncated at a word boundary rather than rewritten,
a missing description comes from the page's own opening paragraph, and a
structured-data block leaves the company name and ticker as placeholders. The
test for this reads every word of every `after` the generators can produce
against real-shaped pages and fails on any word the page did not write. A tool
that invents a listed company's legal name, and a customer who pastes it in,
have between them published a false statement about that company.

**No proposal drafts compliance language.** The four compliance-adjacent
checks from milestone 7 are flags for human review, and the fix for them is a
disclosure decision that depends on who published the page and what they are
registered as. Drafting the disclaimer would convert a flag into exactly the
verdict those checks are forbidden to assert — worse, a verdict in the
customer's own voice. Those ids are listed in `DECLINED` with the reason,
which is shown rather than hidden: "we are not drafting this for you, and here
is why" beats silence. Alt text is declined for a plainer reason — we fetch
HTML, not pictures, so anything we wrote would be a guess handed to a
screen-reader user as a description.

Two mechanics carry the integrity of an approval:

- **An approval is of one diff against one observed page.** `before_hash` is
  part of the unique key, so once the page changes the old proposal cannot be
  approved into it: a regenerated proposal is a new row and the undecided old
  one is superseded. The stored `diff` is frozen at creation and never
  recomputed, because an export has to show what somebody actually said yes to.
- **A rejection sticks.** Regenerating against an unchanged page returns the
  existing row, decision and all. Somebody who said no once should not be
  asked again every week.

There are no HTTP routes for any of this yet, for the same reason there is no
"connect" route: an approval is a statement by a named user, there is no login
to name one, and an endpoint that took a user id on trust would make the
record a lie rather than a gap.

## Metering, caps and the statement

Usage lives in `usage_events`, the rate card and all the arithmetic live in
`app/metering.py`, and the three rules are the same shape as the ones above.

**A usage event records what happened, not what was permitted.** Quantities
are counted off outcomes - pages whose audit returned a result, pages whose
fetch failed, discovery fetches the inventory reports, emails the provider
accepted - never off a budget or a plan limit. It is the same rule as
`urls_seen` vs `urls_audited` one layer down: the number a customer is billed
on has to be the number that happened. A page that failed is metered as
`page_failed` and never counts against an allowance, because it produced no
findings, no proposals and no report line.

**A cap is a refusal before the work, not a surprise on the bill.** The cap is
read in `runner.run_site_audit` next to the verification gate, before Google
and before robots.txt. A test hands a refused run a fetcher that fails the
test if it is ever called. Where some allowance is left but not enough, the
run is trimmed rather than refused and the trim is kept on the run, so no
report can present a short run as a complete one. A capped site keeps its
cadence and its failure count instead of climbing the backoff ladder: an org
out of allowance has not malfunctioned, and an upgrade should not leave them
waiting through an exponential delay. The owner is told once per billing
period, deduped by org rather than by site, because ten capped sites are one
piece of news.

**Nothing here charges anybody.** There is no payment credential in this
codebase and no code path that could use one, exactly as `app/proposals.py`
has no write access to a customer's site. What this produces is a *statement*:
a line-itemed derivation from stored quantities that a human reads before any
money moves, and that a finance team can recompute from the events themselves
- there is a test that does precisely that. `/health` reports
`payments_configured: false` as a fact an operator can read off the deployment
rather than a thing they have to trust.

Money is integer micros - a millionth of a rupee - and never a float. Pricing
happens when a statement is built, not when an event is written, which is the
one deliberate asymmetry with milestone 8: a proposal freezes its diff because
the page moves underneath it, while a rate card is policy and a statement
derived from quantities can be recomputed and checked. Freezing a price into
every row would mean a rate change had to rewrite history to stay consistent.

Plans are four rows in one table (`trial`, `starter`, `growth`, `scale`), and
every number a customer could be charged is in it; nothing else in the
codebase contains a price. A hard cap and a per-page overage differ by one
field. The free tier is a cap of a hundred pages, not a special case - which
is the same reason Altstock is tenant one rather than a branch.

## Adding a tenant

`python -m app.provisioning --name "..." --owner someone@example.in --plan
starter --site https://example.in` creates the org, its owner, and its sites,
and prints what the customer has to publish. `--list` shows every tenant with
its plan, its usage this period, and which sites are still unverified.

Writing this closed the gap it was meant to find. Until milestone 10 there was
no sanctioned way to create a tenant at all: orgs existed because test
fixtures hand-built them, which means tenant one was provisioned by hand and
tenant two would have been too - and "a second customer costs no code" is not
a property you can demonstrate with a procedure that lives in somebody's shell
history.

Three rules in `app/provisioning.py`:

- **The org and its first user are admin work; everything after is tenant
  work.** Creating an org is by definition not done on behalf of one, so it
  goes through `admin_session`. The moment the org exists, provisioning
  switches to `tenant_session` and adds sites through `repository.add_site`,
  which means the plan's site cap applies to tenant one exactly as to tenant
  two. There is no provisioning path around a cap, for the same reason there
  is no test backdoor into `verification.authorise`.
- **Nothing is verified.** It mints verification tokens and hands them back.
  There is no argument that marks a site verified - a test asserts the
  signature has no such parameter - so a tenant created by the most privileged
  code in the system is still uncrawlable until its owner proves ownership.
- **Validation happens before the first write.** A bad address, an unknown
  plan, a cadence that does not exist, or more sites than the plan allows: all
  refused with the org row never created. A failure partway through cleans up
  after itself rather than leaving a tenant with an owner and no sites.

A default per-run page budget is a site's share of the month, never the whole
of it, so a first weekly run cannot eat the allowance and make the second run's
refusal look like a broken product.

### What the second tenant found

`tests/fake_fund_site.py` is a mutual-fund site built to be unlike the stock
site in every way that could have been load-bearing: different URL shapes
(`/mutual-funds/`, `/insights/`, `/campaign/`), content in `<main>` and
`<article>` with chrome in `<nav>` and `<footer>`, quote data in a table, no
sitemap, and more pages than discovery can enumerate. Both tenants go through
one provisioning command, one verification gate and one worker pass, and a
test asserts that no file in `app/` or `engine_ext/` contains either tenant's
name - including the real first customer's, because the day the product knows
that name is the day the second customer costs code.

It found a real defect on the first run. The page-kind classifier matched its
body hints as substrings, so prose about **market capitalisation** read as
"market cap" and an analysis piece was classified as a quote page. The
consequences were the wrong way round in both directions: the page was exempted
from the byline and date checks - an unsigned, undated page about where to put
money being the exact case those checks exist for - and was asked for
structured data about an instrument it does not have. The classifier now uses
the module's own whole-word matcher, which is what everything else in it
already used, and the case is pinned in `tests/test_vertical_checks.py`. No
existing test had noticed, because every test page came from one site.

One thing deliberately not built: `Site.vertical` is stored and read by
nothing. Gating the check registry on it would be a seam with one real value,
so both tenants carry different labels and get the same checks, and a test says
so out loud rather than leaving the column looking like behaviour it does not
have.

## Who is calling

Sign-in is a code emailed to the address on the account, spent once for a
session token. There is no password in this codebase - no password column, no
KDF to misconfigure, no reset flow to abuse, nothing to brute-force - and a
test asserts that by what the code imports and what the schema stores rather
than by looking for the word.

```
POST /auth/request-link   {"email": "..."}   -> 202, always
POST /auth/exchange       {"code": "..."}    -> session token
GET  /auth/whoami
POST /auth/api-keys                          -> a key, secret shown once
```

Three rules hold the design together.

**A session names a person; an API key names an org.** A caller resolved from a
session carries a `user_id`; one resolved from a key carries `None`, because a
key is minted by a person and then used by a machine, and the machine is not
that person. So the approve and reject routes - which exist now, and did not
before, for want of anybody to name - call `Caller.require_user()` and refuse a
key with 403. Milestone 8 wrote down why: an approval recorded against someone
who never saw the diff would make the audit trail a lie, which is worse than
the gap it replaces. There is no `user_id` column on `api_keys` for a route to
read a person out of.

**Resolving a credential is admin work; everything after it is tenant work.** A
bearer token arrives with no org attached - finding the org *is* the operation -
so `app/auth.py` resolves it under `admin_session`, the same necessity
`models.py` already recorded for looking a user up by email. From there it hands
back a `Caller` and gets out of the way: minting, listing and revoking keys all
run under `tenant_session`, so row-level security has the final say on them too.
That boundary is why this is its own module rather than more functions in
`app/repository.py`, which is the tenant-session module. No route takes an
`org_id`, a `user_id` or an email as input - there is no parameter to tamper
with.

**What is stored is a hash, not the secret.** An OAuth refresh token is sealed
with `app/crypto.py` because we have to replay it to Google. A sign-in code, a
session token and an API key are only ever compared against what a caller
presented, so a hash is enough - and a hash cannot be stolen back out of the
database and used as a credential. The hash is a plain SHA-256, which would be
wrong for a password and is right here: these secrets are 256 bits from the
system CSPRNG, so there is no guessable structure for a slow hash to defend.
Each row's primary key is the credential's public half, so a lookup is one
indexed row and the comparison is constant-time against it.

A failed authentication says one thing. Missing, malformed, unknown, wrong,
expired, revoked, already spent: one exception, one message, 401. The
distinctions are in our logs, where they help us, and not in the response,
where they would only help somebody probing. `POST /auth/request-link` answers
identically for an address with an account and one without, because an endpoint
that can say "no such user" is an account enumerator with extra steps - a test
compares the two responses rather than trusting the intent. The one deliberate
exception is the burst limit, which answers 429: anyone who trips it has
learned the address is real, and it is set far above what a person reaches by
hand, because it is there to stop this service being used as a mailer and not
to hide accounts.

Session expiry is absolute and never extended. A sliding window would keep a
stolen token alive for as long as the thief kept using it, which is the opposite
of what an expiry is for; `last_seen_at` is recorded for the audit trail, not to
buy more time.

The emailed link is a code to paste, not a URL to click. A single-use token in a
GET URL is spent by whichever mail scanner or link prefetcher reaches it first,
and the customer is then told their own link is already used. Exchange is
POST-only, with no GET equivalent; when a front end exists it becomes a page
that posts the code, and the token still never travels in a URL. Nothing issues
a cookie either: with no browser application there is no CSRF story to tell, so
callers send `Authorization: Bearer <token>`.

## A run only speaks for what it fetched

`reconcile_state` closes any finding the run did not see again, which for a
whole-site run is deliberate — it is what lets one template fix close an
entire URL shape, since a site run has an inventory and a sampling plan behind
it. For a single page it would mean declaring every finding on every other URL
fixed because one page did not mention them, which is inference from what was
not observed. `persist_audit` therefore passes the page it fetched as
`covered`, and a page run can close findings on that page and nowhere else.

Latent rather than live when it was found: `POST /audit` is stateless, so
nothing in the product persists a single-page audit yet. It is guarded and
tested so whoever adds one does not have to rediscover it.

## Seeing the results

Milestone 13 gave the audit output a door. Before it, a customer could see
*proposals* - but a proposal only exists where a generator exists, so every
finding without one was invisible, and nothing showed that a run had happened
at all.

| Route | |
|---|---|
| `POST /sites/{id}/runs` | ask for an audit now; 202, because this queues work |
| `GET /sites/{id}/runs` | recent runs, anything unfinished first |
| `GET /sites/{id}/findings` | the lifecycle view, filterable by status and severity |
| `GET /sites/{id}/inventory` | what the last run saw, by URL shape |

**Asking for a run does not run it.** The route stamps the site and returns;
the worker picks it up on its next pass. A crawl of a few hundred pages inside
an HTTP request is a request that times out half way through somebody's site,
and the worker already owns claiming, budgets and failure backoff - so an
asked-for run and a scheduled one are the same code path. Three refusals: an
unverified site, a run already in flight, and no page allowance left.

**`run_requested_at` is a column rather than a timestamp in `next_run_at`.**
The shorter version was written first and was wrong. `claim_due_sites` filters
out sites whose cadence is `off`, which is what stops a stale `next_run_at` -
left by some future bug that pauses a site without clearing it - resuming a
crawl of a site whose owner switched it off. Writing "now" into `next_run_at`
would have made "paused with a leftover timestamp" and "somebody asked for
this one" the same row state, and the query has to crawl one and never the
other. Both cases now have a test, and removing the cadence filter fails the
paused one.

A honoured request is cleared in `record_schedule_outcome`, on failure too.
Leaving it set would turn one impatient click into a crawl loop.

**The inventory is where "observed is not inferred" surfaces.** `urls_seen`,
`urls_audited` and `count_is_lower_bound` are reported as three separate
facts. Collapsing them into one number would be the service inferring how big a
site is and presenting it as measured. `is_heuristic` survives to the API for
the same reason: a display or editorial judgement must not reach a caller
labelled simply as a problem.

## What we check, and what we will not claim

`GET /checks` — every check, what it looks for, filterable by `source` and
`flag_only`. Authenticated, any role: it holds no tenant data, but a prospect
asking what we check should be reading the website, and an unauthenticated
route is a surface maintained forever to save somebody a sign-up.

**58 checks**: 47 from the vendored engine, 1 security check, 9 of ours, and 1
that is about us. Almost no new prose — the engine already carried a
description per check in a dict nobody exposed, and `engine_ext` now carries
ours in the same shape beside the functions. `app/catalogue.py` merges them and
adds the two things only the product knows: where a check came from, and
whether it is flag-only.

**`flag_only` is the load-bearing field.** The four compliance-adjacent checks
read pages in a regulated industry, where whether a page is acceptable depends
on who published it, what they are selling and which rules bind them — none of
which can be read off HTML. They report what is present or absent and stop, and
each one carries the sentence saying so. That sentence travels *with the
finding*, not just in documentation the caller may not have read.

`FORBIDDEN_CLAIMS` makes the standing rule structural. A test sweeps every
description and note for the phrases this product does not use about a
customer's page — "non-compliant", "violates SEBI", "illegal", "will rank". It
is a test fixture rather than a display-time filter: a check that wants to say
one of these should fail the suite and be rewritten, not be quietly edited on
the way out.

**Findings now say what their check is.** `GET /sites/{id}/findings` carries
`means`, `flag_only` and `note` per row. An uncatalogued id gets `means: null`
rather than "no description available" — a gap is worth seeing, not papering
over. `engine-ext-check-failed` is catalogued too, because `engine_ext` turns a
crashing check into a finding rather than losing the page, and the customer
seeing that id should be told it is our bug and not their page.

## Who links to this site

The first thing in this product about the rest of the web, built under a hard
constraint: **this service cannot discover a backlink.** It has no index, it
cannot crawl the web, and `engine/url_safety.py` exists to keep every fetch
narrow and ownership-verified — the opposite of a crawler.

Search Console knows. Its API does not say: the Links report is the web
interface only, with a CSV export ([Google's own
docs](https://support.google.com/webmasters/answer/9049606?hl=en); the
December 2026 API additions still don't cover links). So the data arrives the
one authorised way it can — the customer exports it and uploads it. No
scraping, no third party, nothing fetched we were not invited to fetch.

**What the export actually is:** three aggregate reports — top linking sites,
top linked pages, top linking text — each a key and a count. None pairs a
source URL with a target URL, so `BacklinkRow` stores those three shapes as
they are. Reconstructing per-link rows would be inventing data the export does
not contain, which is the same sin as milestone 20's count-from-a-page.

**The useful part: reclamation.** `POST /sites/{id}/backlinks/reclaim` fetches
the linked pages and reports the ones that 404, redirect or cannot be reached,
ordered by how many links are at stake. Someone linked to a page, the page
died, the link is doing nothing. That needs no index and no third party — the
linked pages are the customer's own, on a site already verified.

**The security boundary.** The upload is a list of URLs this service then
fetches, which is the shape of request that earns a product an SSRF advisory.
Three gates: the host must match the verified origin **exactly** (a subdomain
is not a match — ownership was proved for one origin), `url_safety` refuses
private addresses, and the site must be verified at all. Rows that are not
this site's are counted and reported in `skipped_not_this_site`, because
silence would read as all clear. Two mutation tests exist solely to keep that
filter honest.

**Flags, not verdicts.** Concentration and promotional anchor text are
reported as `observed` plus `decide`, never as a judgement. Whether a link
profile is a problem depends on the industry, the site's age and what its
competitors look like — none of which is in a CSV. A test sweeps every flag
for "spam", "penalised", "unnatural", "toxic", "disavow".

**What it deliberately will not do:** place links. Not comments, forum
profiles, Web 2.0 properties, private blog networks or paid marketplaces.
That is link spam under Google's policies, it is the fastest route to a manual
action on exactly the regulated financial sites this vertical serves, and it
would mean writing to sites the customer does not own. `TestItDoesNotPlaceLinks`
is a test rather than a paragraph, so a later contributor who adds a poster has
to delete it to ship.

`SOURCES` is the seam: a paid index (DataForSEO, Ahrefs, Majestic) adds its
name there when competitor gap analysis is worth paying for. It is declared
rather than assumed because an index measures a different thing from Search
Console, and a profile mixing the two with no column saying which is which is
a number nobody can check.

## Deploying it, and the boot that refuses

A deployment fails differently from a bug. A bug is wrong behaviour you can
see. A misconfigured deployment is *correct* behaviour applied to the wrong
settings - a fourteen-day session cookie travelling over plain http, a site
crawled without anybody proving they own it - and at runtime none of that
looks like a failure. It looks fine. That is what makes it the most expensive
kind of mistake in this codebase, because every guarantee the earlier
milestones built is enforced in code that is working exactly as written.

So `app/boot.py` exists to refuse. Both escape hatches in this codebase are
named there with the guarantee each one drops, and a production process will
not start while either is on. It is a list of names rather than a clever
heuristic, because the thing being checked is itself a list of names - and a
test asserts the list is complete by grepping `app/` for `SEO_AGENT_ALLOW_*`
and failing if it finds one the module does not know about. A hatch the app
honours but the check forgets is the entire risk.

`SEO_AGENT_ENV` decides whether to enforce, and only the exact word
`production` does. A check that guessed "this looks like production" would
either block a laptop or wave through a server, and both are worse than asking
the deployment to say which it is.

The refusal happens in the container before uvicorn binds a socket
(`python -m app.boot && exec uvicorn ...`), because a refusal after the socket
is open protects nobody - the test asserts that order inside the `CMD` itself.
The app's startup hook checks again, for a process started some other way. It
reports every problem at once rather than dying on the first: one problem per
deploy would mean one redeploy per problem.

Missing mail is a warning, not a refusal. The service genuinely runs without
Resend, Google or a backlink index - the audit CLI, provisioning and the whole
test suite do - and refusing to boot over them would be the worse trade. The
operator is told, which is the part that was missing.

One image runs both processes, differing only in their command, so there is no
second build to keep in step and no chance of the worker running last week's
checks. It runs as a non-root user and writes nothing to disk.

**Migrations run in exactly one place.** Both services boot from the same
image, and two of them running `alembic upgrade head` against one database at
the same time is how a schema ends up half-applied. It is the web service's
pre-deploy step, which runs once per deploy before either process starts, and
a test counts the directives - ignoring the comment that explains why - to
keep it that way.

Nothing in `render.yaml` is a credential: every secret is `sync: false`, so
Render asks for it once in the dashboard. A test asserts that the only inline
value in the file is `SEO_AGENT_ENV: production`, and that neither escape
hatch is even *named* there - a name in the file is a name somebody can flip.

One thing this milestone corrected: `/health` reported `payments_configured`
as a literal `False`. True, but fragile - a constant saying "no payments"
would go on saying it after somebody wired a provider in. It now asks
`billing.payments_configured()`. Same answer today, and it stops being the
answer by itself rather than by somebody remembering to edit it.

## Billing, without the ability to charge

Every earlier milestone could say that **nothing here charges anybody — there
is no payment credential and no code path that could use one**. That claim
survives this one, and in a stronger form than "not got round to it".

A bill and a charge are different work. This does the bill: what is owed, for
which period, derived from what the meter recorded, written down so it cannot
drift. The charge is a `Provider` with one method, and the only provider in
the codebase is `NoProvider`, which **raises** — and is the default. A
deployment that has configured nothing cannot take money, and finds that out
as an exception where money would have moved, not as a silent success. Tests
assert there is no payment SDK imported anywhere in `app/`, no HTTP in
`app/billing.py`, and that the module reads no credential from the
environment.

Three rules carry the rest.

**An issued invoice is immutable.** `TRANSITIONS` is a table, not a chain of
ifs that can drift from the sentence above it; `status` moves forward only,
and a paid invoice cannot be voided, because erasing the record of money that
moved is not ours to do. Mistakes are corrected by voiding and reissuing.

**A bill is derived from recorded usage, then frozen.** Pointing an invoice at
live `usage_events` would mean a correction, a backfill or a deleted site
silently rewrites a bill somebody already paid. So `draft_invoice` computes
lines once and stores quantity, unit price *and* amount on each — a line with
only a total cannot be explained, and one with only inputs has to be
recomputed to be read. The plan name and price are stored too: a bill that
reprices itself when the rate card changes is not a bill.

**Non-payment reduces what an account may do, and deletes nothing.** Past a
fourteen-day grace period an org drops to trial *allowances* while every row
stays where it is. Deleting a late payer's data would be both a commercial
decision nobody asked for and an irreversible one.

That last rule needed a distinction the codebase did not have.
`plan_for_org` answers "what did they subscribe to" — what a page shows and
what an invoice is priced from. The caps need a different question: "what will
the service do next". Collapsing the two would tell a late customer they are
"on trial", which is false; they are on growth and behind on a bill. So
`allowances_for_org` is new, the three caps read it, and nothing else does.
The answer is derived from the invoices rather than stored as a flag on the
org, which means paying is the only thing needed to undo it — there is no
"suspended" bit that can be left set.

Hard-capped plans are never billed for overage. The allowance ran out and runs
were refused, so there are no pages to charge for; billing them would be
charging for a refusal.

## Signup, and the first table that belongs to nobody

A stranger can now create an account. It is the only route in the product an
unauthenticated stranger can use to cause rows to be written, so its shape
matters more than its size.

**The org is created when the code is verified, not when the form is sent.**
Writing the org first would let anybody create unlimited tenants under other
people's addresses — a tenant table full of junk and somebody else's inbox
full of our mail. What exists before verification is a `PendingSignup`: cheap,
expiring, and not a tenant.

**An address that already has an account gets a sign-in code instead.** Not a
refusal and not a different page. `User.email` is unique system-wide, so "that
address is taken" is exactly the sentence an enumerator is fishing for. The web
answer is byte-identical either way; the difference is in the mailbox of
whoever owns the address, which is the one place it is safe to say. That is
also why `/app/code` accepts both kinds of code — the person cannot know which
one they were sent.

Every account starts on `trial`, which allows no paid lookups at all, so a
signup can never cost money before a human has spoken to us. Nothing in
`app/signup.py` mints a session: completion calls `auth.request_login` and
`auth.exchange_login_token`, the same two audited functions the sign-in page
uses, so there is still exactly one way to create a credential here.

### A new category of table, and the check that was missing

`pending_signups` is the first table in this schema that belongs to no tenant,
and it has to be — an org does not exist yet. That turned out to be more
dangerous than it sounds. RLS is generated from `TENANT_TABLES`, the role grant
is `on all tables in schema public`, and **nothing compared the schema against
either list**. A table outside `TENANT_TABLES` therefore got no policy while
`app_rw` kept full grants: every request-serving session could have read every
pending signup's address.

So the table is declared in a new `GLOBAL_TABLES`, each entry carrying the
reason it is allowed to be global, and the migration gives those tables RLS
**enabled, with no policy and deliberately no FORCE**. The three together are
the protection:

* `app_rw` — every request-serving session, via `SET LOCAL ROLE` — holds grants
  but matches no permissive policy, so it reads nothing;
* the owner, which is what `admin_session` connects as, is exempt while FORCE
  is absent, so the one path allowed to create an org still works.

Reverse any of the three and a customer can read other people's signups. A
test now asserts every table is in exactly one category, and another reads
`pending_signups` through a real `tenant_session` and expects nothing back.

The same gap had a second half: `tests/conftest.py` derived its cleanup from
`TENANT_TABLES`, so rows in the new table survived between tests and one test
could see another's. It derives from both lists now.

### A patch that reported success without landing

Worth recording because the failure mode is invisible. The migration edit was
applied by a script that prints per-change progress and writes the file at the
end. A later assertion in the same script failed, the process died before the
write, and the change existed only in memory — while the log said it had been
applied. It was then easy to believe, since the file *did* contain a related
edit made separately.

What caught it was checking the database rather than the log:
`relrowsecurity` was still false on a table whose protection I had just
"applied". Every patch script in this milestone now reads the file back and
asserts the new text is on disk, and the mutation runner does the same before
trusting a mutation.

## The browser UI

Server-rendered Jinja templates at `/app`, so there is no Node toolchain, no
bundle to keep in step with the API and no second deploy target. Autoescaping
is the reason for a template engine rather than string formatting: a finding's
message and a page title both quote somebody else's website, and they are
rendered here.

Every page is a thin reader of the same repository functions the JSON API
calls, so the two surfaces cannot drift into disagreeing about what is true.

### The cookie, and the CSRF story auth declined to invent

`app/auth.py` had said why it issued no cookies — *"a `Set-Cookie` with no
front end to receive it would mean inventing a CSRF story for a surface that
does not exist."* That surface now exists, so `app/browser.py` is that story,
deliberately a **separate module**: the credential core is audited and heavily
tested, nothing here changes how a token is minted, hashed or resolved, and
its claims stay true.

A session lasts fourteen days. That long a credential in `localStorage` is
readable by any script that gets into the page, so one XSS becomes two weeks of
account access — hence `httponly`, which costs a CSRF defence and is worth it.

Two independent defences, because each covers what the other does not:
`samesite=lax` stops a cross-site POST carrying the cookie at all, and a signed
token in every form covers same-site injection, a subdomain the customer also
runs, and browsers that ignore the attribute. The form token is
`HMAC(subkey, session_token)`, so it is **bound to one session** — another
customer's valid token is refused, which a bare double-submit cookie cannot
promise. The subkey is derived from the existing keyring with a
domain-separation label, so it needs no new secret to deploy and is not the
same bytes as the AES key.

No keyring means no form token and a raised error, never an unsigned form: a
CSRF defence that silently degrades looks present in review and is absent in
production. `Secure` is on by default and only `SEO_AGENT_ALLOW_INSECURE_COOKIE`
turns it off, loudly, every time it is read.

The UI tests run over `https://testserver` for a related reason — a `Secure`
cookie is never sent over plain http, so testing on http would have meant
either a suite that looks broken or setting the insecure opt-out and testing a
cookie production never issues.

### Self-serve setup, and three bugs the tests found

A customer can now add a site, publish one of three proofs of ownership, and
ask for a run, without an API client. Each page drives the same function the
JSON route drives — `repository.add_site`, `verification.instructions`,
`verification.verify`, `verification.authorise`, `scheduler.request_run_now` —
so the plan cap, the duplicate check, the cooldown and the crawl capability
are the ones already tested, not a second set that could disagree.

`verification.SELF_SERVE_METHODS` decides what the page offers, so `gsc` is
absent: it needs an OAuth connection, and a button for it would be a dead end.

Three things went wrong and are worth recording.

**The form was a way around the origin validator.** `SiteBody._a_real_origin`
is the only thing standing between the database and rows like `not a url`,
`ftp://example.in` or `https://example.in/some/path` — none of which are
sites, and none of which can ever be verified. A form post does not go through
Pydantic, so the browser bypassed it completely. The route now constructs
`SiteBody` itself rather than growing a second validator that could drift.

**`/app/sites/new` did not exist.** It was declared after
`/app/sites/{site_id}`, and FastAPI matches in declaration order, so "new" was
read as a site id, failed to parse as a UUID, and the page answered 422. The
order is now pinned by a test, because reordering them breaks it silently.

**A refused check would have overwritten the real failure.** The first draft
recorded the cooldown message on the site row, which would have replaced "no
TXT record found" — the thing the customer needs — with our own rate limit.
A refused check is not an observation, so it now writes nothing.

Two mutations in this milestone were invalid Python and were caught and redone:
one passed `status_code` twice, one deleted a variable after the check that
used it. A mutation that fails to compile, or that leaves the guard it claims
to remove, proves nothing.

### What a surviving mutation found

A mutation that turned the sign-in form into an account enumerator **passed**.
The reason was instructive: the route had an `except InvalidCredential` that
could never fire, because `request_login` returns `issued=False` for an unknown
address rather than raising. Dead error handling that looked like it was doing
the enumeration defence. Meanwhile the exception it *can* raise, `RateLimited`,
was unhandled — a 500 for any customer who asked for a code twice. Both fixed,
and both now have mutations that fail.

## The one thing this product pays for

Milestone 21 could describe a link profile the customer already had. It could
not answer the question anybody actually asks — *who links to my competitors
and not to me?* — because that needs an index of the whole web, and this
service has none by design.

So it buys that one answer. `app/dataforseo.py` is the fourth documented
exception to the rule that every fetch goes through `engine/url_safety.py`,
alongside `app/oauth.py`, `app/gsc.py` and `app/email.py`, and it keeps their
shape exactly: one frozen endpoint constant, an allowlist asserted by exact URL
**and** by host, and one function in the file that can reach the network (a
test counts `requests.post(` and asserts it appears once).

The gap is one paid call, not two result sets intersected locally:
`domain_intersection` with the competitors as `targets` and the customer's own
origin in `exclude_targets`. The request body shape was read from [the
published docs](https://docs.dataforseo.com/v3/backlinks/domain_intersection/live/),
not guessed — `targets` is an *object* keyed `"1"`–`"20"`, and the referring
domain lives at `items[].domain_intersection["1"].target` rather than at the
top of the item. Both are things a reasonable guess gets wrong.

**Money changes three things**, because every other network call here is free:

- **Only a person can authorise it.** `require_role("owner")` excludes an API
  key by construction — a key names an org and no human. Automating a paid
  lookup is a thing to ask for with your eyes open, not to inherit from a key
  issued for reporting.
- **The charge recorded is the supplier's own figure**, read from the response
  *before* the status check, so a refusal that was still billed is recorded as
  billed. A metered quantity is an observed count everywhere else in this
  codebase, and a price list is not an observation.
- **Nothing buys without being asked.** The worker never calls it; a test
  greps `worker` and `runner` for the module name.

The supplier's cost deliberately does **not** go into the usage event's
`cost_micros`. That field is what *this service charges*, priced from the rate
card at statement time; writing a supplier's figure there would misstate every
statement it appeared on. The spend is recorded in the activity trail, where
"what was spent, and who asked for it" is the question. `backlink_gap_query` is
an informational metered kind, not a billable one.

**The two sources are kept apart.** A third-party crawl has a different
definition of a link and a different index from Search Console, so
`MIXABLE_SOURCES` is empty and every row says which source it came from. A
referring-domain count assembled from both would be a number with no definition
behind it. `UPLOAD_SOURCES` is declared separately from `SOURCES` for a related
reason: a paid index is a source of rows, but nobody uploads a file for one,
and a route that accepted `dataforseo_gap` as an upload would parse index data
with a reader written for a GSC export.

### The ceiling on spend

An owner could otherwise call the paid route as often as they liked. The cap is
a per-plan monthly allowance — `trial` 0, `starter` 10, `growth` 50, `scale`
200 — checked in the same session that just proved site ownership, **before**
the call goes out. A cap checked afterwards is a record of overspend, not a
limit on it.

**It counts lookups, not dollars, and that is not a shortcut.** A dollar cap
cannot be enforced: the supplier reports what a call cost in its reply, so the
figure only exists once the money is gone. A count can be checked first, and it
bounds spend anyway, because the row limit is capped at `MAX_ROWS` — so one
lookup has a known maximum cost. Capping calls is a spend cap with the
arithmetic done in the one direction that can still refuse.

The counter counts **rows of `usage_events`**, not the sum of their quantities,
and that distinction is the whole correctness of it: a `backlink_gap_query`
event's quantity is referring domains returned, so summing quantity would read
one 400-row lookup as 400 lookups and refuse the next one with the allowance
barely touched. A mutation test swaps `count()` for `sum(quantity)` and the
suite catches it.

`trial` allows none at all, because a free signup that can spend the product's
supplier balance is one somebody will automate.

Unlike pages, there is no overage field and no way to run over. The other
allowances meter work this service does on its own machines, where an overage
is a business decision; this one meters money leaving for a supplier, and an
allowance that silently becomes a bill is the wrong default for spend somebody
else triggers. Every answer carries the remaining allowance, so the ceiling is
visible before it is met rather than only when it is.

Results are prospects, never a buying list. A domain linking to three
competitors may be a trade publication worth pitching, a directory nobody
should pay for, or a site that linked to a rival once in 2019 — and this
product cannot tell those apart.

## An answer says when it is partial

Three list routes carried a `limit` and the rest carried none, but the real
problem was shared by all of them: **no response said whether it was
complete**. A caller reading 500 findings could not tell a whole answer from
the first page of four thousand.

`GET /sites/{id}/findings` went further and built its `counts` by walking the
page it had just fetched. A site with **601 open findings reported 500 open** —
not a smaller page of a true answer, a false number, on the customer's main
screen. A failing test proved it against a real database before anything was
changed.

That is the one thing this codebase refuses to do anywhere else. Runs carry
`urls_seen` beside `urls_audited` and a `count_is_lower_bound` flag precisely
so a number is never quietly smaller than the truth; `GET /sites/{id}/inventory`
had been making that argument in its docstring the whole time. The lists had
simply never been held to the same standard.

**Now:** `total` is counted in SQL over the whole filtered set, and every paged
route answers with `returned`, `total` and `has_more`. The page and its count
are built from one shared query (`_proposal_query`), because a total taken from
a differently-filtered query is a worse lie than no total at all.

`LIST_PAGES` and `WHOLE_ANSWER` name **all 17 GET routes** between them, each
whole answer carrying the reason it is safe to return everything — a plan caps
how many sites an org has; a silently truncated member list would hide somebody
who has access; a half-applied changeset is worse than a large one.

The map is not documentation. Each paged route reads its default page size out
of `LIST_PAGES` **in its signature**, so deleting an entry does not fail a test
later — the module stops importing and the service does not boot. Milestone
17's completeness map could be broken and caught; this one cannot be broken.

One deliberate asymmetry: `repository.proposals_for_site` still defaults to
*no* limit. The route pages, the approval flow does not. A changeset built from
the first hundred proposals of a larger set would apply part of something a
person approved as a whole, and a test pins that default.

## Signing in needs a mail provider, and says so

Found by booting the service against a real database rather than by a test —
which is the point worth recording.

`POST /auth/request-link` used to answer `202 "a sign-in code is on its way"`
to a real account holder even when no mail provider was configured.
`auth.request_login` was honest about it: it issues the token, logs a warning
and leaves the code unreachable, "which is better than pretending it was
delivered". The route then made exactly that pretence. A deployment that had
lost its Resend key looked healthy, no customer could ever sign in, and the
only trace was one warning per rejected attempt.

It now returns **503 `email_not_configured`**, and says plainly that the fault
is ours and not the caller's address.

Two things about where that check sits. It runs **before the address is looked
up**, so the answer depends only on this deployment's configuration and is
identical for every address — closing this hole must not open an account
enumerator, and a test asserts that a known and an unknown address still get
the same reply. And returning early mints no token: an unreachable token is
not harmless, because it counted towards the sign-in burst limit, so enough
refused attempts would have locked the address out as well.

The library underneath is deliberately unchanged. `auth.request_login` is how
the provisioning CLI, the audit tooling and the whole test suite obtain codes,
and its behaviour was never the dishonest part — only the route's claim was.

`startup` now logs the missing provider once at boot, where an operator reads
it, rather than only once per locked-out customer. A warning and not a refusal
to boot: provisioning and the test suite run happily without mail.

## Leaving

| Route | |
|---|---|
| `GET /org/export` | everything, as one JSON document — owner only |
| `POST /org/close` | stop everything and close the account — owner only |

A customer who cannot get their data out is a customer who stayed because
leaving was hard.

**The export** is read through `tenant_session`, so row-level security is what
guarantees the document holds one tenant's rows — `export_org` runs no
`where org_id = ...` on purpose, since writing one would turn a tenancy
guarantee into something a function remembers to do.

**A credential is not data you take with you.** It is a key to a door you are
leaving. The verification token, the API key hashes and the sealed Google
tokens are withheld; what the document carries instead is that they existed —
this site was verified, a key called `ci` was made on this date, Search Console
was connected to this account. The document lists what it withheld and why, and
a test sweeps the data for every credential prefix.

`TABLES` and `WITHHELD` together name **every column of every exported table**.
A test walks the models against them, so a column added later cannot default
into the document (how a secret gets out) nor default out of it (how somebody's
data quietly stops being theirs).

**Closing is not deleting.** Every row stays: each site is archived, every live
API key is revoked, the org is marked closed — and the export keeps working, so
an operator can undo a closure made by mistake. Sessions are deliberately left
alone, because whoever just closed the account is holding one and still needs
their data. `confirm` must be the organisation's exact name: this is the one
act a customer cannot undo themselves.

Afterwards every route refuses the caller with **403 `account_closed`** — not
401, which would send a signed-in person round the sign-in loop forever trying
to fix something signing in cannot fix. The check lives in the `current_caller`
dependency, where no route can forget it, and `CLOSED_ACCOUNT_MAY` is the short
allowlist: the export, whoami, and the statement. A closure that locked you out
of your own export would make "export first" advice you had to follow
perfectly, on the first try, with no second chance.

**Purging** — `python -m app.provisioning --purge <org-id> --confirm "<name>"` —
is the only thing in the product that destroys data, and it is an operator act.
It refuses an account that has not been closed first, so destroying is always
the second step, and it deletes one row and lets the schema's own cascades do
the rest.

A self-serve button that irreversibly erased the audit trail would be bad for
both sides: the customer loses the record of what was done on their behalf, and
so do we.

## What happened in this organisation

`GET /org/activity` — newest first, filterable by site and by action.

Three columns already answered "who" for one act each — `finding_state.ignored_by`,
`proposals.decided_by`, `api_keys.created_by` — and all three are `SET NULL`
when the person leaves. That is right for them: they describe the current state
of one row, and a departed colleague's id is no use there. It is wrong as a
record of what happened, and once invites existed the gap became real — the
trail you want is the one covering somebody who has since been removed.

Two rules hold it together:

* **A line is written in the same transaction as the act.** `activity.record`
  takes the session the act is happening in. There is no logging step that can
  be skipped or lost, a rolled-back act leaves no line claiming it happened,
  and a successful one cannot be missing its line.
* **An action id is permanent**, like a check id. `ACTIONS` is the vocabulary
  and `record` refuses anything outside it: a typo in an action string is a
  silent hole in the trail, and a hole is worse than an error.

The actor is stored twice, deliberately. `actor_user_id` points at the row
while it exists, for filtering by person; `actor_label` is the address or key
label copied in at the time and survives the row being deleted. `actor_kind`
explains a null user id rather than leaving it ambiguous — an API key names an
org and no person, and the scheduler acts with no credential at all.

**Nothing here is a credential.** A rotated verification token is recorded as
having been rotated; a created API key by its label. A test sweeps every
stored line for every credential prefix.

**Every mutating route declares itself.** `RECORDED_WRITES` maps each one to
its action and `UNRECORDED_WRITES` lists the rest with a reason — sign-in
(which belongs in request logs, not a table every member reads), the stateless
audit, the DNS check (the act is the world's, not the caller's), Google's
callback, and your own mail preference, which is nobody else's business. A test
walks the app's own route table against both, so a new route cannot ship
without somebody deciding which it is. That decision is cheap now and
impossible to reconstruct later from an empty trail.

Append-only: nothing in this codebase updates or deletes a row. A trail
somebody can edit answers "what happened" with "whatever was convenient
afterwards".

## What mail you get

| Route | |
|---|---|
| `GET /me/notifications` | what you receive |
| `PATCH /me/notifications` | turn the weekly digest on or off, for yourself |

Until invites existed, an org had one user and "every user" was the same thing
as "the owner who signed up". Invites made that false: adding a colleague
enrolled them in a weekly email they had not asked for and could not stop.
`org_notification_recipients` now takes a `kind`, with no default, and the two
kinds are different things:

* **the weekly digest** is reading material, so it is subscribable;
* **the account not working** — ownership that no longer verifies, an
  allowance that has run out — goes to owners and cannot be turned off. A
  member cannot fix DNS or change the plan, and an owner who muted these would
  be muting the one class of mail they cannot afford to miss.

The preference is per person and the route reads the caller's own id rather
than taking one, so no request changes somebody else's mind about their own
inbox — owners included. An owner who wants a colleague off the list removes
them from the org, which is a different and visible act.

**No one-click unsubscribe link.** That would be a credential in a query
string, mailed in clear. Every recipient of the digest has an account by
construction and can sign in with a code sent to the same address, so the mail
says how to turn it off rather than carrying a key that does it.

## Retiring a site

| Route | |
|---|---|
| `PATCH /sites/{site_id}` | change cadence and slot (owner only) |
| `POST /sites/{site_id}/archive` | retire it; the plan slot comes back |
| `POST /sites/{site_id}/restore` | bring it back, if the plan has room |

Until milestone 16 a site could be added and never changed or removed, which
with a hard site cap per plan made a typo permanent: three sites on `starter`,
one of them wrong, and the account was stuck.

**There is no `DELETE`, deliberately.** `runs`, `findings`, `finding_state`
and `url_patterns` all cascade from `sites`, and `usage_events.site_id` is set
null — so deleting the row would destroy the audit history and leave a
statement that still totals correctly but can no longer say which site a
charge came from. Retiring stops the crawling, which is what "remove this
site" nearly always means, and the history stays. Actual erasure is a question
for an operator, not a button. Tests assert the usage events, runs and
findings all survive, and that the findings stay readable afterwards.

**Adding the same origin twice is refused.** Two rows for one site each get
their own verification token, runs and finding history, so the same problem
gets reported twice and fixing it closes one copy. Retiring a site freed the
slot, which made re-adding look like the way back — the refusal points at the
existing row and, when it is retired, at the restore. Uniqueness is per
organisation and the check is RLS-scoped: an agency and its client can both
track a site, neither can crawl it without proving ownership, and a global
constraint would leak which origins other tenants hold.

**A retired site is listed, not hidden.** A site that has quietly stopped
being audited is exactly what an owner needs to see; filtering it out of
`GET /me/sites` would make it look deleted.

**Restoring re-checks the cap**, because archiving freed the slot and the
owner may have used it since — otherwise archive-then-restore would be a way
round the plan limit. Ownership verification survives, and the crawl does not
resume until a cadence is set.

**The origin is not editable.** Findings are fingerprinted against a site's
URLs, so a rename would silently reattribute a history to a different site.
Add the other site and retire this one.

`archive_site` clears `next_run_at` and `run_requested_at` as well as setting
the flag, so a request made before a site was retired is not honoured after
it. `claim_due_sites` also tests `archived_at` independently of both — pure
defence in depth, for the future bug that writes a schedule onto a retired
site. A mutation deleting that clause passed every other test in the file,
which is how the test that now covers it came to be written.

## Who is in the organisation

| Route | |
|---|---|
| `POST /org/members` | add somebody (owner only) |
| `GET /org/members` | who is here (any role) |
| `PATCH /org/members/{user_id}` | promote or demote (owner only) |
| `DELETE /org/members/{user_id}` | remove them (owner only) |

`ROLES` and `require_role` had been in the code since milestone 11, but
nothing in the product could create a user other than the owner that
`provisioning` makes. The `member` role was unreachable in production, every
test that needed one inserted the row through `admin_session`, and
`require_role` was guarding a distinction only tests could produce. Those
fixtures in milestones 12 and 14 now go through the invite, so what they
assert is something a customer can actually reach.

**An invite needs no credential of its own.** `request_login` issues a code to
any address that has a user row, so the row *is* the invite: the person still
proves they can read that mailbox before anything happens. That is the same
property an acceptance token would have bought, with one fewer secret to
store, expire and leak. A test asserts no `inv_` prefix exists.

**One address belongs to one organisation.** `users.email` is unique across
the whole table, so inviting an address another tenant holds fails on the
constraint — we never read that row, since RLS hides it. The answer does say
out loud that the address has an account somewhere, which `request_login`
deliberately refuses to reveal. The difference is who is asking: there, an
anonymous prober, and the defence is the identical response; here, an
authenticated owner of a paying account whose alternative is an invite that
silently never arrives. The message names no organisation.

**An org always keeps an owner.** Removing or demoting the last one is
refused with `would_strand_org` — not a permission problem but an invariant,
since an org with no owner cannot mint a key, add a site or invite anybody
back, and nothing in the product could repair it. Promote somebody first and
the original owner can then leave.

**Removing somebody:** their sessions and sign-in codes cascade, so access
stops at once rather than at the end of a session's fortnight. What they
decided stays — `finding_state.ignored_by` is set null, keeping the dismissal
and its reason while losing only the name, because a finding must not reopen
just because the reviewer left. API keys they minted keep working, also
deliberately: a key belongs to the organisation rather than to whoever typed
the command, and a deploy should not fail on somebody's last day. Revoking it
is a separate, visible act. All three are asserted by tests so they stay
choices rather than accidents.

## Answering a finding

Milestone 13 let a customer see findings. Milestone 14 lets them answer one.

| Route | |
|---|---|
| `POST /sites/{id}/findings/{fingerprint}/ignore` | dismiss it, with a reason |
| `POST /sites/{id}/findings/{fingerprint}/unignore` | put it back in the report |

This matters most for the vertical checks, which are flags for a human to
review rather than verdicts. A flag that cannot be cleared is noise the weekly
email re-sends for ever, and a report that cries wolf gets skimmed - so being
able to say "we looked, and this one is fine" is part of the design rather
than a concession to it.

**The lifecycle was already built for this.** `reconcile_state` leaves an
ignored finding alone in both directions - neither reopened when a later run
sees it again nor marked fixed when one does not - and
`findings_changed_since` keeps it out of the digest. Both were written with
their reasoning in place well before anything could set the status. Milestone
14 added only the door, plus the author and the reason beside it.

**A dismissal names a person and carries a reason.** The same rule as an
approval: an API key names an organisation rather than anyone in it, and a
dismissal nobody can be asked about is not a review. The reason is required
and is stripped before the length check, because three spaces are three
characters and `min_length` cannot tell the difference. Any role may dismiss -
reviewing content is what a member is for; it is adding sites and minting
credentials that stay with the owner.

**Nothing is deleted.** The check keeps running, later runs keep writing the
`findings` row and the evidence stays where it was. What stops is the report
raising it, which is the difference between "we looked and this is fine" and
"we stopped looking". A test asserts the second run still records the finding
while the digest stays quiet.

`status == "ignored"` is the state and `ignored_by` / `ignore_reason` are who
decided and why; all three are written in one place. Milestone 13's findings
route reported `ignored` from the presence of an author, which is the author of
the decision rather than the decision, and now reads the status.

## The scheduler and the digest

`python -m app.worker` runs one pass and exits. No loop, no thread, no timer:
whatever calls it on a schedule (cron, a Render cron job, a systemd timer) is
operational configuration, and a scheduler that owns its own loop is one that
cannot be tested, cannot be run twice safely, and dies with the web process.

Two overlapping invocations are safe, and that is structural rather than
hoped-for:

- **Claiming is a row lock.** `claim_due_sites` uses `FOR UPDATE SKIP LOCKED`,
  so two workers never double-audit a site. A contended row is somebody else's
  job, not an error.
- **Sending is a unique constraint.** A notification row is written *before*
  the send, keyed `(org_id, dedupe_key)`. A retried tick or a crashed worker
  hits the constraint and gets nothing, so delivery is at-most-once. The
  provider also gets an `Idempotency-Key`.
- **Failures back off.** 1h, 4h, 12h, then daily, capped. A site left due is
  retried on every tick, which is how one broken site turns into a crawl loop
  against somebody's server.

The worker is the only place in the codebase that iterates orgs. It has to be:
every tenant query runs under RLS, so "all due sites everywhere" cannot be one
query by design. Each org gets its own `tenant_session` and its own
transaction, so one tenant's failure does not discard another's completed
audits — and a single site that could not be crawled is recorded on the site
rather than making the cron job look broken.

The digest is a diff, not a status dump. "You have 412 open findings" is not
news; "three things broke this week, one on a template covering 1,240 pages"
is. It is derived from `finding_state` timestamps rather than a change
journal, so the email can never disagree with the app, and **nothing is sent
when nothing changed** — an email every week regardless is an email nobody
opens by week five.

The honesty rules survive into the prose: an inferred count reads "likely
affects ~1,240 pages (4 checked)", an incomplete inventory says "at least",
and a finding the engine disclaims as a display heuristic keeps its
`[heuristic]` label. A re-verification that fails pauses the site and says so
by email, because silence read as a clean bill of health is the worst possible
misreading.

### Environment

```
RESEND_API_KEY=re_...
EMAIL_FROM=SEO Agent <seo@yourdomain>
EMAIL_REPLY_TO=help@yourdomain        # optional
```

No key is a normal state, not a failure: `EmailNotConfigured` is a distinct
outcome, the notification is recorded as `suppressed`, and the scheduled run
still succeeds. `/health` reports whether email is configured.

The paid backlink index (milestone 22) is configured the same way, and is
likewise optional — without it the gap route answers `503 index_not_configured`
and says the fault is ours, while every other backlink feature keeps working,
since those read the customer's own Search Console export and cost nothing:

```
DATAFORSEO_LOGIN=you@yourdomain
DATAFORSEO_PASSWORD=...
```

This is the product's own supplier account, platform-wide rather than
per-tenant. Deliberately: a per-tenant key would mean storing a replayable
third-party credential for every customer, and while `app/crypto.py` exists for
exactly that if somebody brings their own, a sealed secret nobody needs is a
liability rather than a feature.

## The Google connection

OAuth gets us two things, and the second one is why it is worth the trouble:

- **`gsc` verification.** The strongest ownership proof and the cheapest for
  the customer, because Google already made them prove it. Nothing to publish.
- **Impression-weighted sampling.** `gsc.top_pages` feeds
  `urlpattern.allocate_budget(priority=...)`, so a limited budget looks at the
  pages that actually get found. It reorders sampling *within* a cluster and
  never changes which clusters exist, so what a run claims to have covered does
  not move.

Scope is `webmasters.readonly` plus `openid email` (only to show which account
is linked). PKCE is used despite this being a confidential client. A property
the account merely *added* in Search Console proves nothing - anyone can add
any domain - so only `siteOwner` and `siteFullUser` count, and the failure
message says which trap you fell into.

A broken connection degrades rather than blocks: `search_priority` returns an
empty map and the run proceeds with a flat priority. A refresh that Google
answers with `invalid_grant` marks the row invalid so the next run asks the
customer to reconnect; a 503 leaves the credential alone.

### Secrets at rest

Refresh tokens and PKCE verifiers are sealed by `app/crypto.py` before they
reach SQLAlchemy, so no plaintext credential is ever bound to a statement or
written to a WAL segment. Managed Postgres encrypts the disk; this is about the
cases where the database hands the bytes over willingly - a leaked `pg_dump`, a
backup in the wrong bucket, a read replica someone pointed a BI tool at.

Each value is AES-256-GCM with the org and purpose as additional authenticated
data, so a ciphertext lifted from one row and pasted into another fails to
open. That closes a privilege-escalation path that confidentiality alone would
leave: someone who can write a row but not read a key gains nothing.

Keys live in `SEO_AGENT_SECRET_KEYS` as `id:base64`, highest priority first.
The first encrypts, all of them decrypt, and the envelope records which one
sealed it, so rotating is: prepend a new key, re-encrypt at leisure
(`repository.oauth_tokens_on_old_keys` then `reseal_oauth_token`), drop the old
one. Generate a key with:

```powershell
.\.venv\Scripts\python.exe -c "from app.crypto import generate_key; print(generate_key())"
```

### Environment

```
SEO_AGENT_SECRET_KEYS=k1:<base64>      # required to store a connection
GOOGLE_OAUTH_CLIENT_ID=...
GOOGLE_OAUTH_CLIENT_SECRET=...
GOOGLE_OAUTH_REDIRECT_URI=https://.../oauth/google/callback
```

`/health` reports whether the Google client is configured. There is a callback
route but deliberately no "connect" route: the callback is a browser redirect
that `state` and PKCE authenticate, while starting a flow takes an org id, and
an unauthenticated endpoint accepting one would let anyone attach a Google
account to any tenant. Until there is a login, flows start from the operator
side through `runner.begin_google_connection`.

## Ownership verification

Nothing crawls a site until its owner has proven they control it. All four
methods now work; the first three are checked against a per-site token:

| Method | What the owner does |
|---|---|
| `dns_txt` | publishes `seo-verify=<token>` as a TXT record on the host or its apex |
| `file` | serves the token as the whole body of `/.well-known/seo-verify-<token>` |
| `meta` | puts `<meta name="seo-verify" content="<token>">` on the homepage |
| `gsc` | connects the Google account that owns the property (see above) |

A verification lasts 30 days and is re-checked from day 23.

Since milestone 12 an owner drives all of this themselves:

| Route | |
|---|---|
| `POST /sites` | register a site; returns the instructions, never a verified site |
| `GET /sites/{id}/verification` | where it stands, and what to publish |
| `POST /sites/{id}/verification/check` | run one check now, against real DNS or the real site |
| `POST /sites/{id}/verification/rotate` | a fresh token, when one leaks |

Adding a site and rotating a token need a signed-in **owner**: both change
something an org is billed for or holds as a credential, and an API key names
an organisation rather than a person. Reading the status and running a check
accept a key, because re-checking is a thing a deploy script should be able to
do and the most it reveals is whether your own token is published yet.

`verification.verify` takes its DNS lookup and its fetcher as `**io` so tests
can drive it without a network, and that is exactly the seam a request must not
reach. `VerifyCheckBody` therefore carries a method name and nothing else, and
the route passes the site's own stored origin and token. The test for this
sends the site's **real** meta tag in the body and asserts the site stays
unverified; an earlier version sent a wrong token, which fails on its own
merits and so would have passed with the seam wide open.

Creating an *organisation* is still `python -m app.provisioning`. Self-serve
means an existing customer adding a site, not a stranger minting orgs: there is
no payment gate to stand behind an open signup, so there is no open signup.

The gate is a capability, not a flag. `verification.authorise(site)` either
returns a `CrawlAuthorisation` or raises `SiteNotVerified`, and every crawl
entry point takes that object as its first argument, so there is no code path
that reaches the network without one. A test asserts the fetcher is called zero
times for an unverified site, which is the property that actually matters.

## Layout

```
engine/       vendored from claude-seo (MIT) — DO NOT EDIT, see engine/README.md
engine_ext/   our own checks — the vertical moat
  __init__.py       the registry, severity vocabulary and normalisation
  pagemodel.py      one parse per page: visible text, JSON-LD, dates, page kind
  india_finance.py  the nine checks, with their vocabularies as reviewable data
app/
  engine_loader.py  the only module allowed to import vendored names
  findings.py       fingerprinting, severity mapping, heuristic flag
  audit.py          fetch + check + normalise (one page)
  urlpattern.py     cluster URLs by path shape; spend a page budget
  crawl.py          discover -> cluster -> budget -> audit (whole site)
  verification.py   ownership proof; mints the CrawlAuthorisation capability
  crypto.py         AES-GCM envelopes, row-bound, rotatable
  oauth.py          Google OAuth with PKCE; an endpoint allowlist, not url_safety
  gsc.py            Search Console: who owns what, and what gets impressions
  runner.py         verify, connect, authorise-then-crawl-then-persist
  scheduler.py      cadence arithmetic, one tick, backoff; the clock is an argument
  digest.py         what changed this week, as text and HTML from one payload
  proposals.py      fix generators, the diff, and the refusals — applies nothing
  metering.py       the rate card, cap arithmetic and statements — charges nothing
  provisioning.py   `python -m app.provisioning` — create a tenant, verify nothing
  auth.py           sign-in codes, sessions, API keys — stores hashes, not secrets
  email.py          Resend; an endpoint allowlist, not url_safety
  worker.py         `python -m app.worker` — one pass over every tenant
  models.py         SQLAlchemy models, tenant-scoped
  db.py             tenant_session — the only sanctioned way to read tenant data
  repository.py     persisting runs, findings, proposals and the state machine
  main.py           FastAPI app
migrations/   Alembic; 0001 is a pre-release baseline that tracks the models
tests/        ours
vendor_tests/ claude-seo's tests for the vendored modules
```

Tests boot a throwaway embedded Postgres (`pgserver`) and run the real
migrations, so no database needs installing to run them.

## Running

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e ".[dev]"
.\.venv\Scripts\python.exe -m uvicorn app.main:app --reload
```

Then:

```powershell
curl.exe -s -X POST http://127.0.0.1:8000/audit -H "Content-Type: application/json" -d '{\"url\":\"https://example.com\"}'
```

## Tests

```powershell
.\.venv\Scripts\python.exe -m pytest
```

Time-sensitive vendored tests are deselected by default. Of 4,896 upstream
tests, the only 12 failures observed were wall-clock assertions
(`assert 3.20 < 2`) in DoS-resistance tests — real coverage with a
machine-dependent budget. They are auto-detected and marked `perf`:

```powershell
.\.venv\Scripts\python.exe -m pytest vendor_tests -m perf   # on an idle machine
```

## Two invariants worth not breaking

**All network access goes through `url_safety`.** No `requests.get` anywhere
else. We fetch URLs strangers supply, from inside our own network; that module
is the only thing standing between this service and being an SSRF proxy.
`audit_url` always passes `public_only=True`.

The three exceptions are `app/oauth.py`, `app/gsc.py` and `app/email.py`, and
they are exceptions
because the invariant's purpose is "no attacker-chosen URL is ever fetched".
Those modules talk to frozen module constants naming Google's and Resend's
endpoints, over POST, which the vendored fetcher cannot do. To stop that quietly becoming a
general request path, each asserts its URL against an allowlist on the single
way out - tested, including the metadata-service case.

**Customer credentials are sealed before they reach the database.** `app/crypto.py`
is the only place a token is encrypted or decrypted, and every value is bound
to its row. A test reads the raw column as superuser and asserts the plaintext
is absent; another transplants one org's ciphertext into another's row and
shows it will not open.

**Check ids are permanent.** Fingerprints are built from them, so renaming a
check orphans its history and breaks drift detection.

**A compliance-adjacent check is a flag, never a verdict.** Nothing in
`engine_ext/` may tell a customer that a page is compliant or that it breaks a
rule. The messages name the pattern they matched and say who has to decide,
and a test asserts it over every message every such check can produce.

**A proposal is a suggestion, not an action.** Nothing in `app/` writes to a
customer's site, and `verified_fixed_at` is set only by the fingerprint
reconciliation, from an audit that no longer finds the problem. A generator
may put no word into a customer's page that the page did not already write,
beyond a short boilerplate list and explicit `{{placeholders}}`.

**A credential is stored as a hash.** Sign-in codes, session tokens and API
keys are compared, never replayed, so nothing in the database can be turned
back into a credential. Sealing is for secrets we must replay; hashing is for
secrets we only verify.

**An approval names a person.** A credential that names only an organisation
cannot approve or reject a proposal, because the record would otherwise claim
somebody acted who did not.

**No code knows a tenant.** No module in `app/` or `engine_ext/` contains a
customer's name, origin or id, and none branches on one. Tenant one is a row.
`Site.vertical` is descriptive and selects nothing.

**Nothing charges anybody.** There is no payment credential and no code path
that could use one. A statement is derived from stored quantities and can be
recomputed from them; a test asserts no payment provider is imported anywhere
in `app/`, and `/health` reports `payments_configured: false`.

**A metered quantity is an observed count.** It comes from outcomes, never
from a budget or a plan limit, and money is integer micros throughout.

**One clock per pass.** `persist_site_audit` and `reconcile_state` take `now`
rather than reading the wall clock, because the digest derives its window from
the scheduler's clock and then asks which findings were first seen inside it.
Two clocks mean a run can write findings that fall outside the window of the
run that found them: one week reports nothing, the next reports everything as
new.

**Tenant data is read through `tenant_session` only.** No function in
`repository.py` takes an `org_id` to filter by — where one is passed it is a
primary key being looked up (an org row, the org a new site belongs to), and
the database still decides whether that row is visible. Filtering is done via
RLS policies that are both enabled and *forced*. `admin_session` bypasses it and
is for migrations and tests.

**Nothing crawls an unverified site.** The capability is a required argument,
not a boolean anyone can forget to check, and it is minted in exactly one
place. Tests have no backdoor into `authorise()`; the fake site mints through
the real function.

**URL patterns are a reporting layer, never an identity.** Cluster membership
changes as a site grows, so fingerprints stay per-URL. Hanging identity off a
cluster would reset every finding's history the first time a new page shipped.

**Delivery is claimed before it is attempted.** The notification row is
written first, so a crash between sending and recording cannot produce a second
email. A failed send marks the row and leaves the audit committed: the findings
are the valuable part and they are already written.

**Observed is not inferred.** A pattern stores how many URLs it covers *and* how
many were actually fetched. "Affects 1,240 pages" extrapolates from the handful
audited, and the data has to remember both numbers for a report to say so
honestly — same discipline as the heuristic flag on individual findings.
