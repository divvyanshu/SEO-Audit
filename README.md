# seo-agent

SEO agent for Indian financial-content sites. Through **milestone 5** of the
build spec: a single-page audit behind `POST /audit`, multi-tenant Postgres with
row-level security, whole-site runs that cluster URLs by shape and audit
representatives instead of every page, site crawling gated on proven ownership,
and a Google connection whose credentials are encrypted at rest.

## Status

| Milestone | State |
|---|---|
| 1. Vendor Tier 1 engine, perf tests quarantined, `POST /audit` returns real findings | **done** |
| 2. Postgres, tenancy, RLS, cross-tenant leak test | **done** |
| 3. Crawl + URL-pattern clustering + budget | **done** |
| 4. Ownership verification | **done** |
| 5. GSC OAuth + encrypted token store | **done** |
| 6. Scheduler + fingerprint drift + digest | not started |
| 7. `engine_ext` vertical checks | seam wired, no checks yet |
| 8. Proposals + approval diff | not started |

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

The gate is a capability, not a flag. `verification.authorise(site)` either
returns a `CrawlAuthorisation` or raises `SiteNotVerified`, and every crawl
entry point takes that object as its first argument, so there is no code path
that reaches the network without one. A test asserts the fetcher is called zero
times for an unverified site, which is the property that actually matters.

## Layout

```
engine/       vendored from claude-seo (MIT) — DO NOT EDIT, see engine/README.md
engine_ext/   our own checks — the vertical moat; registry wired, empty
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
  models.py         SQLAlchemy models, tenant-scoped
  db.py             tenant_session — the only sanctioned way to read tenant data
  repository.py     persisting runs, findings and the fingerprint state machine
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

The two exceptions are `app/oauth.py` and `app/gsc.py`, and they are exceptions
because the invariant's purpose is "no attacker-chosen URL is ever fetched".
Those modules talk to frozen module constants naming Google's endpoints, over
POST, which the vendored fetcher cannot do. To stop that quietly becoming a
general request path, each asserts its URL against an allowlist on the single
way out - tested, including the metadata-service case.

**Customer credentials are sealed before they reach the database.** `app/crypto.py`
is the only place a token is encrypted or decrypted, and every value is bound
to its row. A test reads the raw column as superuser and asserts the plaintext
is absent; another transplants one org's ciphertext into another's row and
shows it will not open.

**Check ids are permanent.** Fingerprints are built from them, so renaming a
check orphans its history and breaks drift detection.

**Tenant data is read through `tenant_session` only.** No function in
`repository.py` takes an `org_id` to filter by — the database does that, via
RLS policies that are both enabled and *forced*. `admin_session` bypasses it and
is for migrations and tests.

**Nothing crawls an unverified site.** The capability is a required argument,
not a boolean anyone can forget to check, and it is minted in exactly one
place. Tests have no backdoor into `authorise()`; the fake site mints through
the real function.

**URL patterns are a reporting layer, never an identity.** Cluster membership
changes as a site grows, so fingerprints stay per-URL. Hanging identity off a
cluster would reset every finding's history the first time a new page shipped.

**Observed is not inferred.** A pattern stores how many URLs it covers *and* how
many were actually fetched. "Affects 1,240 pages" extrapolates from the handful
audited, and the data has to remember both numbers for a report to say so
honestly — same discipline as the heuristic flag on individual findings.
