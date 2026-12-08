# seo-agent

SEO agent for Indian financial-content sites. Through **milestone 4** of the
build spec: a single-page audit behind `POST /audit`, multi-tenant Postgres with
row-level security, whole-site runs that cluster URLs by shape and audit
representatives instead of every page, and site crawling gated on proven
ownership.

## Status

| Milestone | State |
|---|---|
| 1. Vendor Tier 1 engine, perf tests quarantined, `POST /audit` returns real findings | **done** |
| 2. Postgres, tenancy, RLS, cross-tenant leak test | **done** |
| 3. Crawl + URL-pattern clustering + budget | **done** |
| 4. Ownership verification | **done** |
| 5. GSC OAuth + encrypted token store | not started |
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

## Ownership verification

Nothing crawls a site until its owner has proven they control it. Three methods
are implemented, each checked against a per-site token:

| Method | What the owner publishes |
|---|---|
| `dns_txt` | `seo-verify=<token>` in a TXT record on the host or its apex |
| `file` | the token as the whole body of `/.well-known/seo-verify-<token>` |
| `meta` | `<meta name="seo-verify" content="<token>">` on the homepage |

`gsc` (Search Console) raises `VerificationUnsupported` until milestone 5 brings
OAuth. A verification lasts 30 days and is re-checked from day 23.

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
  runner.py         verify a site, or authorise-then-crawl-then-persist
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
