# seo-agent

SEO agent for Indian financial-content sites. Through **milestone 3** of the
build spec: a single-page audit behind `POST /audit`, multi-tenant Postgres with
row-level security, and whole-site runs that cluster URLs by shape and audit
representatives instead of every page.

## Status

| Milestone | State |
|---|---|
| 1. Vendor Tier 1 engine, perf tests quarantined, `POST /audit` returns real findings | **done** |
| 2. Postgres, tenancy, RLS, cross-tenant leak test | **done** |
| 3. Crawl + URL-pattern clustering + budget | **done** |
| 4. Ownership verification | not started |
| 5. GSC OAuth + encrypted token store | not started |
| 6. Scheduler + fingerprint drift + digest | not started |
| 7. `engine_ext` vertical checks | seam wired, no checks yet |
| 8. Proposals + approval diff | not started |

There is no auth yet, and `POST /audit` is unauthenticated and will fetch any
URL it is given. **Do not expose this.** Tenancy exists in the database, but
nothing yet proves that a caller owns the site they ask about — that is
milestone 4.

On a real run against altstock.in: 63 URLs discovered from one page fetch (the
sitemap did the work), clustered into 17 shapes, 12 pages audited. The three
templates — `/company/{slug}` (32 pages), `/insights/{slug}` (10),
`/sector/{slug}` (7) — are reported once each rather than 49 times.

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

**URL patterns are a reporting layer, never an identity.** Cluster membership
changes as a site grows, so fingerprints stay per-URL. Hanging identity off a
cluster would reset every finding's history the first time a new page shipped.

**Observed is not inferred.** A pattern stores how many URLs it covers *and* how
many were actually fetched. "Affects 1,240 pages" extrapolates from the handful
audited, and the data has to remember both numbers for a report to say so
honestly — same discipline as the heuristic flag on individual findings.
