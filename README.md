# seo-agent

SEO agent for Indian financial-content sites. **Milestone 1** of the build spec:
a single-page audit behind `POST /audit`.

## Status

| Milestone | State |
|---|---|
| 1. Vendor Tier 1 engine, perf tests quarantined, `POST /audit` returns real findings | **done** |
| 2. Postgres, tenancy, RLS, cross-tenant leak test | not started |
| 3. Crawl + URL-pattern clustering | not started |
| 4. Ownership verification | not started |
| 5. GSC OAuth + encrypted token store | not started |
| 6. Scheduler + fingerprint drift + digest | not started |
| 7. `engine_ext` vertical checks | seam wired, no checks yet |
| 8. Proposals + approval diff | not started |

There is no database, no tenancy and no auth yet. **Do not expose this.** The
audit endpoint fetches arbitrary URLs, which is exactly what milestone 4's
ownership verification exists to gate.

## Layout

```
engine/       vendored from claude-seo (MIT) — DO NOT EDIT, see engine/README.md
engine_ext/   our own checks — the vertical moat; registry wired, empty
app/
  engine_loader.py  the only module allowed to import vendored names
  findings.py       fingerprinting, severity mapping, heuristic flag
  audit.py          fetch + check + normalise
  main.py           FastAPI app
tests/        ours
vendor_tests/ claude-seo's tests for the vendored modules
```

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
