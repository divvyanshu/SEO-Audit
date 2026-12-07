# `engine/` — vendored code. Read before editing.

These files are copied from [AgriciDaniel/claude-seo](https://github.com/AgriciDaniel/claude-seo)
(MIT). The upstream commit is pinned in `VENDOR_COMMIT`; the licence is kept as
`LICENSE.claude-seo`.

## The rule

**Do not edit these files.** Upstream is actively developed — 772 commits at the
time of vendoring — and every local edit becomes a merge conflict on the next
upgrade. Our own checks go in `../engine_ext/`, and the only adaptation layer is
`../app/engine_loader.py`.

They are kept byte-identical to upstream, which is why they still use flat
imports between themselves (`from url_safety import ...`) rather than
package-relative ones. `engine_loader.py` puts this directory on `sys.path` so
that works, and is the single place allowed to import these names.

## What is here and why

| File | Lines | Why |
|---|---|---|
| `url_safety.py` | 1,953 | SSRF protection, DNS-rebinding mitigation, DNS-pinned fetching. The reason we vendored rather than wrote our own: we fetch URLs that strangers submit, from inside our own network. |
| `page_checks.py` | 1,540 | `run_checks(html, url, headers)` — pure function, 47 SEO checks plus security checks. No network, no filesystem. |
| `fetch_page.py` | 474 | Safe fetch wrapper. Always called with `public_only=True` for user-supplied URLs. |
| `crawl_site.py` | 1,417 | `crawl_site(...)` — robots-respecting BFS crawl with sitemap discovery. Has a `fetcher` injection point, which is how our crawl tests run offline. Caps itself at 500 pages. |
| `sitemap_discovery.py` | 935 | `discover_sitemaps(...)` — robots.txt and sitemap index walking, with redaction of URLs carrying secrets. |
| `parse_html.py` | 1,289 | HTML extraction used by `crawl_site`; vendored as its dependency, not for its own sake. |

## Upgrading

1. `git clone` upstream at the new tag, copy these files over, update `VENDOR_COMMIT`.
2. `pytest vendor_tests` — the vendored suite comes with them.
3. `pytest tests` — our tests pin the behaviour we depend on, notably that
   `thin-content` still carries its heuristic disclaimer and `missing-title`
   still does not (see `tests/test_audit.py::TestHeuristicFlag`).
4. Check `page_checks.CHECKS` for added or renamed check ids. **A renamed id
   orphans fingerprint history**, so a rename needs a migration, not a shrug.
