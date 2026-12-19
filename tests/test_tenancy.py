"""The milestone gate: two orgs cannot see each other's rows.

Written before a second tenant exists, so the isolation is proved rather than
assumed. Every assertion here runs against real Postgres with the real RLS
policies from migration 0001 — none of it would hold on SQLite.
"""

from __future__ import annotations

import uuid

import fake_site
import pytest
from sqlalchemy import func, select, text
from sqlalchemy.exc import DBAPIError, ProgrammingError

import datetime as dt

from app import auth, backlinks, billing, metering, oauth, repository
from app.db import admin_session, tenant_session
from app.findings import AuditResult, Finding, fingerprint
from app.models import TENANT_KEY, TENANT_TABLES, Finding as FindingRow, Site


def _result(url: str, check_id: str) -> AuditResult:
    """One page's worth of findings, with a real fingerprint."""
    return AuditResult(
        url=url,
        final_url=url,
        status_code=200,
        findings=[
            Finding(
                check_id=check_id,
                severity="high",
                message="Page has no title element.",
                url=url,
                evidence=None,
                count=None,
                is_heuristic=False,
                source="engine",
                fingerprint=fingerprint(check_id, url, None),
            )
        ],
        checks_run=1,
    )


@pytest.fixture
def seeded(two_orgs):
    """Give both orgs a run, a finding, a finding_state row and a usage event.

    Seeded through `tenant_session` + the repository rather than raw inserts, so
    the writes go through the same path production uses — including the RLS
    WITH CHECK clause.
    """
    for label in ("a", "b"):
        org_id = two_orgs[label]["org_id"]
        site_id = two_orgs[label]["site_id"]
        with tenant_session(org_id) as session:
            repository.persist_audit(
                session,
                site_id=site_id,
                result=_result(f"https://{label}.example.in/", "missing-title"),
            )
            # A whole-site run too, so `url_patterns` holds rows for both orgs
            # and the walk over TENANT_TABLES actually tests it. This is the
            # mechanism working: adding a tenant table made this test demand
            # data for it rather than passing vacuously.
            repository.persist_site_audit(
                session,
                site_id=site_id,
                site_audit=fake_site.audit_for(f"https://{label}.example.in", budget=6),
            )
            session.execute(
                text(
                    "insert into usage_events (org_id, site_id, kind, quantity,"
                    " cost_micros) values (:org, :site, 'page_fetch', 1, 1200)"
                ),
                {"org": str(org_id), "site": str(site_id)},
            )
            # A Google connection and an in-flight authorisation. Seeded for
            # the same reason as the site run above: these tables hold the
            # most sensitive rows in the schema, and a vacuous pass on them
            # would be the worst place to have one.
            repository.save_oauth_token(
                session,
                org_id=org_id,
                account_email=f"owner@{label}.example.in",
                refresh_token=f"refresh-token-for-{label}",
                access_token=f"access-token-for-{label}",
                expires_in=3600,
                scopes=oauth.GSC_SCOPE,
            )
            repository.create_oauth_state(
                session,
                org_id=org_id,
                redirect_uri="https://app.example/oauth/callback",
                verifier=oauth.new_code_verifier(),
                site_id=site_id,
            )
            # A queued notification, for the same anti-vacuity reason: the
            # dedupe key is unique per org, so a leak here would mean one
            # tenant's email suppressing another's.
            repository.claim_notification(
                session,
                org_id=org_id,
                site_id=site_id,
                kind="weekly_digest",
                dedupe_key=f"digest:{site_id}:2026-W50",
                recipient=f"owner@{label}.example.in",
                subject=f"{label}.example.in: 1 new SEO issue",
            )

            # An uploaded links export, so the off-page tables hold rows for
            # both orgs too. One tenant's backlink profile is commercially
            # sensitive in its own right: it names who will link to them.
            # An invoice with its lines, so the billing tables hold rows for
            # both orgs. Same anti-vacuity reason, and a pointed one here:
            # these rows say what a customer was charged, so a leak would
            # show one tenant another's revenue.
            billing.draft_invoice(
                session,
                org_id=org_id,
                period_start=dt.datetime(2026, 11, 1, tzinfo=dt.timezone.utc),
                period_end=dt.datetime(2026, 12, 1, tzinfo=dt.timezone.utc),
                plan=metering.PLANS["growth"],
                pages_used=5_300,
            )

            repository.record_backlink_import(
                session,
                site_id=site_id,
                source="gsc_export",
                rows=backlinks.parse_export(
                    "Site,Linking pages\n"
                    f"partner-of-{label}.example.in,42\n"
                ),
            )

        # A sign-in code, the session it was spent for, and an API key. Seeded
        # through the real auth calls rather than by inserting rows, so the
        # walk below is testing the credentials this service actually issues.
        # They open their own sessions - resolving a credential is admin work
        # by necessity - which is why this sits outside the block above.
        request = auth.request_login(f"owner@{label}.example.in")
        assert request.issued
        _, caller = auth.exchange_login_token(request.code)
        auth.create_api_key(caller, label=f"{label} key")
        # And a second, unspent code, so `login_tokens` holds a live row too.
        auth.request_login(f"owner@{label}.example.in")
    return two_orgs


class TestCrossTenantIsolation:
    def test_every_tenant_table_is_scoped(self, seeded):
        """Walk every tenant table and prove each org sees only its own rows.

        This is the test that stops a new table shipping without a policy: add
        a table to TENANT_TABLES without a policy in the migration and it fails
        here.
        """
        for label in ("a", "b"):
            org_id = seeded[label]["org_id"]
            with tenant_session(org_id) as session:
                for table in TENANT_TABLES:
                    key = TENANT_KEY[table]
                    total = session.execute(
                        text(f"select count(*) from {table}")  # noqa: S608
                    ).scalar_one()
                    mine = session.execute(
                        text(
                            f"select count(*) from {table} where {key} = :org"  # noqa: S608
                        ),
                        {"org": str(org_id)},
                    ).scalar_one()
                    assert total > 0, f"{table} has no rows for org {label}"
                    assert total == mine, (
                        f"org {label} can see {total - mine} row(s) of another "
                        f"org's {table}"
                    )

    def test_admin_session_sees_both(self, seeded):
        """Control: the rows really do exist, so the test above is not vacuous."""
        with admin_session() as session:
            for table in TENANT_TABLES:
                count = session.execute(
                    text(f"select count(*) from {table}")  # noqa: S608
                ).scalar_one()
                assert count >= 2, f"{table} should hold rows for both orgs"

    def test_site_lookup_by_id_across_orgs_returns_none(self, seeded):
        """Knowing another org's site id gets you nothing."""
        with tenant_session(seeded["a"]["org_id"]) as session:
            assert repository.get_site(session, seeded["b"]["site_id"]) is None
            assert repository.get_site(session, seeded["a"]["site_id"]) is not None

    def test_start_run_on_another_orgs_site_raises_lookup_error(self, seeded):
        """Not SiteNotVerified, not a permission error: indistinguishable from absent."""
        with tenant_session(seeded["a"]["org_id"]) as session:
            with pytest.raises(LookupError):
                repository.start_run(session, site_id=seeded["b"]["site_id"])

    def test_cannot_write_a_row_belonging_to_another_org(self, seeded):
        """WITH CHECK, not just USING: a tenant cannot plant rows elsewhere."""
        with pytest.raises((DBAPIError, ProgrammingError)):
            with tenant_session(seeded["a"]["org_id"]) as session:
                session.add(
                    Site(
                        org_id=seeded["b"]["org_id"],
                        origin="https://planted.example.in",
                        verify_token="x",
                    )
                )
                session.flush()

    def test_cannot_reassign_own_row_to_another_org(self, seeded):
        """An update that moves a row across the boundary is refused too."""
        with pytest.raises((DBAPIError, ProgrammingError)):
            with tenant_session(seeded["a"]["org_id"]) as session:
                session.execute(
                    text("update sites set org_id = :other where org_id = :mine"),
                    {
                        "other": str(seeded["b"]["org_id"]),
                        "mine": str(seeded["a"]["org_id"]),
                    },
                )

    def test_findings_are_scoped_through_the_orm(self, seeded):
        """Not only raw SQL: ORM queries with no org filter are still scoped.

        Asserted on the URLs rather than a row count, so that seeding more work
        into the fixture cannot turn this into a test of its own arithmetic.
        """
        for label in ("a", "b"):
            other = "b" if label == "a" else "a"
            with tenant_session(seeded[label]["org_id"]) as session:
                urls = set(session.scalars(select(FindingRow.url)).all())
            assert urls, f"org {label} should have findings of its own"
            assert all(u.startswith(f"https://{label}.example.in") for u in urls)
            assert not any(f"https://{other}.example.in" in u for u in urls)

    def test_aggregates_do_not_leak(self, seeded):
        """A sum over findings must not include the other org's rows.

        The two orgs are seeded identically, so each must see exactly half of
        what an unscoped session sees - a relation that holds however much the
        fixture seeds, unlike a hardcoded count.
        """
        per_org = {}
        for label in ("a", "b"):
            with tenant_session(seeded[label]["org_id"]) as session:
                per_org[label] = session.scalar(
                    select(func.count()).select_from(FindingRow)
                )
        with admin_session() as session:
            total = session.scalar(select(func.count()).select_from(FindingRow))

        assert per_org["a"] > 0 and per_org["b"] > 0
        assert per_org["a"] + per_org["b"] == total
        assert per_org["a"] < total, "an org must not see the whole table"


class TestTenantContext:
    def test_unknown_org_sees_nothing(self, seeded):
        """A valid-looking but unknown org id yields an empty database."""
        with tenant_session(uuid.uuid4()) as session:
            for table in TENANT_TABLES:
                count = session.execute(
                    text(f"select count(*) from {table}")  # noqa: S608
                ).scalar_one()
                assert count == 0, f"{table} leaked rows to an unknown org"

    def test_context_does_not_survive_the_session(self, seeded):
        """`SET LOCAL` is what makes connection pooling safe.

        If the tenant context were set with plain `SET`, a pooled connection
        would carry one tenant's org into whatever request got that connection
        next - the classic multi-tenant leak. Here the same physical connection
        is reused afterwards and must no longer be able to read anything.

        It fails closed and loudly: with no context set,
        `current_setting('app.current_org', true)` returns the empty string,
        and `''::uuid` raises rather than evaluating to NULL, so an unscoped
        query errors instead of returning rows. That is the behaviour we want,
        and the reason this test asserts a raise. A missing tenant context is a
        bug, and a hard error surfaces it, where silently returning zero rows
        would be indistinguishable from "this org has no data yet". The one
        thing that must never happen - reading another org's rows - is
        impossible either way.
        """
        with tenant_session(seeded["a"]["org_id"]) as session:
            own = session.execute(text("select count(*) from sites")).scalar_one()
        assert own == 1

        from app.db import get_engine

        with get_engine().connect() as conn:
            conn.execute(text("set local role app_rw"))
            with pytest.raises(DBAPIError) as caught:
                conn.execute(text("select count(*) from sites")).scalar_one()
        # Specifically the uuid cast of an unset setting, not some other error.
        assert "uuid" in str(caught.value).lower()
