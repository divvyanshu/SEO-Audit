"""Asking for a run, and reading what came back.

Until now the service could audit a site and generate proposals, but nothing
let a customer see a finding, see that a run had happened, or ask for one. The
claims worth asserting here are the ones a read route can quietly get wrong:

* asking for a run queues work rather than doing it in the request,
* a site nobody has verified cannot be made to crawl by asking,
* one impatient owner cannot queue two crawls of the same site,
* a request is cleared once honoured, so it cannot become a crawl loop,
* `off` means "no schedule", not "never, even if asked",
* and a paused site with a stale timestamp is still never crawled, which is
  the property that made `run_requested_at` a column of its own.
"""

from __future__ import annotations

import datetime as dt
import uuid

import pytest
from fastapi.testclient import TestClient

from app import auth, provisioning, repository, runner, scheduler, verification
from app.db import admin_session, tenant_session
from app.main import app
from app.models import Site, UrlPattern

NOW = dt.datetime(2026, 12, 11, 9, 0, tzinfo=dt.timezone.utc)


class Sender:
    def __call__(self, *, to, subject, text, html=None, idempotency_key=None, config=None):
        return "msg_1"


@pytest.fixture
def tenant(clean_db):
    return provisioning.provision_tenant(
        name="Tenant One",
        owner_email="owner@one.example.in",
        plan="starter",
        origins=("https://one.example.in",),
        now=NOW,
    )


@pytest.fixture
def other_tenant(tenant):
    return provisioning.provision_tenant(
        name="Tenant Two",
        owner_email="owner@two.example.in",
        plan="growth",
        origins=("https://two.example.in",),
        now=NOW,
    )


@pytest.fixture
def client():
    return TestClient(app)


@pytest.fixture
def owner(tenant):
    request = auth.request_login("owner@one.example.in", sender=Sender())
    token, caller = auth.exchange_login_token(request.code)
    return {
        "tenant": tenant,
        "token": token,
        "caller": caller,
        "org_id": caller.org_id,
        "site_id": tenant.sites[0].site_id,
    }


@pytest.fixture
def key(owner):
    token, _ = auth.create_api_key(owner["caller"], label="ci")
    return token


def _auth(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def _verify(org_id: uuid.UUID, site_id: uuid.UUID) -> None:
    """Through the real gate, with a stub resolver. No backdoor into authorise."""
    with tenant_session(org_id) as session:
        site = repository.get_site(session, site_id)
        host = site.origin.split("//")[-1]
        token = site.verify_token

        def lookup(name: str) -> list[str]:
            if name != host:
                raise LookupError(name)
            return [verification.txt_record_value(token)]

        result = runner.verify_site(session, site_id, method="dns_txt", lookup=lookup)
        assert result.ok, result.detail


@pytest.fixture
def verified(owner):
    _verify(owner["org_id"], owner["site_id"])
    return owner


def _an_audit(org_id, site_id, *, check="title-too-long", severity="medium",
              heuristic=True, slug="a-note", now=NOW):
    """One finding through the ordinary audit path, so state rows are real."""
    from app.findings import AuditResult, Finding, fingerprint

    with tenant_session(org_id) as session:
        site = repository.get_site(session, site_id)
        url = f"{site.origin}/insights/{slug}"
        result = AuditResult(
            url=url,
            final_url=url,
            status_code=200,
            findings=[
                Finding(
                    check_id=check,
                    severity=severity,
                    message="The title is longer than most result lists will show.",
                    url=url,
                    evidence=None,
                    count=None,
                    is_heuristic=heuristic,
                    source="engine",
                    fingerprint=fingerprint(check, url, None),
                )
            ],
            facts={"title": "A very long title " * 6},
            checks_run=1,
        )
        repository.persist_audit(session, site_id=site_id, result=result, now=now)


def _site_row(org_id, site_id):
    with tenant_session(org_id) as session:
        site = repository.get_site(session, site_id)
        session.expunge(site)
        return site


# ---------------------------------------------------------------------------
# Asking for a run
# ---------------------------------------------------------------------------


class TestAskingForARun:
    def test_it_queues_rather_than_crawls(self, client, verified):
        response = client.post(
            f"/sites/{verified['site_id']}/runs", headers=_auth(verified["token"])
        )
        assert response.status_code == 202
        body = response.json()
        assert body["queued"] is True
        assert body["requested_at"]
        site = _site_row(verified["org_id"], verified["site_id"])
        assert site.run_requested_at is not None

    def test_the_worker_then_claims_it(self, client, verified):
        client.post(
            f"/sites/{verified['site_id']}/runs", headers=_auth(verified["token"])
        )
        with tenant_session(verified["org_id"]) as session:
            claimed = repository.claim_due_sites(
                session, now=dt.datetime.now(dt.timezone.utc)
            )
        assert [s.id for s in claimed] == [verified["site_id"]]

    def test_an_unverified_site_cannot_be_made_to_crawl(self, client, owner):
        response = client.post(
            f"/sites/{owner['site_id']}/runs", headers=_auth(owner["token"])
        )
        assert response.status_code == 409
        assert response.json()["detail"]["kind"] == "not_verified"
        site = _site_row(owner["org_id"], owner["site_id"])
        assert site.run_requested_at is None

    def test_asking_twice_does_not_queue_two_crawls(self, client, verified):
        first = client.post(
            f"/sites/{verified['site_id']}/runs", headers=_auth(verified["token"])
        )
        assert first.status_code == 202
        # A run row now exists and is unfinished.
        with tenant_session(verified["org_id"]) as session:
            repository.start_run(session, site_id=verified["site_id"], kind="site")
        second = client.post(
            f"/sites/{verified['site_id']}/runs", headers=_auth(verified["token"])
        )
        assert second.status_code == 409
        assert second.json()["detail"]["kind"] == "run_in_progress"

    def test_a_key_may_ask(self, client, key, verified):
        response = client.post(
            f"/sites/{verified['site_id']}/runs", headers=_auth(key)
        )
        assert response.status_code == 202

    def test_no_credential_gets_nothing(self, client, verified):
        response = client.post(f"/sites/{verified['site_id']}/runs")
        assert response.status_code == 401


class TestPausedAndAsked:
    """`off` means no schedule. It does not mean "never, even if asked"."""

    def _pause(self, org_id, site_id):
        with tenant_session(org_id) as session:
            site = repository.get_site(session, site_id)
            scheduler.apply_cadence(session, site, cadence="off", now=NOW)
            assert site.next_run_at is None

    def test_a_paused_site_can_still_be_asked_for(self, client, verified):
        self._pause(verified["org_id"], verified["site_id"])
        response = client.post(
            f"/sites/{verified['site_id']}/runs", headers=_auth(verified["token"])
        )
        assert response.status_code == 202
        with tenant_session(verified["org_id"]) as session:
            claimed = repository.claim_due_sites(
                session, now=dt.datetime.now(dt.timezone.utc)
            )
        assert [s.id for s in claimed] == [verified["site_id"]]

    def test_a_paused_site_with_a_stale_timestamp_is_still_not_crawled(
        self, verified
    ):
        """The property that made `run_requested_at` its own column.

        Writing "now" into `next_run_at` would have made this state and the
        asked-for state the same row, and this one must never be claimed.
        """
        with admin_session() as session:
            site = session.get(Site, verified["site_id"])
            site.cadence = "off"
            site.next_run_at = NOW - dt.timedelta(days=5)
            site.run_requested_at = None
        with tenant_session(verified["org_id"]) as session:
            assert repository.claim_due_sites(session, now=NOW) == []

    def test_a_honoured_request_is_cleared(self, client, verified):
        """Or one click becomes a crawl loop against somebody's server."""
        client.post(
            f"/sites/{verified['site_id']}/runs", headers=_auth(verified["token"])
        )
        with tenant_session(verified["org_id"]) as session:
            site = repository.get_site(session, verified["site_id"])
            repository.record_schedule_outcome(
                session, site, next_run_at=None, succeeded=True, now=NOW
            )
            assert site.run_requested_at is None
        with tenant_session(verified["org_id"]) as session:
            assert repository.claim_due_sites(
                session, now=dt.datetime.now(dt.timezone.utc)
            ) == []


# ---------------------------------------------------------------------------
# Reading what came back
# ---------------------------------------------------------------------------


class TestReadingRuns:
    def test_runs_come_back_newest_first(self, client, verified):
        _an_audit(verified["org_id"], verified["site_id"], slug="one", now=NOW)
        _an_audit(
            verified["org_id"],
            verified["site_id"],
            slug="two",
            now=NOW + dt.timedelta(hours=1),
        )
        body = client.get(
            f"/sites/{verified['site_id']}/runs", headers=_auth(verified["token"])
        ).json()
        assert len(body["runs"]) == 2
        stamps = [row["started_at"] for row in body["runs"]]
        assert stamps == sorted(stamps, reverse=True)

    def test_a_site_with_no_runs_says_so_plainly(self, client, verified):
        body = client.get(
            f"/sites/{verified['site_id']}/runs", headers=_auth(verified["token"])
        ).json()
        assert body["runs"] == []


class TestAFindingSaysWhatTheCheckIs:
    """Milestone 19. A list of twelve `check_id` strings is not a report."""

    def test_it_carries_what_the_check_looks_for(self, client, verified):
        _an_audit(verified["org_id"], verified["site_id"])
        row = client.get(
            f"/sites/{verified['site_id']}/findings",
            headers=_auth(verified["token"]),
        ).json()["findings"][0]
        assert row["check_id"] == "title-too-long"
        assert "60 characters" in row["means"]
        assert row["flag_only"] is False
        assert row["note"] is None

    def test_a_compliance_flag_arrives_with_its_sentence(self, client, verified):
        """The one that matters: a flag cannot reach a screen bare.

        Whether a page is acceptable depends on who published it and which
        rules bind them, neither of which is in the HTML - so the sentence
        saying this is not a verdict travels with the finding rather than
        living in documentation the caller may not have read.
        """
        _an_audit(
            verified["org_id"],
            verified["site_id"],
            check="fin-promissory-return-language",
        )
        rows = client.get(
            f"/sites/{verified['site_id']}/findings",
            headers=_auth(verified["token"]),
        ).json()["findings"]
        row = next(
            r for r in rows if r["check_id"] == "fin-promissory-return-language"
        )
        assert row["flag_only"] is True
        assert "does not decide" in row["note"]

    def test_an_uncatalogued_check_is_honest_about_it(self, client, verified):
        """None, not "no description available".

        A finding whose check the catalogue does not have is a gap worth
        seeing in the response rather than something to paper over.
        """
        _an_audit(
            verified["org_id"], verified["site_id"], check="not-a-real-check"
        )
        rows = client.get(
            f"/sites/{verified['site_id']}/findings",
            headers=_auth(verified["token"]),
        ).json()["findings"]
        row = next(r for r in rows if r["check_id"] == "not-a-real-check")
        assert row["means"] is None
        assert row["flag_only"] is False


class TestReadingFindings:
    def test_a_finding_reaches_the_caller(self, client, verified):
        _an_audit(verified["org_id"], verified["site_id"])
        body = client.get(
            f"/sites/{verified['site_id']}/findings",
            headers=_auth(verified["token"]),
        ).json()
        assert len(body["findings"]) == 1
        row = body["findings"][0]
        assert row["check_id"] == "title-too-long"
        assert row["status"] == "open"
        assert row["first_seen_at"]
        assert body["counts"] == {"open": 1}

    def test_a_heuristic_is_not_flattened_into_a_problem(self, client, verified):
        """The hedge is a property of the check and has to survive the API."""
        _an_audit(verified["org_id"], verified["site_id"], heuristic=True)
        body = client.get(
            f"/sites/{verified['site_id']}/findings",
            headers=_auth(verified["token"]),
        ).json()
        assert body["findings"][0]["is_heuristic"] is True

    def test_it_can_be_filtered_by_severity(self, client, verified):
        _an_audit(
            verified["org_id"], verified["site_id"], slug="a", severity="medium"
        )
        _an_audit(
            verified["org_id"],
            verified["site_id"],
            slug="b",
            severity="high",
            check="missing-canonical",
            now=NOW + dt.timedelta(minutes=1),
        )
        both = client.get(
            f"/sites/{verified['site_id']}/findings",
            headers=_auth(verified["token"]),
        ).json()
        assert len(both["findings"]) == 2

        high = client.get(
            f"/sites/{verified['site_id']}/findings?severity=high",
            headers=_auth(verified["token"]),
        ).json()
        assert [r["severity"] for r in high["findings"]] == ["high"]

    def test_the_status_filter_follows_the_lifecycle_not_the_latest_run(
        self, client, verified
    ):
        """A finding a later look at the same page did not see is `fixed`.

        This is the fingerprint lifecycle, not a quirk of the route: state rows
        outlive the run that found them, which is the whole reason a state
        table exists.

        Three drafts, and the history is the useful part. The first assumed
        nothing would ever be `fixed` and asserted an empty list - wrong, as
        the code then stood, because a page run reconciled the whole site and
        the second audit had closed the first finding without looking at its
        page. The second asserted exactly that behaviour. Then `persist_audit`
        was scoped to the page it fetched, because closing a finding on a URL
        nobody visited is inference from what was not observed - so the second
        draft's premise went too.

        Both audits now use the same slug. That keeps what this test is for -
        the filter follows the stored state rather than the latest run - while
        closing a finding the only way a page run legitimately can: by
        re-fetching that page and not finding it.
        """
        _an_audit(verified["org_id"], verified["site_id"], slug="a")
        _an_audit(
            verified["org_id"],
            verified["site_id"],
            slug="a",
            check="missing-canonical",
            now=NOW + dt.timedelta(minutes=1),
        )
        fixed = client.get(
            f"/sites/{verified['site_id']}/findings?status=fixed",
            headers=_auth(verified["token"]),
        ).json()
        assert [r["check_id"] for r in fixed["findings"]] == ["title-too-long"]
        assert fixed["findings"][0]["fixed_at"]

        still_open = client.get(
            f"/sites/{verified['site_id']}/findings?status=open",
            headers=_auth(verified["token"]),
        ).json()
        assert [r["check_id"] for r in still_open["findings"]] == ["missing-canonical"]


class TestInventory:
    def test_before_any_run_there_is_nothing_to_report(self, client, verified):
        body = client.get(
            f"/sites/{verified['site_id']}/inventory",
            headers=_auth(verified["token"]),
        ).json()
        assert body["run_id"] is None
        assert body["patterns"] == []
        assert body["count_is_lower_bound"] is None

    def test_observed_and_audited_are_reported_apart(self, client, verified):
        """The counts stay two numbers, and a floor stays labelled as one."""
        _an_audit(verified["org_id"], verified["site_id"])
        with tenant_session(verified["org_id"]) as session:
            run = repository.last_run(session, verified["site_id"])
            session.add(
                UrlPattern(
                    org_id=verified["org_id"],
                    site_id=verified["site_id"],
                    run_id=run.id,
                    pattern="/insights/{slug}",
                    urls_seen=40,
                    urls_audited=12,
                    count_is_lower_bound=True,
                    representative_url="https://one.example.in/insights/a-note",
                )
            )
        body = client.get(
            f"/sites/{verified['site_id']}/inventory",
            headers=_auth(verified["token"]),
        ).json()
        pattern = body["patterns"][0]
        assert pattern["urls_seen"] == 40
        assert pattern["urls_audited"] == 12
        assert pattern["count_is_lower_bound"] is True
        assert body["count_is_lower_bound"] is True


class TestTenancy:
    @pytest.mark.parametrize(
        ("method", "path"),
        [
            ("post", "/sites/{site}/runs"),
            ("get", "/sites/{site}/runs"),
            ("get", "/sites/{site}/findings"),
            ("get", "/sites/{site}/inventory"),
        ],
    )
    def test_another_tenants_site_is_simply_not_there(
        self, client, verified, other_tenant, method, path
    ):
        url = path.format(site=other_tenant.sites[0].site_id)
        response = getattr(client, method)(url, headers=_auth(verified["token"]))
        assert response.status_code == 404
        assert response.json()["detail"]["kind"] == "no_such_site"
