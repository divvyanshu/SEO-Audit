"""Changing a site's schedule, and retiring one.

Until now a customer could add a site and never change or remove it. With a
hard site cap per plan, that made a typo permanent: three sites on `starter`,
one of them wrong, and the account is stuck with no way out that does not
involve somebody with database access.

What is asserted here is the shape of the fix rather than the routes:

* retiring a site stops it being crawled, both ways it could become due,
* it gives the plan slot back, and restoring it has to pass the cap again,
* everything it produced survives - above all the usage events behind the
  statement, which is why there is no `DELETE`,
* and the origin cannot be edited, because findings are fingerprinted against
  it and a rename would silently reattribute a history.
"""

from __future__ import annotations

import datetime as dt

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

from app import auth, metering, provisioning, repository, runner, scheduler, verification
from app.db import tenant_session
from app.main import app
from app.models import Finding, FindingState, Run, Site, UsageEvent

NOW = dt.datetime(2026, 12, 14, 9, 0, tzinfo=dt.timezone.utc)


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
def client():
    return TestClient(app)


def _sign_in(email: str):
    request = auth.request_login(email, sender=Sender())
    return auth.exchange_login_token(request.code)


@pytest.fixture
def owner(tenant):
    token, caller = _sign_in("owner@one.example.in")
    return {
        "token": token,
        "caller": caller,
        "org_id": caller.org_id,
        "site_id": tenant.sites[0].site_id,
    }


def _auth(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def _row(org_id, site_id) -> Site:
    with tenant_session(org_id) as session:
        site = repository.get_site(session, site_id)
        session.expunge(site)
        return site


def _verify(org_id, site_id):
    with tenant_session(org_id) as session:
        site = repository.get_site(session, site_id)
        host = site.origin.split("//")[-1]
        token = site.verify_token

        def lookup(name: str) -> list[str]:
            if name != host:
                raise LookupError(name)
            return [verification.txt_record_value(token)]

        assert runner.verify_site(session, site_id, method="dns_txt", lookup=lookup).ok


def _an_audit(org_id, site_id, *, now=NOW) -> str:
    from app.findings import AuditResult, Finding as EngineFinding, fingerprint

    with tenant_session(org_id) as session:
        site = repository.get_site(session, site_id)
        url = f"{site.origin}/insights/a-note"
        fp = fingerprint("title-too-long", url, None)
        repository.persist_audit(
            session,
            site_id=site_id,
            result=AuditResult(
                url=url,
                final_url=url,
                status_code=200,
                findings=[
                    EngineFinding(
                        check_id="title-too-long",
                        severity="medium",
                        message="Long title.",
                        url=url,
                        evidence=None,
                        count=None,
                        is_heuristic=True,
                        source="engine",
                        fingerprint=fp,
                    )
                ],
                facts={},
                checks_run=1,
            ),
            now=now,
        )
        return fp


# ---------------------------------------------------------------------------
# Settings
# ---------------------------------------------------------------------------


class TestChangingTheSchedule:
    def test_an_owner_can_change_the_cadence(self, client, owner):
        response = client.patch(
            f"/sites/{owner['site_id']}",
            json={"cadence": "daily", "run_hour": 6},
            headers=_auth(owner["token"]),
        )
        assert response.status_code == 200
        site = response.json()["site"]
        assert site["cadence"] == "daily"
        assert site["run_hour"] == 6

    def test_switching_off_clears_the_slot(self, client, owner):
        client.patch(
            f"/sites/{owner['site_id']}",
            json={"cadence": "weekly"},
            headers=_auth(owner["token"]),
        )
        assert _row(owner["org_id"], owner["site_id"]).next_run_at is not None

        response = client.patch(
            f"/sites/{owner['site_id']}",
            json={"cadence": "off"},
            headers=_auth(owner["token"]),
        )
        # `apply_cadence` owns this, so a settings change cannot leave a past
        # timestamp that a later cadence change would read as overdue.
        assert response.json()["site"]["next_run_at"] is None

    @pytest.mark.parametrize("cadence", ["hourly", "never", ""])
    def test_an_unknown_cadence_is_a_bad_field(self, client, owner, cadence):
        response = client.patch(
            f"/sites/{owner['site_id']}",
            json={"cadence": cadence},
            headers=_auth(owner["token"]),
        )
        assert response.status_code == 422

    def test_the_origin_cannot_be_edited(self, client, owner):
        """Findings are fingerprinted against the site's URLs.

        A rename would quietly reattribute a whole history to a different
        site, so the field is simply not accepted; the answer is to add the
        other site and retire this one.
        """
        client.patch(
            f"/sites/{owner['site_id']}",
            json={"origin": "https://somewhere-else.example.in"},
            headers=_auth(owner["token"]),
        )
        assert _row(owner["org_id"], owner["site_id"]).origin == "https://one.example.in"

    def test_a_member_may_not_change_it(self, client, owner):
        auth.invite_member(owner["caller"], "member@one.example.in", role="member")
        token, _ = _sign_in("member@one.example.in")
        response = client.patch(
            f"/sites/{owner['site_id']}",
            json={"cadence": "daily"},
            headers=_auth(token),
        )
        assert response.status_code == 403

    def test_a_key_may_not_change_it(self, client, owner):
        key, _ = auth.create_api_key(owner["caller"], label="ci")
        response = client.patch(
            f"/sites/{owner['site_id']}",
            json={"cadence": "daily"},
            headers=_auth(key),
        )
        assert response.status_code == 403


# ---------------------------------------------------------------------------
# Retiring
# ---------------------------------------------------------------------------


class TestRetiring:
    def test_it_stops_being_crawled(self, client, owner):
        client.patch(
            f"/sites/{owner['site_id']}",
            json={"cadence": "daily"},
            headers=_auth(owner["token"]),
        )
        client.post(f"/sites/{owner['site_id']}/archive", headers=_auth(owner["token"]))

        with tenant_session(owner["org_id"]) as session:
            due = repository.claim_due_sites(
                session, now=NOW + dt.timedelta(days=30)
            )
        assert due == []

    def test_a_request_made_before_it_was_retired_is_not_honoured(self, client, owner):
        """Being retired overrides both ways of becoming due.

        Which is why `claim_due_sites` tests it outside the `or_` rather than
        as another clause inside it.
        """
        _verify(owner["org_id"], owner["site_id"])
        assert client.post(
            f"/sites/{owner['site_id']}/runs", headers=_auth(owner["token"])
        ).status_code == 202

        client.post(f"/sites/{owner['site_id']}/archive", headers=_auth(owner["token"]))
        with tenant_session(owner["org_id"]) as session:
            assert repository.claim_due_sites(session, now=NOW + dt.timedelta(days=1)) == []
            site = repository.get_site(session, owner["site_id"])
            assert site.run_requested_at is None
            assert site.next_run_at is None

    def test_a_schedule_written_onto_a_retired_site_is_still_not_claimed(
        self, client, owner
    ):
        """Defence in depth, and deliberately testing a state nothing produces.

        `archive_site` clears the schedule, so an archived site is not due by
        either route and the `archived_at` test in `claim_due_sites` never
        fires in ordinary use. That is exactly what makes it worth having and
        worth testing: it is there for the future bug that pauses or schedules
        a site without clearing the other column, the same reasoning as the
        `cadence != "off"` filter beside it. A mutation that deleted the
        clause passed every other test in this file, which is how this test
        came to be written.
        """
        client.post(f"/sites/{owner['site_id']}/archive", headers=_auth(owner["token"]))

        with tenant_session(owner["org_id"]) as session:
            site = repository.get_site(session, owner["site_id"])
            site.cadence = "daily"
            site.next_run_at = NOW - dt.timedelta(hours=1)
            site.run_requested_at = NOW - dt.timedelta(hours=1)

        with tenant_session(owner["org_id"]) as session:
            assert repository.claim_due_sites(session, now=NOW) == []

    def test_it_cannot_be_made_to_crawl_on_request(self, client, owner):
        _verify(owner["org_id"], owner["site_id"])
        client.post(f"/sites/{owner['site_id']}/archive", headers=_auth(owner["token"]))
        response = client.post(
            f"/sites/{owner['site_id']}/runs", headers=_auth(owner["token"])
        )
        assert response.status_code == 409
        assert response.json()["detail"]["kind"] == "site_archived"

    def test_its_settings_cannot_be_changed_while_retired(self, client, owner):
        client.post(f"/sites/{owner['site_id']}/archive", headers=_auth(owner["token"]))
        response = client.patch(
            f"/sites/{owner['site_id']}",
            json={"cadence": "daily"},
            headers=_auth(owner["token"]),
        )
        assert response.status_code == 409
        assert response.json()["detail"]["kind"] == "site_archived"

    def test_it_is_listed_not_hidden(self, client, owner):
        client.post(f"/sites/{owner['site_id']}/archive", headers=_auth(owner["token"]))
        body = client.get("/me/sites", headers=_auth(owner["token"])).json()
        assert len(body["sites"]) == 1
        assert body["sites"][0]["archived_at"] is not None

    def test_retiring_twice_is_not_an_error(self, client, owner):
        client.post(f"/sites/{owner['site_id']}/archive", headers=_auth(owner["token"]))
        again = client.post(
            f"/sites/{owner['site_id']}/archive", headers=_auth(owner["token"])
        )
        assert again.status_code == 200
        assert again.json()["status"] == "already_archived"

    def test_only_an_owner_may_retire(self, client, owner):
        auth.invite_member(owner["caller"], "member@one.example.in", role="member")
        token, _ = _sign_in("member@one.example.in")
        assert client.post(
            f"/sites/{owner['site_id']}/archive", headers=_auth(token)
        ).status_code == 403


class TestTheHistorySurvives:
    def test_the_usage_events_behind_the_statement_stay(self, client, owner):
        """The reason there is no DELETE.

        `usage_events.site_id` is set null on delete and the rest cascades, so
        removing the row would leave a bill that still totals correctly and can
        no longer say which site a line came from.
        """
        _verify(owner["org_id"], owner["site_id"])
        _an_audit(owner["org_id"], owner["site_id"])
        with tenant_session(owner["org_id"]) as session:
            before = session.scalars(
                select(UsageEvent).where(UsageEvent.site_id == owner["site_id"])
            ).all()
        assert before, "the audit should have metered something"

        client.post(f"/sites/{owner['site_id']}/archive", headers=_auth(owner["token"]))

        with tenant_session(owner["org_id"]) as session:
            after = session.scalars(
                select(UsageEvent).where(UsageEvent.site_id == owner["site_id"])
            ).all()
        assert len(after) == len(before)

    def test_the_findings_and_runs_stay(self, client, owner):
        _verify(owner["org_id"], owner["site_id"])
        fp = _an_audit(owner["org_id"], owner["site_id"])
        client.post(f"/sites/{owner['site_id']}/archive", headers=_auth(owner["token"]))

        with tenant_session(owner["org_id"]) as session:
            assert session.scalars(
                select(FindingState).where(FindingState.fingerprint == fp)
            ).first() is not None
            assert session.scalars(select(Finding)).all()
            assert session.scalars(select(Run)).all()

    def test_the_findings_can_still_be_read(self, client, owner):
        _verify(owner["org_id"], owner["site_id"])
        _an_audit(owner["org_id"], owner["site_id"])
        client.post(f"/sites/{owner['site_id']}/archive", headers=_auth(owner["token"]))
        response = client.get(
            f"/sites/{owner['site_id']}/findings", headers=_auth(owner["token"])
        )
        assert response.status_code == 200
        assert response.json()["findings"]


# ---------------------------------------------------------------------------
# The plan slot
# ---------------------------------------------------------------------------


class TestTheSlot:
    def _fill_the_plan(self, client, owner) -> None:
        plan = metering.plan_for("starter")
        with tenant_session(owner["org_id"]) as session:
            while repository.site_count(session) < plan.sites:
                repository.add_site(
                    session,
                    org_id=owner["org_id"],
                    origin=f"https://extra{repository.site_count(session)}.example.in",
                )

    def test_retiring_gives_the_slot_back(self, client, owner):
        self._fill_the_plan(client, owner)
        refused = client.post(
            "/sites",
            json={"origin": "https://one-too-many.example.in"},
            headers=_auth(owner["token"]),
        )
        assert refused.status_code == 409

        client.post(f"/sites/{owner['site_id']}/archive", headers=_auth(owner["token"]))

        accepted = client.post(
            "/sites",
            json={"origin": "https://one-too-many.example.in"},
            headers=_auth(owner["token"]),
        )
        assert accepted.status_code == 201

    def test_a_restore_cannot_slip_past_the_cap(self, client, owner):
        """Archiving freed the slot, and the owner may have used it since.

        A restore that skipped the check would be a way round the plan limit.
        """
        self._fill_the_plan(client, owner)
        client.post(f"/sites/{owner['site_id']}/archive", headers=_auth(owner["token"]))
        assert client.post(
            "/sites",
            json={"origin": "https://took-the-slot.example.in"},
            headers=_auth(owner["token"]),
        ).status_code == 201

        response = client.post(
            f"/sites/{owner['site_id']}/restore", headers=_auth(owner["token"])
        )
        assert response.status_code == 409
        assert response.json()["detail"]["kind"] == "cap_exceeded"
        assert _row(owner["org_id"], owner["site_id"]).is_archived

    def test_a_restore_with_room_brings_it_back_verified_and_idle(self, client, owner):
        _verify(owner["org_id"], owner["site_id"])
        client.post(f"/sites/{owner['site_id']}/archive", headers=_auth(owner["token"]))

        response = client.post(
            f"/sites/{owner['site_id']}/restore", headers=_auth(owner["token"])
        )
        assert response.status_code == 200
        site = response.json()["site"]
        # Ownership survives archiving; the crawl does not resume on its own.
        assert site["verified"] is True
        assert site["archived_at"] is None
        assert site["next_run_at"] is None

    def test_restoring_something_live_is_not_an_error(self, client, owner):
        response = client.post(
            f"/sites/{owner['site_id']}/restore", headers=_auth(owner["token"])
        )
        assert response.status_code == 200
        assert response.json()["status"] == "not_archived"


class TestAddingTheSameSiteTwice:
    """Two rows for one site are not a harmless duplicate.

    Each gets its own verification token, runs and finding history, so the same
    problem is reported twice and fixing it closes one copy. Retiring a site
    freed the slot, which made adding it again look like the obvious way back -
    and that produced a second history rather than restoring the first.
    """

    def test_adding_a_live_site_again_is_refused(self, client, owner):
        response = client.post(
            "/sites",
            json={"origin": "https://one.example.in"},
            headers=_auth(owner["token"]),
        )
        assert response.status_code == 409
        detail = response.json()["detail"]
        assert detail["kind"] == "duplicate_origin"
        assert detail["archived"] is False
        assert detail["site_id"] == str(owner["site_id"])

    def test_adding_a_retired_site_again_points_at_the_restore(self, client, owner):
        client.post(f"/sites/{owner['site_id']}/archive", headers=_auth(owner["token"]))
        response = client.post(
            "/sites",
            json={"origin": "https://one.example.in"},
            headers=_auth(owner["token"]),
        )
        assert response.status_code == 409
        detail = response.json()["detail"]
        assert detail["archived"] is True
        assert detail["hint"] == f"POST /sites/{owner['site_id']}/restore"

        # And the hint is not decoration.
        assert client.post(
            detail["hint"].split(" ", 1)[1], headers=_auth(owner["token"])
        ).status_code == 200

    def test_only_one_row_exists_either_way(self, client, owner):
        client.post(f"/sites/{owner['site_id']}/archive", headers=_auth(owner["token"]))
        client.post(
            "/sites",
            json={"origin": "https://one.example.in"},
            headers=_auth(owner["token"]),
        )
        with tenant_session(owner["org_id"]) as session:
            rows = session.scalars(
                select(Site).where(Site.origin == "https://one.example.in")
            ).all()
        assert len(rows) == 1

    @pytest.mark.parametrize(
        "origin",
        ["https://one.example.in/", "HTTPS://ONE.EXAMPLE.IN", "https://one.example.in"],
    )
    def test_it_sees_through_spelling(self, client, owner, origin):
        response = client.post(
            "/sites", json={"origin": origin}, headers=_auth(owner["token"])
        )
        assert response.status_code == 409

    def test_another_org_may_still_add_that_origin(self, client, owner):
        """Uniqueness is per organisation, and the check is RLS-scoped.

        Deliberate: an agency and its client can both track the same site, and
        neither can crawl it without proving ownership anyway. A global
        constraint would also leak which origins other tenants hold.
        """
        other = provisioning.provision_tenant(
            name="Tenant Two",
            owner_email="owner@two.example.in",
            plan="growth",
            origins=(),
            now=NOW,
        )
        token, _ = _sign_in("owner@two.example.in")
        response = client.post(
            "/sites",
            json={"origin": "https://one.example.in"},
            headers=_auth(token),
        )
        assert response.status_code == 201


class TestTenancy:
    def test_another_orgs_site_cannot_be_retired(self, client, owner):
        other = provisioning.provision_tenant(
            name="Tenant Two",
            owner_email="owner@two.example.in",
            plan="growth",
            origins=("https://two.example.in",),
            now=NOW,
        )
        response = client.post(
            f"/sites/{other.sites[0].site_id}/archive", headers=_auth(owner["token"])
        )
        assert response.status_code == 404
        assert not _row(other.org_id, other.sites[0].site_id).is_archived
