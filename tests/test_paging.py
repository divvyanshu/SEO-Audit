"""An answer says when it is partial.

Milestone 20. Three list routes carried a `limit` (runs 20, findings 500,
activity 50) and the rest carried none, but the sharper problem was common to
all of them: nothing in a response said whether it was the whole answer. A
caller reading 500 findings could not tell 500 from "the first 500 of 4,000",
and `GET /sites/{id}/findings` went further and computed its `counts` from the
truncated page - so a site with 4,000 open findings reported 500 open.

That is the one thing this codebase refuses to do anywhere else. `runs` carry
`urls_seen` beside `urls_audited` and a `count_is_lower_bound` flag precisely
so that a number is never quietly smaller than the truth. The findings route
was doing by accident what the rest of the design goes out of its way to
prevent.
"""

from __future__ import annotations

import datetime as dt
import uuid

import pytest
from fastapi.testclient import TestClient

from app import auth, provisioning, repository, verification
from app.db import admin_session, tenant_session
import app.main as main
from app.main import app
from app.models import FindingState, Site

NOW = dt.datetime(2026, 12, 17, 9, 0, tzinfo=dt.timezone.utc)


class Sender:
    def __call__(self, *, to, subject, text, html=None, idempotency_key=None, config=None):
        return "msg_1"


@pytest.fixture
def client():
    return TestClient(app)


@pytest.fixture
def owner(clean_db):
    provisioning.provision_tenant(
        name="Tenant One",
        owner_email="owner@one.example.in",
        plan="starter",
        origins=("https://one.example.in",),
        now=NOW,
    )
    request = auth.request_login("owner@one.example.in", sender=Sender())
    token, caller = auth.exchange_login_token(request.code)
    with tenant_session(caller.org_id) as session:
        site_id = session.query(Site).one().id
    return {"token": token, "org_id": caller.org_id, "site_id": site_id}


def _auth(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def _many_findings(org_id, site_id, n: int, *, status: str = "open") -> None:
    """Write `n` state rows directly.

    Through the model rather than the audit path: this is about how many rows
    a route will return, and n audits would take minutes to say the same thing.
    """
    with tenant_session(org_id) as session:
        for i in range(n):
            session.add(
                FindingState(
                    org_id=org_id,
                    site_id=site_id,
                    fingerprint=f"fp{i:06d}",
                    check_id="title-too-long",
                    url=f"https://one.example.in/p/{i}",
                    severity="medium",
                    status=status,
                    is_heuristic=True,
                    first_seen_at=NOW,
                    last_seen_at=NOW,
                )
            )


class TestTheCountsAreNotTakenFromThePage:
    def test_a_big_site_is_counted_whole(self, client, owner):
        """The bug milestone 20 exists to fix.

        601 open findings, a page of 500: the old response said 500 open,
        which is not a smaller page of a true answer - it is a false number.
        """
        _many_findings(owner["org_id"], owner["site_id"], 601)
        body = client.get(
            f"/sites/{owner['site_id']}/findings", headers=_auth(owner["token"])
        ).json()
        assert len(body["findings"]) == 500, "the page itself is still bounded"
        assert body["counts"]["open"] == 601, "the count is of the site, not the page"

    def test_it_says_the_page_is_partial(self, client, owner):
        _many_findings(owner["org_id"], owner["site_id"], 601)
        body = client.get(
            f"/sites/{owner['site_id']}/findings", headers=_auth(owner["token"])
        ).json()
        assert body["has_more"] is True
        assert body["returned"] == 500
        assert body["total"] == 601

    def test_a_small_site_says_it_is_whole(self, client, owner):
        _many_findings(owner["org_id"], owner["site_id"], 3)
        body = client.get(
            f"/sites/{owner['site_id']}/findings", headers=_auth(owner["token"])
        ).json()
        assert body["has_more"] is False
        assert body["returned"] == body["total"] == 3

    def test_the_counts_respect_the_filter(self, client, owner):
        """`?status=open` counts open rows, not every row."""
        _many_findings(owner["org_id"], owner["site_id"], 4, status="open")
        _many_findings(owner["org_id"], owner["site_id"], 0)
        with tenant_session(owner["org_id"]) as session:
            rows = session.query(FindingState).limit(2).all()
            for row in rows:
                row.status = "ignored"
        body = client.get(
            f"/sites/{owner['site_id']}/findings?status=open",
            headers=_auth(owner["token"]),
        ).json()
        assert body["total"] == 2
        assert body["counts"] == {"open": 2}


class TestEveryRouteHasDecidedWhatItAnswers:
    """The declaration, walked against the real routes.

    The same shape as milestone 17's RECORDED_WRITES and milestone 19's
    catalogue: a map that names every route, and a test that makes adding one
    without a decision fail here rather than ship.
    """

    def _get_routes(self) -> set[str]:
        from fastapi.routing import APIRoute

        return {
            f"GET {r.path}"
            for r in app.routes
            if isinstance(r, APIRoute) and "GET" in r.methods
        }

    def test_every_get_route_is_declared_exactly_once(self):
        declared = set(main.LIST_PAGES) | set(main.WHOLE_ANSWER)
        assert self._get_routes() == declared
        assert not (set(main.LIST_PAGES) & set(main.WHOLE_ANSWER))

    def test_no_declaration_names_a_route_that_is_gone(self):
        declared = set(main.LIST_PAGES) | set(main.WHOLE_ANSWER)
        assert declared <= self._get_routes()

    def test_each_whole_answer_says_why(self):
        for route, reason in main.WHOLE_ANSWER.items():
            assert len(reason) > 10, route

    def test_each_page_is_sane(self):
        for route, (default, largest) in main.LIST_PAGES.items():
            assert 0 < default <= largest, route

    def test_a_paged_route_cannot_be_asked_for_everything(self, client, owner):
        """The cap is a cap, not a suggestion."""
        _many_findings(owner["org_id"], owner["site_id"], 1200)
        body = client.get(
            f"/sites/{owner['site_id']}/findings?limit=100000",
            headers=_auth(owner["token"]),
        ).json()
        largest = main.LIST_PAGES["GET /sites/{site_id}/findings"][1]
        assert body["returned"] == largest
        assert body["total"] == 1200
        assert body["has_more"] is True

    def test_asking_for_nothing_gets_one_row_not_none(self, client, owner):
        _many_findings(owner["org_id"], owner["site_id"], 5)
        body = client.get(
            f"/sites/{owner['site_id']}/findings?limit=0",
            headers=_auth(owner["token"]),
        ).json()
        assert body["returned"] == 1
        assert body["total"] == 5


class TestTheOtherPagedRoutes:
    def test_the_activity_trail_says_how_long_it_is(self, client, owner):
        """Append-only, so this is the list that grows forever."""
        for i in range(4):
            client.post(
                "/auth/api-keys",
                json={"label": f"k{i}"},
                headers=_auth(owner["token"]),
            )
        body = client.get(
            "/org/activity?limit=2", headers=_auth(owner["token"])
        ).json()
        assert body["returned"] == 2
        assert body["total"] == 4
        assert body["has_more"] is True
        # The vocabulary still travels with it (milestone 17).
        assert "api_key.created" in body["actions"]

    def test_runs_and_proposals_answer_with_the_envelope(self, client, owner):
        for path in ("runs", "proposals"):
            body = client.get(
                f"/sites/{owner['site_id']}/{path}", headers=_auth(owner["token"])
            ).json()
            assert body["returned"] == 0
            assert body["total"] == 0
            assert body["has_more"] is False, path

    def test_the_approval_flow_still_reads_every_proposal(self, owner):
        """`proposals_for_site` defaults to no limit on purpose.

        The route pages; the approval flow does not. A changeset built from
        the first hundred proposals of a larger set would apply part of
        something a person approved as a whole.
        """
        import inspect

        sig = inspect.signature(repository.proposals_for_site)
        assert sig.parameters["limit"].default is None
