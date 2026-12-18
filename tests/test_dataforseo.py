"""The one paid lookup, and the care that spending money deserves.

Milestone 22. Every other network call in this codebase is free, so nothing
here was written to think about spend. These tests pin the three things that
follow from money being involved: only a person can authorise it, the charge
recorded is the supplier's own figure rather than an estimate, and a refusal
that was still billed is still recorded as billed.

`TestOnlyOneWayOut` is the same guard the oauth, gsc and email suites keep: a
module that can reach the network must have exactly one place that does.
"""

from __future__ import annotations

import datetime as dt
import inspect
import uuid

import pytest
from fastapi.testclient import TestClient

from app import (
    metering,
    auth,
    backlinks,
    dataforseo,
    provisioning,
    repository,
    runner,
    verification,
)
from app.db import tenant_session
from app.main import app
from app.models import Org, Site, UsageEvent

NOW = dt.datetime(2026, 12, 17, 9, 0, tzinfo=dt.timezone.utc)

ENV = {"DATAFORSEO_LOGIN": "someone@example.in", "DATAFORSEO_PASSWORD": "pw"}


def _answer(items, *, cost=0.023, total=None):
    """A response shaped the way the real one is.

    The referring domain lives inside each per-competitor object as `target`,
    not at the top of the item. That is the detail worth pinning: it was read
    out of the published response schema, and a parser written from a
    reasonable guess about the shape would have got it wrong.
    """
    return {
        "status_code": 20000,
        "cost": cost,
        "tasks": [
            {
                "status_code": 20000,
                "result": [
                    {
                        "total_count": total if total is not None else len(items),
                        "items_count": len(items),
                        "items": items,
                    }
                ],
            }
        ],
    }


def _item(domain, keys, *, rank=100, backlinks_count=5):
    return {
        "domain_intersection": {
            key: {
                "type": "backlinks_domain_intersection",
                "target": domain,
                "rank": rank,
                "backlinks": backlinks_count,
            }
            for key in keys
        }
    }


class Sender:
    def __call__(self, *, to, subject, text, html=None, idempotency_key=None, config=None):
        return "msg_1"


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
    return {"token": token, "org_id": caller.org_id, "site_id": site_id, "caller": caller}


@pytest.fixture
def verified(owner):
    with tenant_session(owner["org_id"]) as session:
        site = repository.get_site(session, owner["site_id"])
        host = site.origin.split("//")[-1]
        token = site.verify_token

        def lookup(name: str) -> list[str]:
            if name != host:
                raise LookupError(name)
            return [verification.txt_record_value(token)]

        result = runner.verify_site(
            session, owner["site_id"], method="dns_txt", lookup=lookup
        )
        assert result.ok, result.detail
    return owner


@pytest.fixture
def client():
    return TestClient(app)


def _auth(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


class TestOnlyOneWayOut:
    def test_exactly_one_function_posts(self):
        source = inspect.getsource(dataforseo)
        assert source.count("requests.post(") == 1
        assert "requests.get(" not in source

    def test_the_endpoint_is_frozen_and_allowlisted(self):
        assert dataforseo.GAP_ENDPOINT in dataforseo.ALLOWED_ENDPOINTS
        assert dataforseo.GAP_ENDPOINT.startswith("https://api.dataforseo.com/v3")
        assert "api.dataforseo.com" in dataforseo.ALLOWED_HOSTS

    def test_a_competitor_is_payload_not_a_destination(self):
        """Nothing the caller names can change where the request goes."""
        sent: list[str] = []

        def poster(endpoint, task, creds):
            sent.append(endpoint)
            return _answer([])

        dataforseo.link_gap(
            ours="one.example.in",
            competitors=["https://evil.example.com/x"],
            poster=poster,
            env=ENV,
        )
        assert sent == [dataforseo.GAP_ENDPOINT]

    @pytest.mark.parametrize(
        "bad",
        ["169.254.169.254", "10.0.0.1", "[::1]", "localhost", "one.example.in:8080", "", "nodots"],
    )
    def test_things_that_are_not_domains_never_leave(self, bad):
        with pytest.raises(dataforseo.DataForSEOError):
            dataforseo.link_gap(
                ours="one.example.in",
                competitors=[bad],
                poster=lambda *a, **k: pytest.fail("should not have been called"),
                env=ENV,
            )

    def test_no_credential_is_in_the_module_source(self):
        source = inspect.getsource(dataforseo)
        assert "DATAFORSEO_LOGIN" in source  # the env name, not a value
        for leak in ("password=", "login='", 'login="'):
            assert f"{leak}real" not in source


class TestTheChargeIsObserved:
    def test_the_cost_recorded_is_the_suppliers_own_figure(self):
        """Not derived from the price list, which is not an observation."""
        found = dataforseo.link_gap(
            ours="one.example.in",
            competitors=["rival.example.in"],
            poster=lambda *a, **k: _answer([_item("trade.example.in", ["1"])], cost=0.0417),
            env=ENV,
        )
        assert found.cost_usd == 0.0417

    def test_a_billed_refusal_still_reports_its_cost(self, caplog):
        """A charge nobody recorded is a charge nobody can audit."""
        refusal = {
            "status_code": 40501,
            "cost": 0.02,
            "status_message": "invalid field in targets",
        }
        with pytest.raises(dataforseo.DataForSEOError) as caught:
            dataforseo.link_gap(
                ours="one.example.in",
                competitors=["rival.example.in"],
                poster=lambda *a, **k: refusal,
                env=ENV,
            )
        assert "invalid field in targets" in str(caught.value)
        assert "cost=0.02" in caplog.text

    def test_an_unreachable_index_is_not_a_zero_cost_success(self, monkeypatch):
        """Patches `requests.post` rather than injecting a poster.

        The catch lives in `_post`, which is the only thing in the module that
        touches the network, so an injected double would prove nothing about
        the path production takes.
        """
        import requests as requests_module

        def explode(*args, **kwargs):
            raise requests_module.ConnectionError("no route")

        monkeypatch.setattr(dataforseo.requests, "post", explode)
        with pytest.raises(dataforseo.DataForSEOError) as caught:
            dataforseo.link_gap(
                ours="one.example.in", competitors=["rival.example.in"], env=ENV
            )
        assert "could not reach" in str(caught.value)

    def test_a_truncated_answer_says_so(self):
        found = dataforseo.link_gap(
            ours="one.example.in",
            competitors=["rival.example.in"],
            poster=lambda *a, **k: _answer(
                [_item("a.example.in", ["1"])], total=4210
            ),
            env=ENV,
        )
        assert found.total == 4210
        assert found.returned == 1
        assert found.truncated is True


class TestItReadsTheRealResponseShape:
    def test_the_domain_is_read_from_inside_the_intersection(self):
        found = dataforseo.link_gap(
            ours="one.example.in",
            competitors=["a.example.in", "b.example.in"],
            poster=lambda *a, **k: _answer(
                [_item("trade.example.in", ["1", "2"], rank=812)]
            ),
            env=ENV,
        )
        assert found.rows[0].domain == "trade.example.in"
        assert found.rows[0].links_to == ("a.example.in", "b.example.in")
        assert found.rows[0].rank == 812

    def test_our_own_domain_is_excluded_in_the_request(self):
        """The whole trick: one paid call, not two result sets intersected."""
        captured: dict = {}

        def poster(endpoint, task, creds):
            captured.update(task)
            return _answer([])

        dataforseo.link_gap(
            ours="https://one.example.in",
            competitors=["rival.example.in"],
            poster=poster,
            env=ENV,
        )
        assert captured["exclude_targets"] == ["one.example.in"]
        assert captured["targets"] == {"1": "rival.example.in"}

    def test_asking_about_ourselves_is_refused_before_it_costs_anything(self):
        with pytest.raises(dataforseo.DataForSEOError) as caught:
            dataforseo.link_gap(
                ours="one.example.in",
                competitors=["www.one.example.in"],
                poster=lambda *a, **k: pytest.fail("should not have been called"),
                env=ENV,
            )
        assert "cost money to learn nothing" in str(caught.value)

    def test_too_many_competitors_is_refused_locally(self):
        """A request the API would reject is still a request we paid for."""
        with pytest.raises(dataforseo.DataForSEOError):
            dataforseo.link_gap(
                ours="one.example.in",
                competitors=[f"r{n}.example.in" for n in range(dataforseo.MAX_TARGETS + 1)],
                poster=lambda *a, **k: pytest.fail("should not have been called"),
                env=ENV,
            )


class TestTheTwoSourcesAreKeptApart:
    def test_nothing_may_be_mixed(self):
        assert backlinks.MIXABLE_SOURCES == frozenset()

    def test_a_gap_report_says_whose_index_this_is(self):
        found = dataforseo.GapResult(
            rows=(dataforseo.GapRow("t.example.in", ("a.in",), 100, 5),),
            total=1,
            returned=1,
            cost_usd=0.02,
            truncated=False,
        )
        report = backlinks.gap_report(found, ours="one.example.in", competitors=["a.in"])
        assert "not by Search Console" in report["measured_by"]

    def test_a_gap_report_is_prospects_not_a_buying_list(self):
        found = dataforseo.GapResult(rows=(), total=0, returned=0, cost_usd=0.02, truncated=False)
        report = backlinks.gap_report(found, ours="one.example.in", competitors=["a.in"])
        assert "not" in report["what_this_is_not"].lower()
        blob = report["what_this_is_not"].lower()
        assert "buy links" in blob

    def test_an_index_source_cannot_be_uploaded_as_a_file(self, client, owner):
        """`SOURCES` and `UPLOAD_SOURCES` are not the same set."""
        assert "dataforseo_gap" in backlinks.SOURCES
        assert "dataforseo_gap" not in backlinks.UPLOAD_SOURCES
        response = client.post(
            f"/sites/{owner['site_id']}/backlinks/imports",
            json={"csv": "Site,Linking pages\na.example.in,4\n", "source": "dataforseo_gap"},
            headers=_auth(owner["token"]),
        )
        assert response.status_code == 422
        assert response.json()["detail"]["kind"] == "unknown_source"


class TestTheRouteSpendsCarefully:
    def test_an_api_key_cannot_authorise_spend(self, client, verified, monkeypatch):
        """A key names an org and no person. Spending is a person's act."""
        monkeypatch.setattr(dataforseo, "is_configured", lambda env=None: True)
        secret, _ = auth.create_api_key(verified["caller"], label="reporting")
        response = client.post(
            f"/sites/{verified['site_id']}/backlinks/gap",
            json={"competitors": ["rival.example.in"]},
            headers=_auth(secret),
        )
        assert response.status_code == 403

    def test_nothing_is_bought_for_an_unverified_site(self, client, owner, monkeypatch):
        monkeypatch.setattr(dataforseo, "is_configured", lambda env=None: True)
        called: list = []
        monkeypatch.setattr(
            dataforseo, "link_gap", lambda **k: called.append(k) or pytest.fail("bought")
        )
        response = client.post(
            f"/sites/{owner['site_id']}/backlinks/gap",
            json={"competitors": ["rival.example.in"]},
            headers=_auth(owner["token"]),
        )
        assert response.status_code == 409
        assert response.json()["detail"]["kind"] == "not_verified"
        assert called == []

    def test_no_index_configured_refuses_honestly(self, client, verified, monkeypatch):
        monkeypatch.setattr(dataforseo, "is_configured", lambda env=None: False)
        response = client.post(
            f"/sites/{verified['site_id']}/backlinks/gap",
            json={"competitors": ["rival.example.in"]},
            headers=_auth(verified["token"]),
        )
        assert response.status_code == 503
        detail = response.json()["detail"]
        assert detail["kind"] == "index_not_configured"
        assert "our side" in detail["message"]

    def test_a_lookup_is_metered_and_recorded_with_what_it_cost(
        self, client, verified, monkeypatch
    ):
        monkeypatch.setattr(dataforseo, "is_configured", lambda env=None: True)
        monkeypatch.setattr(
            dataforseo,
            "link_gap",
            lambda **k: dataforseo.GapResult(
                rows=(dataforseo.GapRow("trade.example.in", ("rival.example.in",), 500, 9),),
                total=1,
                returned=1,
                cost_usd=0.0231,
                truncated=False,
            ),
        )
        response = client.post(
            f"/sites/{verified['site_id']}/backlinks/gap",
            json={"competitors": ["rival.example.in"]},
            headers=_auth(verified["token"]),
        )
        assert response.status_code == 200
        assert response.json()["supplier_cost_usd"] == 0.0231

        with tenant_session(verified["org_id"]) as session:
            events = [
                row
                for row in session.query(UsageEvent).all()
                if row.kind == "backlink_gap_query"
            ]
            assert len(events) == 1
            # The quantity is rows, an observed count.
            assert int(events[0].quantity) == 1
            # And the supplier's charge is NOT in the customer-facing cost
            # field: that is priced from our rate card at statement time.
            assert events[0].cost_micros == 0

        line = client.get("/org/activity", headers=_auth(verified["token"])).json()
        entry = [row for row in line["activity"] if row["action"] == "backlinks.gap_queried"]
        assert len(entry) == 1
        assert entry[0]["detail"]["supplier_cost_usd"] == 0.0231

    def test_an_upstream_refusal_is_a_502_not_a_500(
        self, client, verified, monkeypatch
    ):
        monkeypatch.setattr(dataforseo, "is_configured", lambda env=None: True)

        def refuse(**kwargs):
            raise dataforseo.DataForSEOError("the backlink index refused (40501): nope")

        monkeypatch.setattr(dataforseo, "link_gap", refuse)
        response = client.post(
            f"/sites/{verified['site_id']}/backlinks/gap",
            json={"competitors": ["rival.example.in"]},
            headers=_auth(verified["token"]),
        )
        assert response.status_code == 502
        assert response.json()["detail"]["kind"] == "index_refused"


class TestNothingBuysWithoutBeingAsked:
    def test_the_worker_never_calls_the_paid_index(self):
        """A scheduled pass that spent money would be indefensible."""
        from app import worker

        for module in (worker, runner):
            assert "dataforseo" not in inspect.getsource(module)

    def test_the_metered_kind_is_informational_not_billable(self):
        from app import metering

        assert "backlink_gap_query" in metering.INFORMATIONAL_KINDS
        assert "backlink_gap_query" not in metering.BILLABLE_PAGE_KINDS


class TestTheSpendCap:
    """A ceiling on money leaving for a supplier (milestone 23).

    The cap counts lookups rather than dollars because a dollar cap cannot be
    enforced: the supplier reports what a call cost in its reply, so the figure
    only exists once the money is gone. A count can be checked first, and it
    bounds spend anyway - the row limit is capped, so one lookup has a known
    maximum cost.
    """

    def _allow(self, monkeypatch, rows=1):
        monkeypatch.setattr(dataforseo, "is_configured", lambda env=None: True)
        monkeypatch.setattr(
            dataforseo,
            "link_gap",
            lambda **k: dataforseo.GapResult(
                rows=tuple(
                    dataforseo.GapRow(f"d{n}.example.in", ("rival.example.in",), 500, 9)
                    for n in range(rows)
                ),
                total=rows,
                returned=rows,
                cost_usd=0.0231,
                truncated=False,
            ),
        )

    def _ask(self, client, org, competitors=("rival.example.in",)):
        return client.post(
            f"/sites/{org['site_id']}/backlinks/gap",
            json={"competitors": list(competitors)},
            headers=_auth(org["token"]),
        )

    def test_a_trial_plan_cannot_spend_at_all(self, client, verified, monkeypatch):
        """The obvious abuse: a free signup burning the supplier balance."""
        self._allow(monkeypatch)
        bought: list = []
        monkeypatch.setattr(
            dataforseo, "link_gap", lambda **k: bought.append(k) or pytest.fail("bought")
        )
        with tenant_session(verified["org_id"]) as session:
            org = session.query(Org).one()
            org.plan = "trial"
            session.flush()

        response = self._ask(client, verified)
        assert response.status_code == 409
        assert response.json()["detail"]["kind"] == "cap_exceeded"
        assert "no paid competitor lookups" in response.json()["detail"]["message"]
        assert bought == []

    def test_nothing_is_bought_once_the_allowance_is_gone(
        self, client, verified, monkeypatch
    ):
        self._allow(monkeypatch)
        limit = metering.PLANS["starter"].gap_lookups_per_month
        for _ in range(limit):
            assert self._ask(client, verified).status_code == 200

        bought: list = []
        monkeypatch.setattr(
            dataforseo, "link_gap", lambda **k: bought.append(k) or pytest.fail("bought")
        )
        response = self._ask(client, verified)
        assert response.status_code == 409
        detail = response.json()["detail"]
        assert detail["kind"] == "cap_exceeded"
        assert detail["used"] == limit
        assert detail["limit"] == limit
        # The point of the cap: the refusal happened before the money moved.
        assert bought == []

    def test_a_big_lookup_counts_as_one_lookup(self, client, verified, monkeypatch):
        """The correctness of the whole cap.

        A `backlink_gap_query` event's quantity is referring domains returned,
        so a cap that summed quantity would read one 400-row lookup as 400
        lookups and refuse the next one with the allowance almost untouched.
        """
        self._allow(monkeypatch, rows=400)
        assert self._ask(client, verified).status_code == 200
        with tenant_session(verified["org_id"]) as session:
            assert repository.gap_lookups_used_in_period(session) == 1
            decision = repository.cap_for_gap_lookup(session)
        assert decision.refused is False
        assert decision.used == 1

    def test_the_answer_says_what_is_left(self, client, verified, monkeypatch):
        self._allow(monkeypatch)
        body = self._ask(client, verified).json()
        limit = metering.PLANS["starter"].gap_lookups_per_month
        assert body["allowance"] == {
            "plan": "starter",
            "limit": limit,
            "used_before_this": 0,
            "remaining_after_this": limit - 1,
        }

    def test_last_periods_lookups_do_not_count_against_this_one(
        self, client, verified, monkeypatch
    ):
        self._allow(monkeypatch)
        assert self._ask(client, verified).status_code == 200
        later = NOW + dt.timedelta(days=62)
        with tenant_session(verified["org_id"]) as session:
            assert repository.gap_lookups_used_in_period(session, now=later) == 0

    def test_the_cap_is_a_hard_ceiling_with_no_overage(self):
        """Unlike pages, which may run over and be priced.

        The other allowances meter work on our own machines, where an overage
        is a business decision. This one meters money leaving for a supplier,
        and an allowance that silently becomes a bill is the wrong default for
        spend somebody else triggers.
        """
        for plan in metering.PLANS.values():
            decision = metering.decide_gap_lookups(
                plan.gap_lookups_per_month, plan=plan
            )
            assert decision.refused
            assert decision.overage == 0

    def test_every_plan_declares_an_allowance(self):
        """A new plan without one would silently allow nothing."""
        for name, plan in metering.PLANS.items():
            assert isinstance(plan.gap_lookups_per_month, int), name
            assert plan.gap_lookups_per_month >= 0, name

    def test_a_refusal_carries_the_arithmetic_behind_it(self):
        decision = metering.decide_gap_lookups(7, plan=metering.PLANS["starter"])
        assert decision.summary()["used"] == 7
        assert decision.summary()["limit"] == 10
        assert "7 of 10" in decision.reason
