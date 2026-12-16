"""What this product checks, and what it will not claim.

A customer reading their findings used to get `check_id` strings and nothing
saying what any of them looked for. The descriptions existed all along - the
vendored engine carries one per check, in a dict nobody exposed - so this
milestone publishes them rather than writing them again.

The claim that carries the milestone is the second half of the title. The
compliance-adjacent checks read pages in a regulated industry, where whether a
page is acceptable depends on who published it, what they are selling and which
rules bind them, none of which can be read off HTML. `test_nothing_here_claims`
makes that standing rule structural: it sweeps every description, note and
compliance-check message for the phrases this product does not use.
"""

from __future__ import annotations

import datetime as dt
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

import engine_ext
from app import auth, catalogue, provisioning
from app.engine_loader import CHECKS, SECURITY_CHECKS
from app.main import app
from engine_ext import india_finance as vertical

NOW = dt.datetime(2026, 12, 16, 9, 0, tzinfo=dt.timezone.utc)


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
    return {"token": token, "caller": caller}


def _auth(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


class TestTheCatalogueIsComplete:
    def test_it_covers_every_engine_check(self):
        ids = {row["check_id"] for row in catalogue.entries()}
        assert set(CHECKS) <= ids
        assert set(SECURITY_CHECKS) <= ids

    def test_it_covers_every_check_we_wrote(self):
        assert set(vertical.CATALOGUE) <= {
            row["check_id"] for row in catalogue.entries()
        }
        assert len(vertical.CATALOGUE) == engine_ext.registered_check_count()

    def test_every_declared_check_exists_in_the_code(self):
        """The other direction: no entry for a check nobody wrote.

        Read from the source rather than by running the checks, because an id
        that appears in no fixture would otherwise look fine until a customer
        filtered on it.
        """
        source = (
            Path(vertical.__file__).read_text(encoding="utf-8")
        )
        for check_id in vertical.CATALOGUE:
            assert f'"{check_id}"' in source, check_id

    def test_the_failure_id_is_catalogued_too(self):
        """`engine_ext` turns a crashing check into a finding, so it is an id
        a customer can see - and it is about us, not their page."""
        entry = catalogue.describe("engine-ext-check-failed")
        assert entry is not None
        assert entry["source"] == "ours_to_fix"
        assert "bug on" in entry["description"]

    def test_every_entry_is_usable(self):
        for row in catalogue.entries():
            assert row["class"] in catalogue.CLASSES, row
            assert row["description"].strip()
            assert row["source"]

    def test_an_unknown_id_is_none_not_a_placeholder(self):
        assert catalogue.describe("no-such-check") is None
        assert not catalogue.known("no-such-check")


class TestNothingHereClaims:
    """The framing rule, made structural.

    `tests/test_vertical_checks.py` already holds the compliance checks'
    messages to this. The catalogue is a second surface saying the same things
    in different words, which is exactly where a careless sentence would get
    in.
    """

    def test_nothing_here_claims(self):
        texts = []
        for row in catalogue.entries():
            texts.append(row["description"])
            if row.get("note"):
                texts.append(row["note"])
        blob = " ".join(texts).lower()
        for phrase in catalogue.FORBIDDEN_CLAIMS:
            assert phrase not in blob, phrase

    def test_the_flag_only_set_is_the_compliance_checks(self):
        assert vertical.FLAG_ONLY == {
            "fin-promissory-return-language",
            "fin-advice-without-disclaimer",
            "fin-advisory-registration-not-stated",
            "fin-mutual-fund-risk-statement-missing",
        }

    def test_each_flag_only_check_says_it_is_not_a_verdict(self):
        flagged = [r for r in catalogue.entries() if r["flag_only"]]
        assert len(flagged) == len(vertical.FLAG_ONLY)
        for row in flagged:
            assert "does not decide" in row["note"]
            # "attention" rather than "review": somebody should look at these
            # soon, even though we are not saying what the answer is.
            assert row["class"] == "attention"

    def test_a_flag_only_check_never_says_the_page_is_wrong(self):
        """Each description describes the page, not the law."""
        for row in catalogue.entries():
            if not row["flag_only"]:
                continue
            lowered = row["description"].lower()
            assert "must not" not in lowered
            assert "is required to" not in lowered


class TestTheRoute:
    def test_it_lists_everything(self, client, owner):
        body = client.get("/checks", headers=_auth(owner["token"])).json()
        assert body["counts"]["total"] == len(body["checks"])
        assert body["counts"]["engine"] == len(CHECKS)
        assert body["engine_commit"]

    def test_it_filters_by_source(self, client, owner):
        body = client.get(
            "/checks?source=engine_ext", headers=_auth(owner["token"])
        ).json()
        assert {r["source"] for r in body["checks"]} == {"engine_ext"}
        assert len(body["checks"]) == len(vertical.CATALOGUE)

    def test_it_filters_to_the_flags(self, client, owner):
        body = client.get(
            "/checks?flag_only=true", headers=_auth(owner["token"])
        ).json()
        assert len(body["checks"]) == len(vertical.FLAG_ONLY)

    def test_it_needs_a_credential(self, client):
        assert client.get("/checks").status_code == 401

    def test_an_api_key_may_read_it(self, client, owner):
        made = client.post(
            "/auth/api-keys", json={"label": "ci"}, headers=_auth(owner["token"])
        ).json()
        assert client.get(
            "/checks", headers=_auth(made["token"])
        ).status_code == 200

    def test_the_list_is_stable(self, client, owner):
        """Sorted by id, so a diff between releases is readable."""
        body = client.get("/checks", headers=_auth(owner["token"])).json()
        ids = [r["check_id"] for r in body["checks"]]
        assert ids == sorted(ids)
