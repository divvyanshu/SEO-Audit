"""Database fixtures backed by a real, throwaway Postgres.

RLS is a Postgres feature, so proving tenant isolation needs Postgres — SQLite
cannot express the thing under test. `pgserver` ships server binaries as a
wheel, which gives every test run its own cluster with no Docker and no
machine-level install.

The cluster is session-scoped (starting one costs a couple of seconds); tables
are truncated between tests.
"""

from __future__ import annotations

import datetime as dt
import os
import shutil
import tempfile
import uuid
from pathlib import Path

import pytest
from sqlalchemy import text

from app import crypto
from app import db as db_module
from app.models import TENANT_TABLES


@pytest.fixture(scope="session", autouse=True)
def secret_keys():
    """Two keys for the whole test session, so rotation is the default state.

    `k2` is active (it comes first) and `k1` is retained for reads, which is
    the configuration a real deployment is in mid-rotation: anything sealed
    here is sealed under a key that is not the only one loaded.

    Session-scoped and set on `os.environ` directly rather than through
    monkeypatch, because the session-scoped database fixtures seed encrypted
    rows and would otherwise run before a function-scoped key fixture existed.
    A test needing a particular keyring sets the variable itself.
    """
    spec = f"k2:{crypto.generate_key()},k1:{crypto.generate_key()}"
    previous = os.environ.get(crypto.KEY_ENV)
    os.environ[crypto.KEY_ENV] = spec
    try:
        yield crypto.parse_keyring(spec)
    finally:
        if previous is None:
            os.environ.pop(crypto.KEY_ENV, None)
        else:
            os.environ[crypto.KEY_ENV] = previous


@pytest.fixture(scope="session")
def pg_url() -> str:
    try:
        import pgserver
    except ImportError:  # pragma: no cover
        pytest.skip("pgserver is not installed; install the dev extra")

    tmp = Path(tempfile.mkdtemp(prefix="seo-agent-pg-"))
    try:
        server = pgserver.get_server(tmp)
    except Exception as exc:  # pragma: no cover - platform without a usable build
        shutil.rmtree(tmp, ignore_errors=True)
        pytest.skip(f"embedded postgres would not start: {type(exc).__name__}: {exc}")

    url = server.get_uri()
    try:
        yield url
    finally:
        try:
            server.cleanup()
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


@pytest.fixture(scope="session")
def migrated_db(pg_url: str) -> str:
    """Apply Alembic migrations to the throwaway cluster.

    Running the real migrations rather than `create_all` is the point: the RLS
    policies live in the migration, so a migration that forgets one must fail
    these tests.
    """
    from alembic import command
    from alembic.config import Config

    os.environ["DATABASE_URL"] = pg_url
    db_module.reset_engine()

    root = Path(__file__).resolve().parent.parent
    config = Config(str(root / "alembic.ini"))
    config.set_main_option("script_location", str(root / "migrations"))
    command.upgrade(config, "head")

    db_module.init_engine()
    yield pg_url
    db_module.reset_engine()


@pytest.fixture
def clean_db(migrated_db: str):
    """Empty every table before each test, as superuser so RLS does not hide rows."""
    with db_module.admin_session() as session:
        session.execute(
            text("truncate " + ", ".join(TENANT_TABLES) + " restart identity cascade")
        )
    yield


@pytest.fixture
def two_orgs(clean_db):
    """Two orgs, each with one verified site. The fixture for isolation tests.

    Created through `admin_session` because provisioning an org is by
    definition not done on behalf of one.
    """
    from app.models import Org, Site, User

    made: dict[str, dict[str, uuid.UUID]] = {}
    with db_module.admin_session() as session:
        for label, name, origin in (
            ("a", "Org A", "https://a.example.in"),
            ("b", "Org B", "https://b.example.in"),
        ):
            org = Org(name=name, plan="starter")
            session.add(org)
            session.flush()
            user = User(org_id=org.id, email=f"owner@{label}.example.in")
            site = Site(
                org_id=org.id,
                origin=origin,
                verify_token=f"token-{label}",
                verified_at=dt.datetime.now(dt.timezone.utc),
                verify_method="dns_txt",
            )
            session.add_all([user, site])
            session.flush()
            made[label] = {"org_id": org.id, "site_id": site.id, "user_id": user.id}
    return made
