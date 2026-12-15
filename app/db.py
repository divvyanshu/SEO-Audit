"""Database access. The ONLY sanctioned way to open a session.

Two layers of tenant isolation, because application-level filtering alone fails
the first time someone forgets a WHERE clause (spec §4):

1. Postgres RLS, enforced by the database.
2. This module, which is the only place that opens a session and always sets
   the tenant before handing one out.

No route, task or repository function may construct its own Session. If you
find yourself wanting to, you want `tenant_session` with the right org.

Why ``SET LOCAL`` and not ``SET``: connections are pooled. A plain ``SET``
persists on the connection after the transaction ends, so the next request to
borrow that connection would inherit the previous tenant's org — a cross-tenant
leak caused by connection reuse. ``SET LOCAL`` is scoped to the transaction and
unwinds with it.
"""

from __future__ import annotations

import os
import uuid
from collections.abc import Iterator
from contextlib import contextmanager

from sqlalchemy import Engine, create_engine, text
from sqlalchemy.orm import Session, sessionmaker

# The role application code runs as. It is NOT the table owner: in Postgres the
# owner bypasses its own RLS policies unless FORCE ROW LEVEL SECURITY is set,
# and a superuser bypasses them always. Running as a plain member role is what
# makes the policies actually apply.
APP_ROLE = "app_rw"

_engine: Engine | None = None
_Session: sessionmaker[Session] | None = None


class TenancyError(RuntimeError):
    """Raised when a session is requested without a usable tenant."""


def database_url() -> str:
    url = os.environ.get("DATABASE_URL")
    if not url:
        raise TenancyError("DATABASE_URL is not set")
    # Accept the postgres:// form Render and others hand out.
    if url.startswith("postgres://"):
        url = url.replace("postgres://", "postgresql+psycopg://", 1)
    elif url.startswith("postgresql://"):
        url = url.replace("postgresql://", "postgresql+psycopg://", 1)
    return url


def init_engine(url: str | None = None, **kwargs) -> Engine:
    global _engine, _Session
    _engine = create_engine(url or database_url(), pool_pre_ping=True, **kwargs)
    _Session = sessionmaker(bind=_engine, expire_on_commit=False)
    return _engine


def get_engine() -> Engine:
    if _engine is None:
        init_engine()
    assert _engine is not None
    return _engine


def reset_engine() -> None:
    """For tests that swap databases between modules."""
    global _engine, _Session
    if _engine is not None:
        _engine.dispose()
    _engine = None
    _Session = None


@contextmanager
def tenant_session(org_id: uuid.UUID | str) -> Iterator[Session]:
    """A session scoped to one org, with RLS active for the whole transaction.

    Commits on clean exit, rolls back on exception.
    """
    if org_id is None or str(org_id).strip() == "":
        raise TenancyError("tenant_session requires an org_id")
    # Parsed so a malformed value fails here rather than inside a policy
    # comparison, where it would simply match nothing and look like empty data.
    org = str(uuid.UUID(str(org_id)))

    if _Session is None:
        init_engine()
    assert _Session is not None

    session = _Session()
    try:
        session.execute(text(f"SET LOCAL ROLE {APP_ROLE}"))
        # Bound as a parameter, not interpolated: org arrives from a request.
        session.execute(text("SELECT set_config('app.current_org', :org, true)"), {"org": org})
        yield session
        session.commit()
    except Exception:
        session.rollback()
        raise
    finally:
        session.close()


def current_org(session: Session) -> uuid.UUID:
    """The org a `tenant_session` is scoped to, read back from the session.

    For work with no caller behind it - the scheduler - which still has to say
    which org a row belongs to. Reading it back from the session rather than
    taking an argument means there is no way to write into another tenant from
    such a path: the value is the one RLS is already enforcing.

    An `admin_session` has no setting, so `app.current_org` comes back empty
    and this raises rather than guessing. That is the fail-closed-and-loud
    behaviour the tenancy rules ask for everywhere else.
    """
    raw = session.execute(
        text("SELECT current_setting('app.current_org', true)")
    ).scalar()
    if not raw:
        raise TenancyError(
            "this session is not scoped to an org, so there is no org for it "
            "to act in. Use tenant_session."
        )
    return uuid.UUID(raw)


@contextmanager
def admin_session() -> Iterator[Session]:
    """An unscoped session for migrations, provisioning orgs, and tests.

    RLS does not apply here, so nothing that serves a request may use it. It
    exists because creating an org is by definition not done on behalf of one.
    """
    if _Session is None:
        init_engine()
    assert _Session is not None
    session = _Session()
    try:
        yield session
        session.commit()
    except Exception:
        session.rollback()
        raise
    finally:
        session.close()
