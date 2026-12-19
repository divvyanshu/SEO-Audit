# One image, two processes. The web app and the worker run the same code and
# differ only in their command, so there is no second build to keep in step
# and no chance of the worker running last week's checks.
FROM python:3.11-slim AS base

# Fail fast and log straight through. A buffered log on a crash shows nothing,
# which is the one moment the log is needed.
ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PYTHONPATH=/srv

# Why PYTHONPATH is set explicitly.
#
# `pip install .` installs the `app` package into site-packages, and the COPY
# below puts a second copy in /srv. Which one wins decides whether the app
# works at all: `app/engine_loader.py` finds the vendored engine at
# `Path(__file__).parent.parent / "engine"`, so an `app` imported from
# site-packages looks for an `engine/` that was never installed there -
# `engine/` is deliberately not a package - and raises at import.
#
# All three entry points happen to put /srv first today: `python -m` prepends
# the working directory, and uvicorn inserts its `--app-dir`, which defaults
# to "". That is an accident of a default, not a guarantee, and the failure it
# would produce ("vendored engine directory not found") names the symptom
# rather than the cause. So /srv is stated rather than inferred.

WORKDIR /srv

# Build tools for psycopg, removed in the same layer so they are not shipped.
# libpq is kept: psycopg needs it at run time, not only to build.
RUN apt-get update \
 && apt-get install -y --no-install-recommends build-essential libpq-dev \
 && rm -rf /var/lib/apt/lists/*

# Dependencies first, so editing application code does not reinstall them.
COPY pyproject.toml ./
RUN pip install --no-cache-dir .

# Then the code. `engine/` is vendored and `engine_ext/` is ours; both are
# imported at run time, so both ship.
COPY app ./app
COPY engine ./engine
COPY engine_ext ./engine_ext
COPY migrations ./migrations
COPY alembic.ini ./

RUN apt-get purge -y --auto-remove build-essential \
 && rm -rf /var/lib/apt/lists/*

# Not root. Nothing here writes to disk - findings go to Postgres and reports
# are generated per request - so the filesystem can stay the image's own.
RUN useradd --create-home --uid 10001 seoagent
USER seoagent

# Documentation only; Render supplies the real port in $PORT.
EXPOSE 8000

# Refuses to start when a development escape hatch is on in production, or
# when something it cannot work without is missing. Runs before uvicorn binds
# a socket, so a misconfigured container never receives a request.
#
# Deliberately not the migration step: see render.yaml. One process runs
# migrations and it is not this one.
CMD ["sh", "-c", "python -m app.boot && exec uvicorn app.main:app --host 0.0.0.0 --port ${PORT:-8000}"]
