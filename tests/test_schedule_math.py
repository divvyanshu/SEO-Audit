"""Cadence arithmetic, with the clock as an argument.

The cases that actually break schedulers are here: a slot that has already
passed today, a weekly run whose day is today but whose hour is gone, a run
missed entirely because the worker was down, and a failure backoff that must
cap rather than grow forever.
"""

from __future__ import annotations

import datetime as dt

import pytest

from app import scheduler
from app.models import Site

MONDAY = dt.datetime(2026, 12, 7, tzinfo=dt.timezone.utc)  # a Monday


def _site(**kwargs) -> Site:
    """A transient Site. No database needed for arithmetic."""
    defaults = dict(
        origin="https://altstock.in",
        verify_token="t",
        cadence="weekly",
        run_weekday=0,
        run_hour=3,
        consecutive_failures=0,
    )
    defaults.update(kwargs)
    return Site(**defaults)


class TestDaily:
    def test_before_the_hour_runs_today(self):
        site = _site(cadence="daily", run_hour=3)
        at = MONDAY.replace(hour=1)
        assert scheduler.next_run_after(site, now=at) == MONDAY.replace(hour=3)

    def test_after_the_hour_runs_tomorrow(self):
        """The slot just used must not be handed back, or the site is due at once."""
        site = _site(cadence="daily", run_hour=3)
        at = MONDAY.replace(hour=5)
        assert scheduler.next_run_after(site, now=at) == MONDAY.replace(
            hour=3
        ) + dt.timedelta(days=1)

    def test_exactly_on_the_hour_moves_on(self):
        site = _site(cadence="daily", run_hour=3)
        at = MONDAY.replace(hour=3)
        assert scheduler.next_run_after(site, now=at) > at

    def test_minutes_are_normalised_away(self):
        site = _site(cadence="daily", run_hour=3)
        at = MONDAY.replace(hour=1, minute=47, second=12, microsecond=9)
        nxt = scheduler.next_run_after(site, now=at)
        assert (nxt.minute, nxt.second, nxt.microsecond) == (0, 0, 0)


class TestWeekly:
    def test_the_same_weekday_later_today(self):
        site = _site(run_weekday=0, run_hour=6)
        at = MONDAY.replace(hour=2)
        assert scheduler.next_run_after(site, now=at) == MONDAY.replace(hour=6)

    def test_the_same_weekday_but_the_hour_has_passed(self):
        """The case that silently double-runs if you only compare weekdays."""
        site = _site(run_weekday=0, run_hour=3)
        at = MONDAY.replace(hour=9)
        assert scheduler.next_run_after(site, now=at) == MONDAY.replace(
            hour=3
        ) + dt.timedelta(days=7)

    def test_a_later_weekday_this_week(self):
        site = _site(run_weekday=4, run_hour=3)  # Friday
        nxt = scheduler.next_run_after(site, now=MONDAY.replace(hour=9))
        assert nxt.weekday() == 4
        assert (nxt - MONDAY).days == 4

    def test_an_earlier_weekday_wraps_to_next_week(self):
        site = _site(run_weekday=0, run_hour=3)  # Monday
        wednesday = MONDAY + dt.timedelta(days=2)
        nxt = scheduler.next_run_after(site, now=wednesday)
        assert nxt.weekday() == 0
        # Wednesday 00:00 to the following Monday 03:00 is five days and change.
        assert nxt == MONDAY + dt.timedelta(days=7, hours=3)

    @pytest.mark.parametrize("weekday", range(7))
    def test_every_weekday_lands_on_itself(self, weekday):
        site = _site(run_weekday=weekday, run_hour=3)
        nxt = scheduler.next_run_after(site, now=MONDAY.replace(hour=12))
        assert nxt.weekday() == weekday
        assert nxt > MONDAY.replace(hour=12)

    def test_out_of_range_values_are_clamped_not_crashed(self):
        """Bad data in a row must not stop the whole pass."""
        site = _site(run_weekday=99, run_hour=99)
        nxt = scheduler.next_run_after(site, now=MONDAY)
        assert nxt is not None and 0 <= nxt.hour <= 23


class TestOff:
    def test_off_is_never_due(self):
        site = _site(cadence="off")
        assert scheduler.next_run_after(site, now=MONDAY) is None

    def test_off_with_a_stale_timestamp_is_still_not_overdue(self):
        """Turning scheduling off must not leave a landmine in next_run_at."""
        site = _site(cadence="off", next_run_at=MONDAY - dt.timedelta(days=30))
        assert not scheduler.is_overdue(site, now=MONDAY)


class TestBackoff:
    def test_the_first_failure_waits_an_hour(self):
        site = _site(consecutive_failures=0)
        nxt = scheduler.next_run_after(site, now=MONDAY, after_failure=True)
        assert nxt == MONDAY + scheduler.BACKOFF[0]

    def test_it_grows_with_consecutive_failures(self):
        delays = []
        for failures in range(len(scheduler.BACKOFF)):
            site = _site(consecutive_failures=failures)
            nxt = scheduler.next_run_after(site, now=MONDAY, after_failure=True)
            delays.append(nxt - MONDAY)
        assert delays == sorted(delays)
        assert len(set(delays)) == len(delays)

    def test_it_caps_rather_than_growing_forever(self):
        """A site that is simply gone should settle at a daily check."""
        site = _site(consecutive_failures=500)
        nxt = scheduler.next_run_after(site, now=MONDAY, after_failure=True)
        assert nxt == MONDAY + scheduler.BACKOFF[-1]

    def test_backoff_ignores_the_configured_hour(self):
        """A retry is relative to the failure, not to the daily slot."""
        site = _site(cadence="daily", run_hour=3, consecutive_failures=1)
        at = MONDAY.replace(hour=14)
        assert scheduler.next_run_after(site, now=at, after_failure=True) > at

    def test_a_failure_on_an_off_site_is_still_nothing(self):
        site = _site(cadence="off", consecutive_failures=2)
        assert scheduler.next_run_after(site, now=MONDAY, after_failure=True) is None


class TestOverdue:
    def test_due_in_the_future_is_not_overdue(self):
        site = _site(next_run_at=MONDAY + dt.timedelta(hours=1))
        assert not scheduler.is_overdue(site, now=MONDAY)

    def test_due_in_the_past_is_overdue(self):
        site = _site(next_run_at=MONDAY - dt.timedelta(minutes=1))
        assert scheduler.is_overdue(site, now=MONDAY)

    def test_never_scheduled_is_not_overdue(self):
        assert not scheduler.is_overdue(_site(next_run_at=None), now=MONDAY)

    def test_a_naive_timestamp_is_read_as_utc(self):
        """Postgres can hand back naive datetimes; that must not throw."""
        site = _site(next_run_at=dt.datetime(2026, 12, 6, 3, 0))
        assert scheduler.is_overdue(site, now=MONDAY)

    def test_slightly_late_is_not_a_missed_run(self):
        site = _site(next_run_at=MONDAY - dt.timedelta(hours=2))
        assert scheduler.is_overdue(site, now=MONDAY)
        assert not scheduler.was_missed(site, now=MONDAY)

    def test_very_late_is_a_missed_run(self):
        site = _site(next_run_at=MONDAY - dt.timedelta(days=3))
        assert scheduler.was_missed(site, now=MONDAY)

    def test_a_missed_run_does_not_become_a_backlog(self):
        """Two weeks down owes one run, not two."""
        site = _site(run_weekday=0, run_hour=3, next_run_at=MONDAY - dt.timedelta(days=14))
        nxt = scheduler.next_run_after(site, now=MONDAY.replace(hour=9))
        assert nxt > MONDAY
        assert (nxt - MONDAY).days <= 7
