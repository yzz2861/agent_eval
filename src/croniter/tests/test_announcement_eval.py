"""Tests for the reusable weekly announcement evaluation layer."""

from __future__ import annotations

import json
import random
from datetime import datetime, timedelta
from zoneinfo import ZoneInfo

import pytest

import croniter
from croniter import CroniterBadCronError
from croniter.announcement_eval import (
    REASON_PRIORITY_SUPERSEDED,
    REASON_SAME_PRIORITY_EARLIER,
    REASON_WEEKEND_EXCLUDED,
    Announcement,
    NotificationPlan,
    ScheduleGroup,
    WeekendPolicy,
    evaluate_groups,
    evaluate_schedule,
    evaluate_schedule_windows,
    expand_group,
    expand_windows,
    merge_by_cycle,
    week_cycle_for,
)

SH = ZoneInfo("Asia/Shanghai")

# 2026-12-07 is a Monday (verified against croniter expansion).
MON = datetime(2026, 12, 7, 0, 0, tzinfo=SH)
TUE = datetime(2026, 12, 8, 0, 0, tzinfo=SH)
WED = datetime(2026, 12, 9, 0, 0, tzinfo=SH)
THU = datetime(2026, 12, 10, 0, 0, tzinfo=SH)
FRI = datetime(2026, 12, 11, 0, 0, tzinfo=SH)
SAT = datetime(2026, 12, 12, 0, 0, tzinfo=SH)
SUN = datetime(2026, 12, 13, 0, 0, tzinfo=SH)
MON2 = datetime(2026, 12, 14, 0, 0, tzinfo=SH)
TWO_WEEKS_END = datetime(2026, 12, 21, 0, 0, tzinfo=SH)
ONE_WEEK_END = MON2


def at(day: datetime, hour: int, minute: int = 0) -> datetime:
    return day.replace(hour=hour, minute=minute)


def demo_plans() -> list[NotificationPlan]:
    """A representative roster with mixed priorities and weekend firings."""
    return [
        NotificationPlan(
            plan_id="mon-midnight", name="monday midnight digest", cron="0 0 * * 1", priority=4
        ),
        NotificationPlan(
            plan_id="mon-kickoff", name="monday kickoff", cron="0 9 * * 1", priority=1
        ),
        NotificationPlan(
            plan_id="weekday-nine", name="weekday nine", cron="0 9 * * 1-5", priority=3
        ),
        NotificationPlan(plan_id="fri-wrap", name="friday wrap", cron="0 18 * * 5", priority=2),
        NotificationPlan(
            plan_id="sat-standby", name="saturday standby", cron="0 10 * * 6", priority=2
        ),
        NotificationPlan(
            plan_id="sun-night", name="sunday night reminder", cron="0 20 * * 0", priority=1
        ),
    ]


def test_package_exports_public_layer():
    assert croniter.evaluate_schedule is evaluate_schedule
    assert croniter.NotificationPlan is NotificationPlan
    assert croniter.WeekendPolicy is WeekendPolicy


def test_local_week_cycle_uses_local_calendar():
    cycle = week_cycle_for(at(SUN, 23, 30))
    assert cycle.cycle_id == "week-2026-12-07"
    assert cycle.start == MON
    assert cycle.end == ONE_WEEK_END

    next_cycle = week_cycle_for(at(MON2, 0, 30))
    assert next_cycle.cycle_id == "week-2026-12-14"
    assert next_cycle.start == MON2
    assert next_cycle.end == TWO_WEEKS_END


def test_week_start_can_be_sunday():
    cycle = week_cycle_for(at(SUN, 10), week_start_weekday=6)
    assert cycle.cycle_id == "week-2026-12-13"
    assert cycle.start == SUN
    assert cycle.end == SUN + timedelta(days=7)


def test_expansion_is_half_open_and_seam_safe():
    monday_midnight = NotificationPlan(plan_id="mon0", cron="0 0 * * 1", priority=1)

    first_week = expand_group([monday_midnight], MON, ONE_WEEK_END, timezone=SH)
    assert [candidate.at for candidate in first_week] == [MON]

    second_week = expand_group([monday_midnight], MON2, TWO_WEEKS_END, timezone=SH)
    assert [candidate.at for candidate in second_week] == [MON2]

    weekdays = NotificationPlan(plan_id="wd", cron="0 9 * * 1-5", priority=1)
    instances = expand_group([weekdays], MON, ONE_WEEK_END, timezone=SH)
    assert [candidate.at for candidate in instances] == [
        at(MON, 9),
        at(TUE, 9),
        at(WED, 9),
        at(THU, 9),
        at(FRI, 9),
    ]
    assert all(candidate.cycle_id == "week-2026-12-07" for candidate in instances)
    assert not any(candidate.on_weekend for candidate in instances)


def test_two_short_windows_concatenate_to_same_instance_batch():
    plans = demo_plans()
    window_a = (MON, MON2)
    window_b = (MON2, TWO_WEEKS_END)

    full = expand_group(plans, MON, TWO_WEEKS_END, timezone=SH)
    concatenated = expand_windows(plans, [window_a, window_b], timezone=SH)

    assert concatenated == full
    seam_matches = [candidate for candidate in concatenated if candidate.at == MON2]
    assert len(seam_matches) == 1
    assert seam_matches[0].plan_id == "mon-midnight"

    full_result = evaluate_schedule("roster", plans, MON, TWO_WEEKS_END, timezone=SH)
    window_result = evaluate_schedule_windows("roster", plans, [window_a, window_b], timezone=SH)
    assert window_result.signature() == full_result.signature()
    assert window_result.announcements == full_result.announcements


def test_two_intra_week_windows_also_stitch():
    plans = [
        NotificationPlan(plan_id="daily", cron="0 9 * * *", priority=1),
        NotificationPlan(plan_id="weekend", cron="0 10 * * 6,0", priority=2),
    ]
    seam = at(WED, 12, 0)
    full = expand_group(plans, MON, ONE_WEEK_END, timezone=SH)
    stitched = expand_windows(plans, [(MON, seam), (seam, ONE_WEEK_END)], timezone=SH)
    assert stitched == full


def test_one_announcement_per_local_week_with_priority_order():
    plans = [
        NotificationPlan(plan_id="mon", cron="0 9 * * 1", priority=1),
        NotificationPlan(plan_id="fri", cron="0 18 * * 5", priority=3),
        NotificationPlan(plan_id="sat", cron="0 10 * * 6", priority=2),
    ]
    result = evaluate_schedule("roster", plans, MON, TWO_WEEKS_END, timezone=SH)

    assert len(result.decisions) == 2
    assert len(result.announcements) == 2
    assert {item.cycle_id for item in result.announcements} == {
        "week-2026-12-07",
        "week-2026-12-14",
    }

    first_week = result.decisions[0]
    assert first_week.cycle.cycle_id == "week-2026-12-07"
    winner = first_week.announcement
    assert isinstance(winner, Announcement)
    assert winner.plan_id == "mon"
    assert winner.priority == 1
    assert winner.at == at(MON, 9)
    assert winner.candidate_count == 3

    skipped_by_plan = {record.plan_id: record for record in first_week.skipped}
    assert set(skipped_by_plan) == {"fri", "sat"}

    sat_skip = skipped_by_plan["sat"]
    assert sat_skip.reason == REASON_PRIORITY_SUPERSEDED
    assert sat_skip.winner_plan_id == "mon"
    assert sat_skip.winner_at == at(MON, 9)
    assert sat_skip.on_weekend is True
    assert "weekend" in sat_skip.message.lower()
    assert "sat" in sat_skip.message

    fri_skip = skipped_by_plan["fri"]
    assert fri_skip.reason == REASON_PRIORITY_SUPERSEDED
    assert fri_skip.winner_plan_id == "mon"

    for decision in result.decisions:
        assert len(decision.skipped) == len(decision.candidates) - 1
        assert decision.announcement is not None


def test_weekend_policy_explicitly_skips_weekend_candidates_with_reason():
    plans = [
        NotificationPlan(plan_id="weekend-only", cron="0 20 * * 6,0", priority=1),
        NotificationPlan(plan_id="monday", cron="0 9 * * 1", priority=2),
    ]
    result = evaluate_schedule(
        "roster",
        plans,
        MON,
        ONE_WEEK_END,
        timezone=SH,
        weekend_policy=WeekendPolicy.EXCLUDE_WEEKEND,
    )
    decision = result.decisions[0]
    assert decision.announcement is not None
    assert decision.announcement.plan_id == "monday"
    assert decision.announcement.at == at(MON, 9)

    weekend_records = [
        record for record in decision.skipped if record.reason == REASON_WEEKEND_EXCLUDED
    ]
    assert [(record.at.strftime("%a"), record.at.hour) for record in weekend_records] == [
        ("Sat", 20),
        ("Sun", 20),
    ]
    for record in weekend_records:
        assert record.on_weekend is True
        assert record.plan_id == "weekend-only"
        assert "weekend" in record.message.lower()
        assert record.message.strip()


def test_cycle_with_only_weekend_candidates_has_no_announcement():
    plans = [NotificationPlan(plan_id="weekend-only", cron="0 20 * * 6,0", priority=1)]
    result = evaluate_schedule(
        "roster",
        plans,
        MON,
        ONE_WEEK_END,
        timezone=SH,
        weekend_policy="exclude_weekend",
    )
    decision = result.decisions[0]
    assert decision.announcement is None
    assert result.announcements == ()
    assert len(decision.skipped) == 2
    assert all(record.reason == REASON_WEEKEND_EXCLUDED for record in decision.skipped)


def test_priority_still_dominates_when_winner_is_on_weekend():
    plans = [
        NotificationPlan(plan_id="sat-high", cron="0 10 * * 6", priority=1),
        NotificationPlan(plan_id="mon-low", cron="0 9 * * 1", priority=2),
    ]
    result = evaluate_schedule("roster", plans, MON, ONE_WEEK_END, timezone=SH)
    winner = result.announcements[0]
    assert winner.plan_id == "sat-high"
    assert winner.at == at(SAT, 10)
    loser = result.skipped[0]
    assert loser.plan_id == "mon-low"
    assert loser.reason == REASON_PRIORITY_SUPERSEDED


def test_shuffled_plan_order_preserves_result():
    plans = demo_plans()
    baseline = evaluate_schedule("roster", plans, MON, TWO_WEEKS_END, timezone=SH)

    rng = random.Random(20261206)
    shuffled = list(plans)
    rng.shuffle(shuffled)
    reversed_plans = list(reversed(plans))

    shuffled_result = evaluate_schedule("roster", shuffled, MON, TWO_WEEKS_END, timezone=SH)
    reversed_result = evaluate_schedule("roster", reversed_plans, MON, TWO_WEEKS_END, timezone=SH)

    assert shuffled_result.signature() == baseline.signature()
    assert reversed_result.signature() == baseline.signature()
    assert [item.plan_id for item in shuffled_result.announcements] == [
        item.plan_id for item in baseline.announcements
    ]

    candidates = list(baseline.candidates)
    rng.shuffle(candidates)
    assert merge_by_cycle(candidates) == merge_by_cycle(baseline.candidates)


def test_equal_priority_uses_deterministic_tie_break():
    same_time = [
        NotificationPlan(plan_id="plan-b", cron="0 9 * * 1", priority=1),
        NotificationPlan(plan_id="plan-a", cron="0 9 * * 1", priority=1),
    ]
    first_order = evaluate_schedule("roster", same_time, MON, ONE_WEEK_END, timezone=SH)
    second_order = evaluate_schedule(
        "roster", list(reversed(same_time)), MON, ONE_WEEK_END, timezone=SH
    )
    assert first_order.announcements[0].plan_id == "plan-a"
    assert second_order.announcements[0].plan_id == "plan-a"
    assert first_order.signature() == second_order.signature()

    different_times = [
        NotificationPlan(plan_id="late", cron="0 10 * * 1", priority=1),
        NotificationPlan(plan_id="early", cron="0 9 * * 1", priority=1),
    ]
    result = evaluate_schedule("roster", different_times, MON, ONE_WEEK_END, timezone=SH)
    assert result.announcements[0].plan_id == "early"
    assert result.announcements[0].at == at(MON, 9)
    assert result.skipped[0].reason == REASON_SAME_PRIORITY_EARLIER


def test_plan_timezone_is_normalized_to_group_local_week():
    plans = [
        NotificationPlan(
            plan_id="utc-monday-midnight",
            cron="0 0 * * 1",
            priority=1,
            timezone="UTC",
        )
    ]
    # UTC Monday 2026-12-14 00:00 == Shanghai 2026-12-14 08:00.
    result = evaluate_schedule("roster", plans, MON2, TWO_WEEKS_END, timezone=SH)
    assert len(result.candidates) == 1
    candidate = result.candidates[0]
    assert candidate.at == datetime(2026, 12, 14, 8, 0, tzinfo=SH)
    assert candidate.cycle_id == "week-2026-12-14"
    assert result.announcements[0].at == candidate.at


def test_result_dict_is_json_serializable_with_audit_fields():
    plans = [
        NotificationPlan(plan_id="mon", cron="0 9 * * 1", priority=1),
        NotificationPlan(plan_id="fri-low", cron="0 18 * * 5", priority=3),
        NotificationPlan(plan_id="sat", cron="0 10 * * 6", priority=2),
    ]
    result = evaluate_schedule(
        "roster",
        plans,
        MON,
        ONE_WEEK_END,
        timezone=SH,
        weekend_policy=WeekendPolicy.EXCLUDE_WEEKEND,
    )
    payload = result.to_dict()
    encoded = json.dumps(payload, ensure_ascii=False)
    assert "weekend_excluded" in encoded
    assert payload["group_id"] == "roster"
    assert payload["timezone"] == "Asia/Shanghai"
    assert payload["announcements"][0]["plan_id"] == "mon"
    reasons = {record["reason"] for record in payload["skipped"]}
    assert REASON_WEEKEND_EXCLUDED in reasons
    assert REASON_PRIORITY_SUPERSEDED in reasons
    skip_plans = {record["plan_id"]: record for record in payload["skipped"]}
    assert skip_plans["sat"]["reason"] == REASON_WEEKEND_EXCLUDED
    assert skip_plans["fri-low"]["reason"] == REASON_PRIORITY_SUPERSEDED


def test_invalid_plan_and_window_raise():
    with pytest.raises(TypeError):
        NotificationPlan(cron="0 9 * * 1", priority="high")

    bad_cron = [NotificationPlan(plan_id="bad", cron="not a cron", priority=1)]
    with pytest.raises(CroniterBadCronError):
        evaluate_schedule("roster", bad_cron, MON, ONE_WEEK_END, timezone=SH)

    good = [NotificationPlan(plan_id="ok", cron="0 9 * * 1", priority=1)]
    with pytest.raises(ValueError):
        expand_group(good, ONE_WEEK_END, MON, timezone=SH)


def test_evaluate_groups_each_roster_gets_one_announcement_per_week():
    groups = [
        ScheduleGroup(
            group_id="roster-a",
            plans=[NotificationPlan(plan_id="a-mon", cron="0 9 * * 1", priority=1)],
            timezone=SH,
        ),
        ScheduleGroup(
            group_id="roster-b",
            plans=[NotificationPlan(plan_id="b-fri", cron="0 18 * * 5", priority=1)],
            timezone=SH,
        ),
    ]
    results = evaluate_groups(groups, MON, TWO_WEEKS_END)
    assert [result.group_id for result in results] == ["roster-a", "roster-b"]
    for result in results:
        assert len(result.announcements) == 2
        assert all(len(decision.skipped) == 0 for decision in result.decisions)


def test_empty_plan_group_produces_empty_result():
    result = evaluate_schedule("empty", [], MON, ONE_WEEK_END, timezone=SH)
    assert result.candidates == ()
    assert result.decisions == ()
    assert result.announcements == ()
    assert result.skipped == ()
    assert result.signature()[0] == "empty"


def test_window_spec_requires_ordered_bounds():
    from croniter.announcement_eval import WindowSpec

    with pytest.raises(ValueError):
        WindowSpec(start=ONE_WEEK_END, end=MON)
