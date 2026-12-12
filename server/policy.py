from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime


@dataclass
class TransitState:
    alarm_on: bool = False
    accumulated_violation_s: float = 0.0
    recovery_streak: int = 0
    last_observed_iso: str | None = None
    last_value: float | None = None
    last_was_hot: bool = False


def advance_policy(
    state: TransitState,
    value: float,
    observed_dt: datetime,
    threshold_c: float = 8.0,
    hysteresis_c: float = 7.0,
    target_duration_s: float = 300.0,
    max_sample_gap_s: float = 30.0,
    recovery_samples: int = 2,
) -> tuple[TransitState, str | None]:
    acc_s = state.accumulated_violation_s
    rec_streak = state.recovery_streak
    alarm_on = state.alarm_on
    action: str | None = None

    dt_s = 0.0
    if state.last_observed_iso is not None:
        prev_dt = datetime.fromisoformat(state.last_observed_iso.replace("Z", "+00:00"))
        raw_dt = (observed_dt - prev_dt).total_seconds()
        if raw_dt > 0:
            dt_s = min(raw_dt, max_sample_gap_s)

    is_hot = value > threshold_c
    if is_hot:
        rec_streak = 0
        if state.last_was_hot and dt_s > 0:
            acc_s = round(acc_s + dt_s, 3)
        if not alarm_on and acc_s >= target_duration_s:
            alarm_on = True
            action = "alarm_on"
    else:
        if alarm_on:
            if value < hysteresis_c:
                rec_streak += 1
                if rec_streak >= recovery_samples:
                    alarm_on = False
                    acc_s = 0.0
                    rec_streak = 0
                    action = "alarm_off"
            else:
                rec_streak = 0

    new_state = TransitState(
        alarm_on=alarm_on,
        accumulated_violation_s=acc_s,
        recovery_streak=rec_streak,
        last_observed_iso=observed_dt.strftime("%Y-%m-%dT%H:%M:%SZ"),
        last_value=value,
        last_was_hot=is_hot,
    )
    return new_state, action
