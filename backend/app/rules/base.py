"""Shared rule-engine primitives.

The rule engine is deliberately deterministic: the same events and the same
configuration always produce the same findings.  Nothing here calls an LLM.
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any, Callable, Iterable, Sequence

from app.core.config import Settings
from app.core.time import floor_to_bucket
from app.services.normalization import utc_label

SEVERITY_ORDER = {"low": 1, "medium": 2, "high": 3}
SEVERITY_BASE_SCORE = {"low": 15.0, "medium": 35.0, "high": 60.0}
MAX_EVIDENCE_IDS = 200

RULE_TITLES: dict[str, str] = {
    "AUTH-001": "Repeated failed logins for one account",
    "AUTH-002": "Login attempts across multiple accounts",
    "AUTH-003": "Successful login after a failed-login burst",
    "ACCESS-001": "Privilege change outside maintenance window",
    "ACCESS-002": "Sensitive resource access outside allowlist",
}

RULE_EVENT_TYPES: dict[str, tuple[str, ...]] = {
    "AUTH-001": ("login_failed",),
    "AUTH-002": ("login_failed",),
    "AUTH-003": ("login_failed", "login_success"),
    "ACCESS-001": ("privilege_change",),
    "ACCESS-002": ("file_access",),
}

RULE_INVESTIGATION_CHECKS: dict[str, list[str]] = {
    "AUTH-001": [
        "Confirm whether the account owner was travelling or using a new device.",
        "Check whether the source IP is a shared NAT, VPN or scanner.",
        "Review subsequent successful logins from the same source.",
    ],
    "AUTH-002": [
        "Confirm whether the source is an authorised vulnerability scanner or test runner.",
        "Check whether any of the targeted accounts authenticated successfully.",
        "Review other activity from the same source IP in the surrounding hour.",
    ],
    "AUTH-003": [
        "Verify the successful login with the account owner out of band.",
        "Check what the session did after authenticating (resources, privilege changes).",
        "Confirm whether the source IP is expected for this account.",
    ],
    "ACCESS-001": [
        "Confirm whether a change ticket covers this privilege change.",
        "Verify who approved the change and when.",
        "Review the account's activity immediately after the change.",
    ],
    "ACCESS-002": [
        "Confirm the account is entitled to the resource.",
        "Check whether the access was part of an approved task.",
        "Review other sensitive resources accessed by the same account.",
    ],
}


@dataclass(frozen=True)
class RulesConfig:
    """Thresholds and allowlists used by the deterministic rules."""

    auth_001_threshold: int = 10
    auth_001_window_minutes: int = 5
    auth_002_account_threshold: int = 5
    auth_002_window_minutes: int = 5
    auth_003_failure_threshold: int = 5
    auth_003_window_minutes: int = 5
    auth_003_lookahead_minutes: int = 10
    maintenance_start_hour: int = 2
    maintenance_end_hour: int = 4
    sensitive_resources: tuple[str, ...] = ()
    resource_allowlist: dict[str, tuple[str, ...]] = None  # type: ignore[assignment]
    correlation_window_minutes: int = 60

    def __post_init__(self) -> None:
        if self.resource_allowlist is None:
            object.__setattr__(self, "resource_allowlist", {})

    @classmethod
    def from_settings(cls, settings: Settings) -> "RulesConfig":
        return cls(
            auth_001_threshold=settings.auth_001_threshold,
            auth_001_window_minutes=settings.auth_001_window_minutes,
            auth_002_account_threshold=settings.auth_002_account_threshold,
            auth_002_window_minutes=settings.auth_002_window_minutes,
            auth_003_failure_threshold=settings.auth_003_failure_threshold,
            auth_003_window_minutes=settings.auth_003_window_minutes,
            auth_003_lookahead_minutes=settings.auth_003_lookahead_minutes,
            maintenance_start_hour=settings.maintenance_start_hour,
            maintenance_end_hour=settings.maintenance_end_hour,
            sensitive_resources=tuple(settings.sensitive_resource_list),
            resource_allowlist={
                resource: tuple(accounts)
                for resource, accounts in settings.resource_allowlist.items()
            },
            correlation_window_minutes=settings.correlation_window_minutes,
        )


@dataclass(frozen=True)
class RuleFinding:
    """One rule hit with complete, human-readable evidence."""

    rule_id: str
    rule_name: str
    severity: str
    explanation: str
    observed_count: int
    window_start: datetime
    window_end: datetime
    account: str | None
    source_ip: str | None
    evidence_event_ids: list[str]
    risk_score: float


def risk_score_for(severity: str, observed_count: int) -> float:
    """Transparent risk score.

    ``base(severity) + min(2 * observed_count, 30)`` capped at 100.  It is an
    ordering aid for analysts, not a probability of compromise.
    """
    base = SEVERITY_BASE_SCORE.get(severity, 0.0)
    return round(min(100.0, base + min(observed_count * 2.0, 30.0)), 1)


def make_finding(
    *,
    rule_id: str,
    severity: str,
    explanation: str,
    observed_count: int,
    window_start: datetime,
    window_end: datetime,
    account: str | None,
    source_ip: str | None,
    evidence_event_ids: Sequence[str],
) -> RuleFinding:
    evidence = list(dict.fromkeys(evidence_event_ids))[:MAX_EVIDENCE_IDS]
    return RuleFinding(
        rule_id=rule_id,
        rule_name=RULE_TITLES[rule_id],
        severity=severity,
        explanation=explanation,
        observed_count=observed_count,
        window_start=window_start,
        window_end=window_end,
        account=account,
        source_ip=source_ip,
        evidence_event_ids=evidence,
        risk_score=risk_score_for(severity, observed_count),
    )


def sorted_events(events: Iterable[Any]) -> list[Any]:
    return sorted(events, key=lambda event: (event.timestamp, event.event_id))


def group_by(events: Iterable[Any], key: Callable[[Any], Any]) -> dict[Any, list[Any]]:
    groups: dict[Any, list[Any]] = defaultdict(list)
    for event in events:
        groups[key(event)].append(event)
    return dict(groups)


def find_bursts(
    events: Sequence[Any],
    threshold: int,
    window: timedelta,
) -> list[list[Any]]:
    """Return non-overlapping bursts of at least ``threshold`` events.

    A burst is ``[anchor, anchor + window)``: an event exactly at the window
    boundary is excluded.  After a burst is accepted, scanning continues after
    its last event so the same cluster is never reported twice.
    """
    bursts: list[list[Any]] = []
    if threshold <= 0 or len(events) < threshold:
        return bursts

    index = 0
    total = len(events)
    while index < total:
        boundary = events[index].timestamp + window
        end = index
        while end < total and events[end].timestamp < boundary:
            end += 1
        if end - index >= threshold:
            bursts.append(list(events[index:end]))
            index = end
        else:
            index += 1
    return bursts


def find_multi_value_bursts(
    events: Sequence[Any],
    threshold: int,
    window: timedelta,
    value: Callable[[Any], str],
) -> list[list[Any]]:
    """Like :func:`find_bursts` but counts distinct values (e.g. accounts)."""
    bursts: list[list[Any]] = []
    if threshold <= 0 or len(events) < threshold:
        return bursts

    index = 0
    total = len(events)
    while index < total:
        boundary = events[index].timestamp + window
        end = index
        values: set[str] = set()
        while end < total and events[end].timestamp < boundary:
            values.add(value(events[end]))
            end += 1
        if len(values) >= threshold:
            bursts.append(list(events[index:end]))
            index = end
        else:
            index += 1
    return bursts


def bucket_key(value: datetime, window_minutes: int) -> str:
    """Deterministic time-bucket label used inside finding keys."""
    return floor_to_bucket(value, window_minutes).isoformat()


def span_label(events: Sequence[Any]) -> str:
    first, last = events[0].timestamp, events[-1].timestamp
    seconds = int((last - first).total_seconds())
    return f"{utc_label(first)} to {utc_label(last)} ({seconds}s span)"
