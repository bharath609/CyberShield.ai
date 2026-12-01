"""Timezone helpers.

SQLite does not preserve timezone information, so every timestamp is stored as
a *naive UTC* datetime and converted back to an aware UTC datetime at the API
boundary.  These two helpers are the only places that conversion happens.
"""

from __future__ import annotations

from datetime import datetime, timezone


def utcnow() -> datetime:
    """Return the current time as an aware UTC datetime."""
    return datetime.now(timezone.utc)


def to_naive_utc(value: datetime) -> datetime:
    """Convert any datetime to naive UTC for storage.

    Naive input is assumed to already be UTC (documented behaviour).
    """
    if value.tzinfo is None:
        return value.replace(microsecond=0)
    return value.astimezone(timezone.utc).replace(tzinfo=None, microsecond=0)


def to_aware_utc(value: datetime) -> datetime:
    """Attach UTC to a naive database value, or convert an aware value."""
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def floor_to_bucket(value: datetime, bucket_minutes: int) -> datetime:
    """Floor a naive/aware datetime to a fixed-size UTC bucket.

    Used for deterministic finding and incident identifiers so that re-running
    detection over the same events never creates duplicates.
    """
    if bucket_minutes <= 0:
        return value
    bucket_seconds = bucket_minutes * 60
    epoch = value.replace(tzinfo=timezone.utc) if value.tzinfo is None else value
    floored = int(epoch.timestamp()) // bucket_seconds * bucket_seconds
    result = datetime.fromtimestamp(floored, tz=timezone.utc)
    return result.replace(tzinfo=None) if value.tzinfo is None else result
