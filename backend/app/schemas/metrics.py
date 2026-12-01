"""Dashboard metric schemas."""

from __future__ import annotations

from datetime import datetime

from pydantic import BaseModel, Field, model_validator

from app.core.time import to_aware_utc


class BucketCount(BaseModel):
    label: str
    count: int


class TrendPoint(BaseModel):
    bucket_start: datetime
    events: int
    incidents: int

    @model_validator(mode="after")
    def _to_utc(self) -> "TrendPoint":
        self.bucket_start = to_aware_utc(self.bucket_start)
        return self


class MetricsSummary(BaseModel):
    range_start: datetime
    range_end: datetime
    bucket: str = Field(description="'hour' or 'day'")
    total_events: int
    events_in_range: int
    incidents_in_range: int
    open_incidents: int
    high_severity_incidents: int
    severity_distribution: list[BucketCount]
    status_distribution: list[BucketCount]
    event_type_distribution: list[BucketCount]
    top_source_ips: list[BucketCount]
    trend: list[TrendPoint]
    ai_configured: bool
    demo_loaded: bool
    last_ingested_at: datetime | None = None

    @model_validator(mode="after")
    def _to_utc(self) -> "MetricsSummary":
        self.range_start = to_aware_utc(self.range_start)
        self.range_end = to_aware_utc(self.range_end)
        if self.last_ingested_at is not None:
            self.last_ingested_at = to_aware_utc(self.last_ingested_at)
        return self
