"""Common response envelopes."""

from __future__ import annotations

from typing import Generic, TypeVar

from pydantic import BaseModel, Field

T = TypeVar("T")


class ErrorBody(BaseModel):
    code: str = Field(description="Machine-readable error code")
    message: str = Field(description="Safe, human-readable message")
    details: list[dict[str, object]] | None = Field(
        default=None, description="Optional field-level details (never stack traces)"
    )


class ErrorResponse(BaseModel):
    error: ErrorBody


class Page(BaseModel, Generic[T]):
    items: list[T]
    total: int = Field(ge=0)
    page: int = Field(ge=1)
    page_size: int = Field(ge=1)
    pages: int = Field(ge=0)


class RowError(BaseModel):
    row: int = Field(description="1-based row number in the uploaded file")
    field: str | None = None
    message: str


class IngestResult(BaseModel):
    accepted: int = 0
    rejected: int = 0
    duplicates: int = 0
    total_rows: int = 0
    errors: list[RowError] = Field(default_factory=list)


class DetectionSummary(BaseModel):
    events_analyzed: int = 0
    findings_created: int = 0
    findings_updated: int = 0
    findings_removed: int = 0
    incidents_created: int = 0
    incidents_updated: int = 0
    incidents_removed: int = 0
    rule_hits: dict[str, int] = Field(default_factory=dict)


class DemoLoadResponse(BaseModel):
    dataset: str
    ingestion: IngestResult
    detection: DetectionSummary
