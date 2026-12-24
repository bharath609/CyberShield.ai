"""Email, Slack, Microsoft Teams and generic webhook alerting.

Every delivery is logged in ``notification_deliveries``. Failures are recorded
and returned but never crash incident ingestion or triage requests.
"""

from __future__ import annotations

import smtplib
from email.message import EmailMessage
from typing import Any

import httpx
from sqlalchemy.orm import Session

from app.core.config import Settings, get_settings
from app.core.time import utcnow
from app.models.notification import NotificationChannel, NotificationDelivery

CHANNEL_TYPES = ("email", "slack", "teams", "webhook")
SEVERITY_RANK = {"low": 1, "medium": 2, "high": 3}

SECRET_CONFIG_KEYS = {
    "password",
    "secret",
    "token",
    "api_key",
    "webhook_secret",
    "client_secret",
    "access_token",
    "refresh_token",
    "secret_access_key",
    "session_token",
}


def mask_config(config: dict[str, Any] | None) -> dict[str, Any]:
    """Return config with secret values replaced so they never leave the server."""
    masked: dict[str, Any] = {}
    for key, value in (config or {}).items():
        if key.lower() in SECRET_CONFIG_KEYS or "secret" in key.lower() or "token" in key.lower() or "password" in key.lower():
            masked[key] = "••••••••" if value else ""
        elif isinstance(value, dict):
            masked[key] = mask_config(value)
        else:
            masked[key] = value
    return masked


def merge_masked_config(new_config: dict[str, Any], existing: dict[str, Any] | None) -> dict[str, Any]:
    """Preserve existing secrets when the UI submits the mask placeholder."""
    existing = existing or {}
    merged: dict[str, Any] = {}
    for key, value in new_config.items():
        if isinstance(value, str) and value == "••••••••":
            merged[key] = existing.get(key, "")
        else:
            merged[key] = value
    return merged


def _addresses(value: Any) -> list[str]:
    if isinstance(value, list):
        return [str(item).strip() for item in value if str(item).strip()]
    if isinstance(value, str):
        return [item.strip() for item in value.split(",") if item.strip()]
    return []


def _send_email(config: dict[str, Any], subject: str, body: str) -> str:
    host = str(config.get("host") or "").strip()
    recipients = _addresses(config.get("to_addresses") or config.get("to"))
    if not host or not recipients:
        raise ValueError("email channel requires 'host' and 'to_addresses'")
    port = int(config.get("port") or 25)
    sender = str(config.get("from_address") or config.get("from") or "cybershield@localhost")

    message = EmailMessage()
    message["Subject"] = subject
    message["From"] = sender
    message["To"] = ", ".join(recipients)
    message.set_content(body)

    with smtplib.SMTP(host, port, timeout=15) as server:
        if config.get("use_tls", True):
            try:
                server.starttls()
            except smtplib.SMTPNotSupportedError:
                pass
        username = str(config.get("username") or "").strip()
        password = str(config.get("password") or "")
        if username:
            server.login(username, password)
        server.send_message(message)
    return f"email sent to {len(recipients)} recipient(s)"


def _post_json(url: str, payload: dict[str, Any], timeout: float) -> str:
    if not url:
        raise ValueError("webhook_url is required")
    response = httpx.post(url, json=payload, timeout=timeout)
    response.raise_for_status()
    return f"HTTP {response.status_code}"


def _send_slack(config: dict[str, Any], subject: str, body: str, timeout: float) -> str:
    return _post_json(
        str(config.get("webhook_url") or ""),
        {"text": f"*{subject}*\n{body}"},
        timeout,
    )


def _send_teams(config: dict[str, Any], subject: str, body: str, timeout: float) -> str:
    return _post_json(
        str(config.get("webhook_url") or ""),
        {
            "@type": "MessageCard",
            "@context": "https://schema.org/extensions",
            "summary": subject,
            "themeColor": "B03A48",
            "title": subject,
            "text": body.replace("\n", "\n\n"),
        },
        timeout,
    )


def _send_webhook(
    config: dict[str, Any],
    subject: str,
    body: str,
    timeout: float,
    incident: dict[str, Any] | None = None,
) -> str:
    payload: dict[str, Any] = {"subject": subject, "body": body, "text": f"{subject}\n{body}"}
    if incident:
        payload["incident"] = incident
    return _post_json(str(config.get("url") or config.get("webhook_url") or ""), payload, timeout)


def send_notification(
    db: Session,
    channel: NotificationChannel,
    subject: str,
    body: str,
    *,
    incident: dict[str, Any] | None = None,
    incident_id: str | None = None,
    settings: Settings | None = None,
) -> NotificationDelivery:
    """Attempt one delivery and persist the result. Never raises."""
    settings = settings or get_settings()
    delivery = NotificationDelivery(
        tenant_id=channel.tenant_id,
        channel_id=channel.id,
        channel_name=channel.name,
        channel_type=channel.channel_type,
        incident_id=incident_id,
        subject=subject[:300],
        status="pending",
    )
    try:
        config = channel.config or {}
        if channel.channel_type == "email":
            detail = _send_email(config, subject, body)
        elif channel.channel_type == "slack":
            detail = _send_slack(config, subject, body, settings.connector_http_timeout_seconds)
        elif channel.channel_type == "teams":
            detail = _send_teams(config, subject, body, settings.connector_http_timeout_seconds)
        elif channel.channel_type == "webhook":
            detail = _send_webhook(
                config,
                subject,
                body,
                settings.connector_http_timeout_seconds,
                incident,
            )
        else:
            raise ValueError(f"unsupported channel type '{channel.channel_type}'")
        delivery.status = "delivered"
        delivery.detail = detail[:500]
    except Exception as exc:  # noqa: BLE001 - alerting must never break ingestion
        delivery.status = "failed"
        delivery.detail = str(exc)[:500]
    delivery.created_at = utcnow()
    db.add(delivery)
    try:
        db.commit()
    except Exception:  # noqa: BLE001
        db.rollback()
    return delivery


def incident_alert_text(incident: Any, settings: Settings | None = None) -> tuple[str, str]:
    settings = settings or get_settings()
    rules = ", ".join(incident.rule_ids or []) or "none"
    subject = f"[CyberShield AI] {str(incident.severity).upper()} incident: {incident.title}"
    lines = [
        f"Incident: {incident.incident_id}",
        f"Severity: {str(incident.severity).upper()}",
        f"Account: {incident.account or 'unknown'}",
        f"Source IP: {incident.source_ip or 'unknown'}",
        f"Rules: {rules}",
        f"Findings: {incident.finding_count}",
        f"Risk score: {float(incident.risk_score or 0):.0f}/100",
    ]
    if settings.public_base_url:
        lines.append(f"Open: {settings.public_base_url.rstrip('/')}/incidents/{incident.incident_id}")
    lines.append("")
    lines.append("Review the incident in the console. Response actions require approval.")
    return subject[:300], "\n".join(lines)


def channel_matches_severity(channel: NotificationChannel, severity: str) -> bool:
    channel_rank = SEVERITY_RANK.get(channel.min_severity or "high", 3)
    incident_rank = SEVERITY_RANK.get(str(severity), 1)
    return incident_rank >= channel_rank


def dispatch_incident(
    db: Session,
    tenant_id: str,
    incident: Any,
    *,
    settings: Settings | None = None,
    channel_id: int | None = None,
) -> list[NotificationDelivery]:
    """Send an incident alert to matching enabled channels for one tenant."""
    settings = settings or get_settings()
    if not settings.notifications_enabled:
        return []
    if SEVERITY_RANK.get(str(incident.severity), 1) < SEVERITY_RANK.get(
        settings.notification_min_severity, 3
    ):
        return []

    from sqlalchemy import select

    stmt = select(NotificationChannel).where(
        NotificationChannel.tenant_id == tenant_id,
        NotificationChannel.enabled.is_(True),
    )
    if channel_id is not None:
        stmt = stmt.where(NotificationChannel.id == channel_id)
    channels = list(db.execute(stmt).scalars().all())

    subject, body = incident_alert_text(incident, settings)
    incident_payload = {
        "incident_id": incident.incident_id,
        "title": incident.title,
        "severity": incident.severity,
        "status": incident.status,
        "account": incident.account,
        "source_ip": incident.source_ip,
        "rule_ids": list(incident.rule_ids or []),
        "finding_count": incident.finding_count,
        "risk_score": incident.risk_score,
    }
    deliveries: list[NotificationDelivery] = []
    for channel in channels:
        if channel_id is None and not channel_matches_severity(channel, incident.severity):
            continue
        deliveries.append(
            send_notification(
                db,
                channel,
                subject,
                body,
                incident=incident_payload,
                incident_id=incident.incident_id,
                settings=settings,
            )
        )
    return deliveries


def test_channel(
    db: Session,
    channel: NotificationChannel,
    actor: str,
    settings: Settings | None = None,
) -> NotificationDelivery:
    settings = settings or get_settings()
    subject = f"[CyberShield AI] Test alert from '{channel.name}'"
    body = (
        f"This is a test notification triggered by {actor}.\n"
        "If you received it, the channel is configured correctly."
    )
    return send_notification(db, channel, subject, body, settings=settings)
