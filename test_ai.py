#!/usr/bin/env python
"""Tests for the optional AI explainer (no network, no API key required).

Run from the repository root:

    python test_ai.py

The suite exercises provider presets, response parsing, and every failure path
with an in-process ``httpx.MockTransport``.  It never contacts a real provider.
"""

from __future__ import annotations

import asyncio
import json
import os
import sys
from datetime import datetime, timezone
from types import SimpleNamespace

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "backend"))

import httpx

from app.core.config import Settings
from app.services.ai import generate_explanation, parse_explanation


def make_settings(**overrides) -> Settings:
    values = {
        "ai_enabled": True,
        "ai_provider": "groq",
        "ai_api_key": "test-key",
        "ai_timeout_seconds": 5,
    }
    values.update(overrides)
    return Settings(_env_file=None, **values)


def make_incident() -> SimpleNamespace:
    return SimpleNamespace(
        incident_id="inc-test-1",
        title="Repeated failed logins followed by success",
        severity="high",
        status="new",
        account="alice",
        source_ip="192.0.2.50",
        rule_ids=["AUTH-001", "AUTH-003"],
        finding_count=2,
        risk_score=82.0,
        first_seen=datetime(2026, 11, 22, 23, 40, tzinfo=timezone.utc),
        last_seen=datetime(2026, 11, 22, 23, 55, tzinfo=timezone.utc),
    )


def make_findings() -> list[SimpleNamespace]:
    return [
        SimpleNamespace(
            rule_id="AUTH-001",
            rule_name="Password spraying",
            severity="high",
            observed_count=12,
            window_start=datetime(2026, 11, 22, 23, 40, tzinfo=timezone.utc),
            window_end=datetime(2026, 11, 22, 23, 45, tzinfo=timezone.utc),
            explanation="12 failed logins from one source in 5 minutes.",
            evidence_event_ids=["evt-1", "evt-2"],
        ),
        SimpleNamespace(
            rule_id="AUTH-003",
            rule_name="Failure then success",
            severity="high",
            observed_count=6,
            window_start=datetime(2026, 11, 22, 23, 40, tzinfo=timezone.utc),
            window_end=datetime(2026, 11, 22, 23, 55, tzinfo=timezone.utc),
            explanation="Failed logins were followed by a successful login.",
            evidence_event_ids=["evt-1", "evt-2", "evt-3"],
        ),
    ]


def make_evidence() -> list[SimpleNamespace]:
    return [
        SimpleNamespace(
            event_id="evt-1",
            timestamp=datetime(2026, 11, 22, 23, 40, tzinfo=timezone.utc),
            event_type="login_failed",
            username="alice",
            source_ip="192.0.2.50",
            hostname="ws-01",
            resource=None,
            status="failure",
        ),
        SimpleNamespace(
            event_id="evt-2",
            timestamp=datetime(2026, 11, 22, 23, 55, tzinfo=timezone.utc),
            event_type="login_success",
            username="alice",
            source_ip="192.0.2.50",
            hostname="ws-01",
            resource=None,
            status="success",
        ),
    ]


def valid_model_output() -> dict:
    return {
        "summary": "Alice's account had repeated failures from one address, then a success.",
        "evidence_used": ["evt-1", "evt-2"],
        "possible_explanations": [
            "The user forgot a recently changed password.",
            "An attacker guessed the password after spraying.",
        ],
        "uncertainty": "The source address alone does not prove who was typing.",
        "recommended_checks": [
            "Confirm with Alice whether she was logging in at that time.",
            "Review MFA and session logs for the successful login.",
        ],
    }


def response_with_content(content: str) -> httpx.Response:
    return httpx.Response(
        200,
        json={"choices": [{"message": {"role": "assistant", "content": content}}]},
    )


def run_generate(handler, settings: Settings | None = None):
    async def inner():
        transport = httpx.MockTransport(handler)
        async with httpx.AsyncClient(transport=transport) as client:
            return await generate_explanation(
                incident=make_incident(),
                findings=make_findings(),
                evidence_events=make_evidence(),
                settings=settings or make_settings(),
                client=client,
            )

    return asyncio.run(inner())


# ----------------------------------------------------------------------
# Configuration
# ----------------------------------------------------------------------


def test_groq_preset_resolves():
    settings = make_settings()
    assert settings.ai_is_configured is True
    assert settings.ai_provider_key == "groq"
    assert settings.resolved_ai_base_url == "https://api.groq.com/openai/v1"
    assert settings.resolved_ai_model == "openai/gpt-oss-120b"
    print("PASS: test_groq_preset_resolves")


def test_disabled_by_default():
    settings = Settings(_env_file=None)
    assert settings.ai_is_configured is False
    assert settings.ai_provider_key == "groq"
    print("PASS: test_disabled_by_default")


def test_remote_requires_key_but_ollama_does_not():
    assert make_settings(ai_api_key=None).ai_is_configured is False
    ollama = make_settings(ai_provider="ollama", ai_api_key=None)
    assert ollama.ai_is_configured is True
    assert ollama.resolved_ai_base_url == "http://localhost:11434/v1"
    print("PASS: test_remote_requires_key_but_ollama_does_not")


def test_provider_alias_and_override():
    alias = make_settings(ai_provider="openai_compatible")
    assert alias.ai_provider_key == "custom"
    assert alias.ai_is_configured is False, "custom preset needs a base URL"

    overridden = make_settings(
        ai_provider="cerebras",
        ai_base_url="https://example.test/v1/",
        ai_model="my-model",
    )
    assert overridden.resolved_ai_base_url == "https://example.test/v1"
    assert overridden.resolved_ai_model == "my-model"
    print("PASS: test_provider_alias_and_override")


# ----------------------------------------------------------------------
# Parsing
# ----------------------------------------------------------------------


def test_parse_plain_json():
    explanation = parse_explanation(json.dumps(valid_model_output()))
    assert explanation.summary.startswith("Alice")
    assert explanation.evidence_used == ["evt-1", "evt-2"]
    assert len(explanation.recommended_checks) == 2
    print("PASS: test_parse_plain_json")


def test_parse_fenced_json_and_filter_hallucinated_ids():
    text = "```json\n" + json.dumps(valid_model_output()) + "\n```"
    explanation = parse_explanation(
        text, allowed_event_ids={"evt-1", "evt-2"}
    )
    assert explanation.evidence_used == ["evt-1", "evt-2"]

    hallucinated = valid_model_output()
    hallucinated["evidence_used"] = ["evt-1", "evt-999"]
    filtered = parse_explanation(
        json.dumps(hallucinated), allowed_event_ids={"evt-1", "evt-2"}
    )
    assert filtered.evidence_used == ["evt-1"]
    print("PASS: test_parse_fenced_json_and_filter_hallucinated_ids")


def test_parse_rejects_invalid_shapes():
    for bad in ("not json", "{}", json.dumps({"summary": "only a summary"})):
        try:
            parse_explanation(bad)
        except Exception:
            continue
        raise AssertionError(f"Expected rejection for: {bad!r}")
    print("PASS: test_parse_rejects_invalid_shapes")


def test_parse_accepts_string_lists():
    payload = valid_model_output()
    payload["possible_explanations"] = "A single explanation as a string."
    explanation = parse_explanation(json.dumps(payload))
    assert explanation.possible_explanations == ["A single explanation as a string."]
    print("PASS: test_parse_accepts_string_lists")


# ----------------------------------------------------------------------
# Provider calls
# ----------------------------------------------------------------------


def test_generate_success():
    seen = {}

    def handler(request: httpx.Request) -> httpx.Response:
        seen["url"] = str(request.url)
        seen["auth"] = request.headers.get("authorization")
        seen["body"] = json.loads(request.content)
        return response_with_content(json.dumps(valid_model_output()))

    result = run_generate(handler)
    assert result.explanation is not None, result.reason
    assert result.provider == "groq"
    assert result.model == "openai/gpt-oss-120b"
    assert seen["url"] == "https://api.groq.com/openai/v1/chat/completions"
    assert seen["auth"] == "Bearer test-key"
    assert seen["body"]["model"] == "openai/gpt-oss-120b"
    assert seen["body"]["response_format"] == {"type": "json_object"}
    assert seen["body"]["reasoning_effort"] == "low"
    assert seen["body"]["messages"][0]["role"] == "system"
    assert "untrusted data" in seen["body"]["messages"][0]["content"]
    assert "evt-1" in seen["body"]["messages"][1]["content"]
    print("PASS: test_generate_success")


def test_generate_rejects_wrong_key():
    result = run_generate(lambda request: httpx.Response(401, json={"error": "invalid key"}))
    assert result.explanation is None
    assert "API key" in (result.reason or "")
    print("PASS: test_generate_rejects_wrong_key")


def test_generate_handles_rate_limit():
    result = run_generate(lambda request: httpx.Response(429, json={"error": "rate limited"}))
    assert result.explanation is None
    assert "rate limit" in (result.reason or "").lower()
    print("PASS: test_generate_handles_rate_limit")


def test_generate_handles_timeout():
    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("timed out", request=request)

    result = run_generate(handler)
    assert result.explanation is None
    assert "timed out" in (result.reason or "").lower()
    print("PASS: test_generate_handles_timeout")


def test_generate_handles_bad_output():
    result = run_generate(lambda request: response_with_content("I cannot help with that."))
    assert result.explanation is None
    assert "schema" in (result.reason or "").lower()
    print("PASS: test_generate_handles_bad_output")


def test_generate_without_key_does_not_call_network():
    def handler(request: httpx.Request) -> httpx.Response:
        raise AssertionError("provider should not be called when unconfigured")

    settings = make_settings(ai_api_key=None)
    result = run_generate(handler, settings=settings)
    assert result.explanation is None
    assert result.reason == "The AI provider is not configured."
    print("PASS: test_generate_without_key_does_not_call_network")


def test_explain_route_persists_ai_result():
    """End-to-end route check with the provider call stubbed out."""
    os.environ["AI_ENABLED"] = "true"
    os.environ["AI_PROVIDER"] = "groq"
    os.environ["AI_API_KEY"] = "test-key"

    import app.core.config as cfg_mod

    cfg_mod.get_settings.cache_clear()

    from fastapi.testclient import TestClient

    from app.main import app
    import app.api.routes as routes
    from app.schemas.ai import AIExplanation
    from app.services.ai import AIResult

    async def fake_generate(**_kwargs):
        return AIResult(
            AIExplanation(
                summary="Stubbed provider summary grounded in the supplied evidence.",
                evidence_used=["evt-1", "evt-2"],
                possible_explanations=["Benign password reset", "Credential guessing"],
                uncertainty="The evidence does not identify the human behind the IP.",
                recommended_checks=["Confirm with the account owner."],
            ),
            "groq",
            "openai/gpt-oss-120b",
        )

    original = routes.generate_explanation
    routes.generate_explanation = fake_generate
    try:
        with TestClient(app) as client:
            assert client.post("/api/v1/demo/load").status_code == 200
            incident = client.get("/api/v1/incidents?limit=1").json()[0]
            incident_id = incident["incident_id"]

            explained = client.post(f"/api/v1/incidents/{incident_id}/explain")
            assert explained.status_code == 200, explained.text
            body = explained.json()
            assert body["mode"] == "ai", body
            assert body["provider"] == "groq"
            assert body["model"] == "openai/gpt-oss-120b"
            assert body["explanation"]["summary"].startswith("Stubbed")

            detail = client.get(f"/api/v1/incidents/{incident_id}").json()
            assert detail["has_ai_explanation"] is True
            assert detail["ai_explanation"]["mode"] == "ai"
            assert detail["ai_explanation"]["provider"] == "groq"

            status = client.get("/api/v1/ai/status").json()
            assert status["configured"] is True
            assert status["provider"] == "groq"
            assert status["base_url"] == "https://api.groq.com/openai/v1"
    finally:
        routes.generate_explanation = original
        for name in ("AI_ENABLED", "AI_PROVIDER", "AI_API_KEY"):
            os.environ.pop(name, None)
        cfg_mod.get_settings.cache_clear()

    print("PASS: test_explain_route_persists_ai_result")


if __name__ == "__main__":
    test_groq_preset_resolves()
    test_disabled_by_default()
    test_remote_requires_key_but_ollama_does_not()
    test_provider_alias_and_override()
    test_parse_plain_json()
    test_parse_fenced_json_and_filter_hallucinated_ids()
    test_parse_rejects_invalid_shapes()
    test_parse_accepts_string_lists()
    test_generate_success()
    test_generate_rejects_wrong_key()
    test_generate_handles_rate_limit()
    test_generate_handles_timeout()
    test_generate_handles_bad_output()
    test_generate_without_key_does_not_call_network()
    test_explain_route_persists_ai_result()
    print()
    print("=== ALL AI TESTS PASSED ===")
