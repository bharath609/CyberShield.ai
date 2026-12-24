#!/usr/bin/env python
"""AI-era rule pack tests: MFA fatigue, travel, bulk access, and AI agents."""
import sys
from datetime import datetime, timedelta

sys.path.insert(0, '.')

from fastapi.testclient import TestClient

from backend.app.main import app
from app.core.config import Settings
from app.models.event import SecurityEvent
from app.services.detection import detect_all
from app.services.normalization import normalize_record

client = TestClient(app)

BASE = datetime(2026, 12, 20, 9, 0, 0)


def _event(index, *, event_type, username, source_ip="203.0.113.10", hostname="host-01",
           resource=None, status=None, metadata=None, offset_seconds=0):
    return SecurityEvent(
        event_id=f"evt-aiera-{index}",
        timestamp=BASE + timedelta(seconds=offset_seconds),
        event_type=event_type,
        username=username,
        source_ip=source_ip,
        hostname=hostname,
        resource=resource,
        status=status,
        event_metadata=metadata or {},
    )


def _rule_map(events):
    findings = detect_all(events, Settings(_env_file=None))
    grouped = {}
    for finding in findings:
        grouped.setdefault(finding.rule_id, []).append(finding)
    return findings, grouped


def test_ai_era_rules_detect():
    """Every new AI-era rule fires on a minimal, deterministic example."""
    events = [
        # AUTH-004 high: 5 denials then approval
        *[_event(i, event_type="mfa_denied", username="alice",
                 status="denied", offset_seconds=i * 10) for i in range(5)],
        _event(5, event_type="mfa_approved", username="alice", status="approved", offset_seconds=60),
        # AUTH-004 medium: 5 denials, no approval (different account/source)
        *[_event(10 + i, event_type="mfa_denied", username="bob",
                 source_ip="203.0.113.11", status="denied", offset_seconds=120 + i * 10) for i in range(5)],
        # AUTH-005: same account from two countries within the window
        _event(20, event_type="login_success", username="carol", source_ip="198.51.100.5",
               status="success", metadata={"geo_country": "US"}, offset_seconds=200),
        _event(21, event_type="login_success", username="carol", source_ip="198.51.100.9",
               status="success", metadata={"geo_country": "DE"}, offset_seconds=500),
        # ACCESS-003: 5 sensitive reads from one account/host in a short window
        *[_event(30 + i, event_type="file_access", username="dave", hostname="ws-dave",
                 resource=("finance-share", "hr-records", "prod-secrets")[i % 3],
                 status="success", offset_seconds=600 + i * 10) for i in range(5)],
        # AI-001: three flagged prompts against an AI agent
        *[_event(40 + i, event_type="ai_prompt", username="helpdesk-agent",
                 hostname="ai-helpdesk-01", status="blocked", offset_seconds=800 + i * 10)
          for i in range(3)],
        # AI-002: AI agent tool call reaches sensitive resource outside allowlist
        _event(50, event_type="ai_tool_call", username="helpdesk-agent",
               hostname="ai-helpdesk-01", resource="prod-secrets", status="success",
               offset_seconds=830),
    ]
    findings, grouped = _rule_map(events)

    assert {"AUTH-004", "AUTH-005", "ACCESS-003", "AI-001", "AI-002"} <= set(grouped), grouped.keys()

    auth4 = grouped["AUTH-004"]
    assert {finding.severity for finding in auth4} == {"high", "medium"}
    high = next(finding for finding in auth4 if finding.severity == "high")
    assert len(high.evidence_event_ids) == 6
    assert any("approved" in finding.explanation.lower() for finding in auth4)
    assert any("no approval" in finding.explanation.lower() for finding in auth4)

    auth5 = grouped["AUTH-005"][0]
    assert auth5.account == "carol" and auth5.severity == "medium"
    assert len(auth5.evidence_event_ids) == 2

    bulk = grouped["ACCESS-003"][0]
    assert bulk.severity == "high" and bulk.observed_count == 5

    injection = grouped["AI-001"][0]
    assert injection.severity == "medium" and injection.observed_count == 3

    tool = grouped["AI-002"][0]
    assert tool.severity == "high" and tool.account == "helpdesk-agent"

    # Benign controls must stay quiet.
    benign = [
        _event(90, event_type="file_access", username="demo_finance", hostname="ws-fin",
               resource="finance-share", status="success"),
        _event(91, event_type="login_success", username="erin", status="success"),
    ]
    benign_findings, _ = _rule_map(benign)
    assert benign_findings == [], benign_findings
    print("PASS: test_ai_era_rules_detect")


def test_field_aliases_and_new_event_types():
    """Common SIEM field names normalize to the canonical schema."""
    raw = {
        "time": "2026-12-20T09:00:00Z",
        "action": "tool_call",
        "user": "agent-01",
        "ip": "203.0.113.44",
        "host": "ai-agent-02",
        "target": "prod-secrets",
        "result": "success",
    }
    normalized = normalize_record(raw, 1)
    assert normalized.event_type == "ai_tool_call"
    assert normalized.username == "agent-01"
    assert normalized.source_ip == "203.0.113.44"
    assert normalized.hostname == "ai-agent-02"
    assert normalized.resource == "prod-secrets"
    assert normalized.status == "success"
    assert normalized.event_id.startswith("evt-")

    # Canonical names still win over aliases.
    canonical = normalize_record(
        {**raw, "event_type": "mfa_denied", "username": "real-user"}, 1
    )
    assert canonical.event_type == "mfa_denied"
    assert canonical.username == "real-user"
    print("PASS: test_field_aliases_and_new_event_types")


def test_rules_and_mitre_api():
    """Rules endpoint exposes ATT&CK/ATLAS mappings for all rules."""
    response = client.get('/api/v1/rules')
    assert response.status_code == 200, response.text
    rules = {item['rule_id']: item for item in response.json()}
    assert len(rules) == 10, rules.keys()

    assert rules['AUTH-004']['framework'] == 'attack'
    assert rules['AUTH-004']['techniques'][0]['id'] == 'T1621'
    assert rules['AUTH-005']['techniques'][0]['id'] == 'T1078'
    assert rules['ACCESS-003']['techniques'][0]['id'] == 'T1213'
    assert rules['AI-001']['framework'] == 'atlas'
    assert rules['AI-001']['techniques'][0]['id'] == 'AML.T0051'
    assert rules['AI-002']['framework'] == 'atlas'
    assert rules['AI-002']['techniques'][0]['id'] == 'AML.T0053'
    assert all(rule['investigation_checks'] for rule in rules.values())
    print("PASS: test_rules_and_mitre_api")


def test_ai_era_scenario_api():
    """The AI-era scenario replays with ATLAS/ATT&CK stage metadata."""
    response = client.get('/api/v1/scenarios/ai-agent-hijack/run')
    assert response.status_code == 200, response.text
    run = response.json()
    assert run['coverage_pct'] == 100 and run['matches_expectation'] is True
    assert run['false_positive_events'] == 0
    ai_rules = {detection['rule_id'] for detection in run['detections']}
    assert {'AI-001', 'AI-002', 'AUTH-004', 'AUTH-005', 'ACCESS-003'} <= ai_rules
    atlas = [detection for detection in run['detections'] if detection['rule_id'] == 'AI-001'][0]
    assert atlas['mitre_framework'] == 'atlas'
    assert atlas['mitre_techniques'][0]['id'] == 'AML.T0051'
    print("PASS: test_ai_era_scenario_api")


if __name__ == '__main__':
    test_ai_era_rules_detect()
    test_field_aliases_and_new_event_types()
    test_rules_and_mitre_api()
    test_ai_era_scenario_api()
    print()
    print('=== ALL AI-ERA TESTS PASSED ===')
