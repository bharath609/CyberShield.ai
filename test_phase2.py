#!/usr/bin/env python
"""Phase 2 unit tests for CyberShield AI backend: parsers, rules, and no-AI fallback."""
import sys
import os
sys.path.insert(0, '.')

# Ensure fresh DB - delete the configured database file if it exists.
from backend.app.core.config import default_database_url

db_path = default_database_url().replace('sqlite:///', '')
if os.path.exists(db_path):
    os.remove(db_path)

from fastapi.testclient import TestClient
from backend.app.main import app
from sqlalchemy import text
from backend.app.db.session import engine, init_db

client = TestClient(app)

# Initialize DB (create tables if missing) and clear ALL data
init_db()
conn = engine.connect()
for table in ('incident_notes', 'incident_event_types', 'findings', 'incidents', 'security_events'):
    conn.execute(text(f'DELETE FROM {table}'))
conn.commit()
conn.close()

# Populate with demo data
r = client.post('/api/v1/demo/load')


def test_normalization_basic():
    """Test normalize_record with valid data."""
    from backend.app.services.normalization import normalize_record, RowValidationError
    import json
    from backend.app.services.normalization import RowValidationError
    
    raw = {
        'event_id': 'evt-test-001',
        'timestamp': '2026-11-23T10:00:00Z',
        'event_type': 'login_failed',
        'username': 'testuser',
        'source_ip': '10.0.0.1',
        'hostname': 'host-01',
        'resource': 'res',
        'status': 'failure',
        'metadata': json.dumps({'source': 'internal'}),
    }
    
    result = normalize_record(raw, row=1)
    assert result.event_id == 'evt-test-001'
    assert result.event_type == 'login_failed'
    assert result.source_ip == '10.0.0.1'
    print("PASS: test_normalization_basic")


def test_normalization_ipv6():
    """Test normalize_record with IPv6 source_ip."""
    from backend.app.services.normalization import normalize_record
    import json
    from backend.app.services.normalization import RowValidationError
    
    raw = {
        'event_id': 'evt-test-002',
        'timestamp': '2026-11-23T10:00:00Z',
        'event_type': 'login_failed',
        'username': 'testuser',
        'source_ip': '2001:db8::1',
        'hostname': 'host-01',
        'resource': 'res',
        'status': 'failure',
        'metadata': json.dumps({}),
    }
    
    result = normalize_record(raw, row=1)
    assert result.source_ip == '2001:db8::1'
    print("PASS: test_normalization_ipv6")


def test_normalization_invalid_ip():
    """Test normalize_record rejects invalid IP."""
    from backend.app.services.normalization import normalize_record
    import json
    from backend.app.services.normalization import RowValidationError
    
    raw = {
        'event_id': 'evt-test-003',
        'timestamp': '2026-11-23T10:00:00Z',
        'event_type': 'login_failed',
        'username': 'testuser',
        'source_ip': '999.999.999.999',
        'hostname': 'host-01',
        'resource': 'res',
        'status': 'failure',
        'metadata': json.dumps({}),
    }
    
    try:
        normalize_record(raw, row=1)
        assert False, "Should have raised RowValidationError"
    except RowValidationError:
        print("PASS: test_normalization_invalid_ip")


def test_rule_event_types():
    """Test rule engine event type mappings."""
    from backend.app.rules.base import RULE_EVENT_TYPES
    
    # AUTH-001 and AUTH-002 trigger on login_failed only
    assert 'login_failed' in RULE_EVENT_TYPES['AUTH-001']
    assert 'login_failed' in RULE_EVENT_TYPES['AUTH-002']
    
    # AUTH-003 triggers on login_failed + login_success
    assert 'login_failed' in RULE_EVENT_TYPES['AUTH-003']
    assert 'login_success' in RULE_EVENT_TYPES['AUTH-003']
    
    # ACCESS-001 triggers on privilege_change
    assert 'privilege_change' in RULE_EVENT_TYPES['ACCESS-001']
    
    # ACCESS-002 triggers on file_access
    assert 'file_access' in RULE_EVENT_TYPES['ACCESS-002']
    
    print("PASS: test_rule_event_types")


def test_make_finding():
    """Test make_finding creates a finding object."""
    from backend.app.rules.base import make_finding
    
    finding = make_finding(
        rule_id='AUTH-001',
        severity='high',
        explanation='Test finding',
        observed_count=5,
        window_start='2026-11-22 23:40:00',
        window_end='2026-11-22 23:45:00',
        account='alice',
        source_ip='192.0.2.50',
        evidence_event_ids=['evt-728348', 'evt-630161', 'evt-693775'],
    )
    
    assert finding.rule_id == 'AUTH-001'
    assert finding.severity == 'high'
    assert finding.explanation == 'Test finding'
    assert finding.observed_count == 5
    assert finding.account == 'alice'
    assert finding.source_ip == '192.0.2.50'
    assert finding.risk_score is not None
    assert len(finding.evidence_event_ids) > 0
    print("PASS: test_make_finding")


def test_risk_score_for():
    """Test risk_score_for scoring."""
    from backend.app.rules.base import risk_score_for, SEVERITY_BASE_SCORE
    
    # High severity should have higher score for same observed_count
    high_score = risk_score_for('high', 5)
    medium_score = risk_score_for('medium', 5)
    low_score = risk_score_for('low', 5)
    
    assert high_score > medium_score > low_score, f"Scores: high={high_score}, medium={medium_score}, low={low_score}"
    # Verify base scores
    assert SEVERITY_BASE_SCORE['high'] > SEVERITY_BASE_SCORE['medium'] > SEVERITY_BASE_SCORE['low']
    print(f"PASS: test_risk_score_for (high={high_score}, medium={medium_score}, low={low_score})")


def test_severity_order():
    """Test SEVERITY_ORDER enum values."""
    from backend.app.rules.base import SEVERITY_ORDER
    
    assert SEVERITY_ORDER['low'] == 1
    assert SEVERITY_ORDER['medium'] == 2
    assert SEVERITY_ORDER['high'] == 3
    print("PASS: test_severity_order")


def test_rule_titles():
    """Test RULE_TITLES mapping."""
    from backend.app.rules.base import RULE_TITLES
    
    assert RULE_TITLES['AUTH-001'] == 'Repeated failed logins for one account'
    assert RULE_TITLES['AUTH-002'] == 'Login attempts across multiple accounts'
    assert RULE_TITLES['AUTH-003'] == 'Successful login after a failed-login burst'
    assert RULE_TITLES['ACCESS-001'] == 'Privilege change outside maintenance window'
    assert RULE_TITLES['ACCESS-002'] == 'Sensitive resource access outside allowlist'
    print("PASS: test_rule_titles")


def test_no_ai_configured_defaults():
    """AI is opt-in; the default build is deterministic-only."""
    from backend.app.core.config import Settings

    # Ignore a developer's local .env so this checks shipped defaults.
    for name in [key for key in os.environ if key.startswith("AI_")]:
        os.environ.pop(name, None)

    settings = Settings(_env_file=None)

    assert settings.ai_is_configured is False, "Expected deterministic-only defaults"
    print("PASS: test_no_ai_configured_defaults")


def test_ai_config_no_key_fallback():
    """A remote provider without a key must stay deterministic-only."""
    import backend.app.core.config as cfg_mod

    os.environ['AI_ENABLED'] = 'true'
    os.environ['AI_PROVIDER'] = 'groq'
    os.environ['AI_API_KEY'] = ''
    os.environ.pop('AI_BASE_URL', None)
    os.environ.pop('AI_MODEL', None)

    cfg_mod.get_settings.cache_clear()
    settings = cfg_mod.get_settings()
    assert settings.ai_is_configured is False, "Expected False when the remote key is missing"
    assert settings.resolved_ai_model == 'openai/gpt-oss-120b'

    # A key completes the configuration; no paid fallback is hard-coded.
    os.environ['AI_API_KEY'] = 'test-key'
    cfg_mod.get_settings.cache_clear()
    configured = cfg_mod.get_settings()
    assert configured.ai_is_configured is True
    assert configured.resolved_ai_base_url == 'https://api.groq.com/openai/v1'

    # Clean up
    for name in ('AI_ENABLED', 'AI_PROVIDER', 'AI_API_KEY'):
        os.environ.pop(name, None)
    cfg_mod.get_settings.cache_clear()
    print("PASS: test_ai_config_no_key_fallback")


def test_api_routes_comprehensive():
    """Comprehensive API route verification."""
    # Health
    for path in ['/health', '/healthz', '/']:
        r = client.get(path)
        assert r.status_code == 200, f"GET {path} failed: {r.status_code}"
    
    # Events list
    r = client.get('/api/v1/events?limit=5')
    assert r.status_code == 200
    events = r.json()
    assert len(events) > 0, "Expected events"
    
    # Demo load is idempotent: the second call reports duplicates, not errors.
    r = client.post('/api/v1/demo/load')
    assert r.status_code == 200
    d = r.json()
    assert d['ingestion']['accepted'] == 0, f"Expected 0 accepted, got {d['ingestion']['accepted']}"
    assert d['ingestion']['duplicates'] == 64, f"Expected 64 duplicates, got {d['ingestion']['duplicates']}"
    assert d['detection']['findings_created'] == 0, f"Expected 0 new findings, got {d['detection']['findings_created']}"
    
    # Metrics
    r = client.get('/api/v1/metrics/summary')
    assert r.status_code == 200
    m = r.json()
    assert m['total_events'] == 64, f"Expected 64 total events, got {m['total_events']}"
    
    # Incidents
    r = client.get('/api/v1/incidents')
    assert r.status_code == 200
    
    # Incident detail (nonexistent + real)
    r = client.get('/api/v1/incidents/nonexistent')
    assert r.status_code == 404, f"Expected 404, got {r.status_code}"
    incidents = client.get('/api/v1/incidents').json()
    assert incidents, "Expected incidents after detection"
    r = client.get(f"/api/v1/incidents/{incidents[0]['incident_id']}")
    assert r.status_code == 200, r.text
    assert r.json()['findings'], "Expected findings on the incident"
    
    # Upload (valid, multipart)
    csv_text = 'event_id,timestamp,event_type,username,source_ip,hostname,resource,status,metadata\n' \
               'evt-test,2026-11-23T10:00:00Z,login_failed,testuser,10.0.0.1,host-01,res,failure,"{}"'
    r = client.post(
        '/api/v1/events/upload',
        files={'file': ('events.csv', csv_text.encode('utf-8'), 'text/csv')},
    )
    assert r.status_code == 200, f"POST /api/v1/events/upload failed: {r.status_code}"
    assert r.json()['accepted'] == 1, r.json()
    
    # Incident export (nonexistent)
    r = client.get('/api/v1/incidents/nonexistent/export')
    assert r.status_code == 404, f"Expected 404, got {r.status_code}"
    
    print("PASS: test_api_routes_comprehensive")


if __name__ == '__main__':
    # The module already prepared a clean database above.
    
    test_normalization_basic()
    test_normalization_ipv6()
    test_normalization_invalid_ip()
    test_rule_event_types()
    test_make_finding()
    test_risk_score_for()
    test_severity_order()
    test_rule_titles()
    test_no_ai_configured_defaults()
    test_ai_config_no_key_fallback()
    
    # Now populate DB for API route tests
    r = client.post('/api/v1/demo/load')
    assert r.status_code == 200
    
    test_api_routes_comprehensive()
    print()
    print('=== ALL PHASE 2 TESTS PASSED ===')