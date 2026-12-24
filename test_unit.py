#!/usr/bin/env python
"""Unit tests for the CyberShield AI API (Phases 1-3)."""
import sys

sys.path.insert(0, '.')

from fastapi.testclient import TestClient
from sqlalchemy import text

from backend.app.main import app
from backend.app.db.session import engine, init_db

client = TestClient(app)

# Make the test runnable from a clean checkout.
init_db()
conn = engine.connect()
for table in (
    'incident_notes',
    'incident_event_types',
    'findings',
    'incidents',
    'security_events',
):
    conn.execute(text(f'DELETE FROM {table}'))
conn.commit()
conn.close()


def test_health_endpoints():
    """Test health endpoints."""
    for path in ['/health', '/healthz', '/']:
        r = client.get(path)
        assert r.status_code == 200, f"GET {path} failed: {r.status_code}"
    print("PASS: test_health_endpoints")


def test_demo_load():
    """Test demo load endpoint and deterministic detection."""
    r = client.post('/api/v1/demo/load')
    assert r.status_code == 200, f"POST /api/v1/demo/load failed: {r.status_code}"
    d = r.json()
    assert d['ingestion']['accepted'] == 64, f"Expected 64 accepted, got {d['ingestion']['accepted']}"
    assert d['detection']['findings_created'] >= 5, f"Expected >= 5 findings, got {d['detection']['findings_created']}"
    assert d['detection']['incidents_created'] >= 4, f"Expected >= 4 incidents, got {d['detection']['incidents_created']}"
    assert set(d['detection']['rule_hits']) == {
        'AUTH-001', 'AUTH-002', 'AUTH-003', 'ACCESS-001', 'ACCESS-002'
    }, d['detection']['rule_hits']
    print("PASS: test_demo_load")


def test_demo_load_is_idempotent():
    """Re-loading the same dataset must not duplicate events or findings."""
    r = client.post('/api/v1/demo/load')
    assert r.status_code == 200
    d = r.json()
    assert d['ingestion']['accepted'] == 0, d['ingestion']
    assert d['ingestion']['duplicates'] == 64, d['ingestion']
    assert d['detection']['findings_created'] == 0, d['detection']
    print("PASS: test_demo_load_is_idempotent")


def test_events_list():
    """Test events list endpoint."""
    r = client.get('/api/v1/events?limit=5')
    assert r.status_code == 200, f"GET /api/v1/events failed: {r.status_code}"
    events = r.json()
    assert len(events) == 5, f"Expected 5 events, got {len(events)}"
    print("PASS: test_events_list")


def test_metrics_summary():
    """Test metrics summary endpoint."""
    r = client.get('/api/v1/metrics/summary')
    assert r.status_code == 200, f"GET /api/v1/metrics/summary failed: {r.status_code}"
    m = r.json()
    assert m['total_events'] == 64, f"Expected 64 total events, got {m['total_events']}"
    assert m['event_type_distribution'], "Expected an event-type distribution"
    assert m['trend'], "Expected a trend series"
    assert m['demo_loaded'] is True
    print("PASS: test_metrics_summary")


def test_incidents_list():
    """Test incidents list endpoint."""
    r = client.get('/api/v1/incidents')
    assert r.status_code == 200, f"GET /api/v1/incidents failed: {r.status_code}"
    incidents = r.json()
    assert len(incidents) >= 4, f"Expected >= 4 incidents, got {len(incidents)}"
    print("PASS: test_incidents_list")


def test_incident_detail():
    """Test incident detail endpoint (404 and a real incident)."""
    r = client.get('/api/v1/incidents/nonexistent')
    assert r.status_code == 404, f"Expected 404, got {r.status_code}"

    incidents = client.get('/api/v1/incidents').json()
    detail = client.get(f"/api/v1/incidents/{incidents[0]['incident_id']}")
    assert detail.status_code == 200, detail.text
    body = detail.json()
    assert body['findings'], "Expected findings on the incident"
    assert body['evidence_events'], "Expected evidence events on the incident"
    assert body['ai_explanation'], "Expected a deterministic explanation"
    print("PASS: test_incident_detail")


def test_upload_events():
    """Test multipart CSV upload and row-level error reporting."""
    csv_text = (
        'event_id,timestamp,event_type,username,source_ip,hostname,resource,status,metadata\n'
        'evt-test,2026-11-23T10:00:00Z,login_failed,testuser,10.0.0.1,host-01,res,failure,"{""source"": ""test""}"\n'
        'evt-bad,not-a-date,login_failed,baduser,999.999.999.999,host-02,res,failure,"{}"\n'
    )
    r = client.post(
        '/api/v1/events/upload',
        files={'file': ('events.csv', csv_text.encode('utf-8'), 'text/csv')},
    )
    assert r.status_code == 200, f"POST /api/v1/events/upload failed: {r.status_code}"
    body = r.json()
    assert body['accepted'] == 1, body
    assert body['rejected'] == 1, body
    assert body['errors'], body
    print("PASS: test_upload_events")


def test_findings_rules_and_ai_status():
    """Test the findings/rules/AI-status endpoints used by the UI."""
    findings = client.get('/api/v1/findings')
    assert findings.status_code == 200
    assert len(findings.json()) >= 5

    rules = client.get('/api/v1/rules')
    assert rules.status_code == 200
    assert {item['rule_id'] for item in rules.json()} == {
        'AUTH-001', 'AUTH-002', 'AUTH-003', 'AUTH-004', 'AUTH-005',
        'ACCESS-001', 'ACCESS-002', 'ACCESS-003', 'AI-001', 'AI-002',
    }

    status = client.get('/api/v1/ai/status')
    assert status.status_code == 200
    assert 'configured' in status.json()
    print("PASS: test_findings_rules_and_ai_status")


def test_incident_export():
    """Test incident export endpoint."""
    r = client.get('/api/v1/incidents/nonexistent/export')
    assert r.status_code == 404, f"Expected 404, got {r.status_code}"

    incidents = client.get('/api/v1/incidents').json()
    export = client.get(f"/api/v1/incidents/{incidents[0]['incident_id']}/export")
    assert export.status_code == 200, export.text
    assert export.json()['findings']
    print("PASS: test_incident_export")


def test_json_ingest():
    """Test the JSON ingest endpoint (list, single object, duplicates, errors)."""
    event = {
        'event_id': 'evt-json-demo-1',
        'timestamp': '2026-11-25T09:00:00Z',
        'event_type': 'login_failed',
        'username': 'jsonuser',
        'source_ip': '198.51.100.200',
        'hostname': 'ws-json',
        'resource': None,
        'status': 'failure',
        'metadata': {'source': 'json-test'},
    }
    bad = {
        **event,
        'event_id': 'evt-json-demo-bad',
        'timestamp': 'not-a-date',
        'source_ip': '999.999.999.999',
    }

    r = client.post('/api/v1/events', json=[event, bad])
    assert r.status_code == 200, r.text
    body = r.json()
    assert body['accepted'] == 1, body
    assert body['rejected'] == 1, body
    assert body['errors'], body

    again = client.post('/api/v1/events', json=event)
    assert again.status_code == 200, again.text
    assert again.json()['duplicates'] == 1, again.json()

    single = {**event, 'event_id': 'evt-json-demo-2'}
    ok = client.post('/api/v1/events', json=single)
    assert ok.status_code == 200, ok.text
    assert ok.json()['accepted'] == 1, ok.json()

    invalid = client.post('/api/v1/events', json={'event_id': 'evt-json-nope'})
    assert invalid.status_code == 200
    assert invalid.json()['rejected'] == 1

    empty = client.post('/api/v1/events', json=[])
    assert empty.status_code == 400, empty.text

    listing = client.get('/api/v1/events?username=jsonuser').json()
    assert {item['event_id'] for item in listing} >= {'evt-json-demo-1', 'evt-json-demo-2'}
    print("PASS: test_json_ingest")


if __name__ == '__main__':
    test_health_endpoints()
    test_demo_load()
    test_demo_load_is_idempotent()
    test_events_list()
    test_metrics_summary()
    test_incidents_list()
    test_incident_detail()
    test_upload_events()
    test_findings_rules_and_ai_status()
    test_incident_export()
    test_json_ingest()
    print()
    print('=== ALL UNIT TESTS PASSED ===')
