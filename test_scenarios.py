#!/usr/bin/env python
"""Scenario Lab tests: deterministic replay, coverage, and console commit flow."""
import sys

sys.path.insert(0, '.')

from fastapi.testclient import TestClient

from backend.app.main import app
from backend.app.db.session import init_db

client = TestClient(app)
init_db()

EXPECTED = {
    'account-takeover': 100,
    'insider-grab': 33,
    'privilege-window': 50,
    'low-and-slow': 0,
    'ai-agent-hijack': 100,
}


def _run(scenario_id: str) -> dict:
    response = client.get(f'/api/v1/scenarios/{scenario_id}/run')
    assert response.status_code == 200, response.text
    return response.json()


def test_catalogue():
    response = client.get('/api/v1/scenarios')
    assert response.status_code == 200, response.text
    catalogue = response.json()
    assert {item['id'] for item in catalogue} == set(EXPECTED), catalogue
    for item in catalogue:
        assert item['event_count'] > 0
        assert item['stage_count'] > 0
    assert client.get('/api/v1/scenarios/not-real/run').status_code == 404
    print('PASS: test_catalogue')


def test_all_scenarios_replay():
    for scenario_id, expected_coverage in EXPECTED.items():
        body = _run(scenario_id)
        assert body['coverage_pct'] == expected_coverage, (scenario_id, body['coverage_pct'])
        assert body['detected_stages'] == sum(1 for stage in body['stages'] if stage['detected'])
        assert body['false_positive_events'] == 0, (scenario_id, body['false_positive_events'])
        assert body['false_positive_detections'] == 0
        assert body['matches_expectation'] is True, (scenario_id, body['verdict'])

    takeover = _run('account-takeover')
    assert set(takeover['rule_ids']) == {
        'AUTH-001', 'AUTH-002', 'AUTH-003', 'ACCESS-001', 'ACCESS-002'
    }, takeover['rule_ids']
    assert all(stage['detected'] for stage in takeover['stages'])
    assert takeover['incidents'], 'Expected correlated incidents'
    assert takeover['mean_time_to_detect_seconds'] == 50
    assert takeover['max_severity'] == 'high'

    insider = _run('insider-grab')
    assert [stage['key'] for stage in insider['stages'] if stage['blind_spot']] == [
        'access', 'staging'
    ]
    assert len(insider['detections']) == 3
    assert len(insider['incidents']) == 1
    assert insider['incidents'][0]['finding_count'] == 3

    slow = _run('low-and-slow')
    assert slow['detections'] == []
    assert slow['incidents'] == []
    assert slow['coverage_pct'] == 0
    assert slow['verdict'] == 'Blind spot'
    assert len(slow['blind_spots']) == 3
    assert slow['mean_time_to_detect_seconds'] is None

    ai_era = _run('ai-agent-hijack')
    assert set(ai_era['rule_ids']) == {
        'AI-001', 'AI-002', 'AUTH-004', 'AUTH-005', 'ACCESS-002', 'ACCESS-003'
    }, ai_era['rule_ids']
    assert all(stage['detected'] for stage in ai_era['stages'])
    assert [stage['framework'] for stage in ai_era['stages'][:2]] == ['atlas', 'atlas']
    assert ai_era['false_positive_events'] == 0
    assert ai_era['mean_time_to_detect_seconds'] == 40
    assert len(ai_era['incidents']) == 3
    print('PASS: test_all_scenarios_replay')


def test_replay_is_deterministic():
    first = _run('privilege-window')
    second = _run('privilege-window')
    assert first['detections'] == second['detections']
    assert first['events'] == second['events']
    assert first['coverage_pct'] == second['coverage_pct']
    print('PASS: test_replay_is_deterministic')


def test_commit_and_reset():
    scenario_id = 'insider-grab'
    client.delete(f'/api/v1/scenarios/{scenario_id}/commit')

    commit = client.post(f'/api/v1/scenarios/{scenario_id}/commit')
    assert commit.status_code == 200, commit.text
    body = commit.json()
    assert body['events_added'] == 8, body
    assert body['events_existing'] == 0, body
    assert len(body['incident_ids']) == 1, body

    incident_id = body['incident_ids'][0]
    run = _run(scenario_id)
    assert run['committed'] is True
    assert run['committed_event_count'] == 8
    assert all(incident['in_console'] for incident in run['incidents'])

    detail = client.get(f'/api/v1/incidents/{incident_id}')
    assert detail.status_code == 200, detail.text
    assert detail.json()['findings'], 'Committed scenario should own real findings'

    # Committing twice is idempotent.
    again = client.post(f'/api/v1/scenarios/{scenario_id}/commit')
    assert again.status_code == 200
    assert again.json()['events_added'] == 0
    assert again.json()['events_existing'] == 8

    reset = client.delete(f'/api/v1/scenarios/{scenario_id}/commit')
    assert reset.status_code == 200, reset.text
    assert reset.json()['events_removed'] == 8

    assert client.get(f'/api/v1/incidents/{incident_id}').status_code == 404
    after = _run(scenario_id)
    assert after['committed'] is False
    assert after['committed_event_count'] == 0
    print('PASS: test_commit_and_reset')


if __name__ == '__main__':
    test_catalogue()
    test_all_scenarios_replay()
    test_replay_is_deterministic()
    test_commit_and_reset()
    print()
    print('=== ALL SCENARIO TESTS PASSED ===')
