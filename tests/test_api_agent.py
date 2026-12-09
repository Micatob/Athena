"""
tests/test_api_agent.py — Sprint 08: API agent progress + /agent/run.

All mocked: no provider calls, no scans, no real targets.
"""

from __future__ import annotations

import json
import os
import sys
import tempfile
from pathlib import Path
from unittest.mock import AsyncMock, patch

import pytest

HERE = Path(__file__).parent.parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

API_KEY = 'test-api-key-athena-1234'


@pytest.fixture(scope='module')
def flask_app():
    os.environ.setdefault('ATHENA_API_KEY', API_KEY)
    os.environ.setdefault('REQUIRE_API_KEY', 'true')
    os.environ.setdefault('AETHELRED_SAFE_MODE', 'true')
    os.environ.setdefault('MAX_TARGETS_PER_REQUEST', '5')
    os.environ.setdefault('HTTPS_ENABLED', 'false')
    os.environ.setdefault('RATE_LIMIT_SCAN', '1000 per minute')
    os.environ.setdefault('RATE_LIMIT_AGENT', '1000 per minute')
    os.environ.setdefault('RATE_LIMIT_DEFAULT', '10000 per hour')
    os.environ['ATHENA_DB_PATH'] = os.path.join(
        tempfile.mkdtemp(prefix='athena-test-db-'), 'test.db')

    from flask import Flask
    original_run = Flask.run
    captured: dict = {}

    def fake_run(self, *a, **kw):
        captured['app'] = self

    Flask.run = fake_run
    try:
        from athena import run_web_server
        run_web_server(safe_mode=True)
    finally:
        Flask.run = original_run

    app = captured['app']
    app.config['TESTING'] = True
    return app


@pytest.fixture()
def client(flask_app):
    with flask_app.test_client() as c:
        yield c


@pytest.fixture()
def auth(monkeypatch):
    monkeypatch.setenv('ATHENA_API_KEY', API_KEY)
    return {'X-API-KEY': API_KEY, 'Content-Type': 'application/json'}


@pytest.fixture()
def no_auth():
    return {'Content-Type': 'application/json'}


@pytest.fixture(autouse=True)
def _isolated_db(monkeypatch, tmp_path):
    """Every test in this file runs against a throwaway job store."""
    monkeypatch.setenv('ATHENA_DB_PATH', str(tmp_path / 'api-agent.db'))


def resp_json(resp):
    return json.loads(resp.data.decode('utf-8'))


# ---------------------------------------------------------------------------
# POST /agent/run
# ---------------------------------------------------------------------------


class TestAgentRunEndpoint:

    def test_requires_api_key(self, client, no_auth):
        resp = client.post('/agent/run', headers=no_auth,
                           data=json.dumps({'objective': 'x',
                                            'target': 'lab.example.com'}))
        assert resp.status_code == 401

    def test_missing_objective_returns_400(self, client, auth):
        resp = client.post('/agent/run', headers=auth,
                           data=json.dumps({'target': 'lab.example.com'}))
        assert resp.status_code == 400

    def test_missing_target_returns_400(self, client, auth):
        resp = client.post('/agent/run', headers=auth,
                           data=json.dumps({'objective': 'assess'}))
        assert resp.status_code == 400

    def test_body_not_json_returns_400(self, client, auth):
        resp = client.post('/agent/run', headers=auth, data='not json')
        assert resp.status_code == 400

    @patch('athena._authorize_scan_targets')
    def test_denied_target_returns_403(self, mock_authz, client, auth):
        mock_authz.return_value = {
            'lab.example.com': {
                'allowed': False, 'state': 'blocked_by_policy',
                'reason': 'no engagement established; Athena fails closed'}}
        resp = client.post('/agent/run', headers=auth,
                           data=json.dumps({'objective': 'assess',
                                            'target': 'lab.example.com'}))
        assert resp.status_code == 403
        data = resp_json(resp)
        assert data['error'] == 'Operation denied'
        assert data['targets'] == ['lab.example.com']
        # Fail-closed: nothing was queued
        assert mock_authz.called

    @patch('athena._run_background_agent', new_callable=AsyncMock)
    @patch('athena._authorize_scan_targets')
    def test_authorized_run_returns_202(self, mock_authz, mock_bg,
                                        client, auth):
        mock_authz.return_value = {
            'lab.example.com': {'allowed': True, 'state': 'running',
                                'reason': 'authorized'}}
        resp = client.post('/agent/run', headers=auth,
                           data=json.dumps({'objective': 'assess the lab',
                                            'target': 'lab.example.com'}))
        assert resp.status_code == 202
        data = resp_json(resp)
        assert data['status'] == 'accepted'
        assert data['kind'] == 'agent'
        assert data['poll_url'].startswith('/scan/status/')
        assert data['progress_url'].startswith('/scan/progress/')

    @patch('athena._run_background_agent', new_callable=AsyncMock)
    @patch('athena._authorize_scan_targets')
    def test_agent_job_visible_in_jobs(self, mock_authz, mock_bg,
                                       client, auth):
        mock_authz.return_value = {
            'lab.example.com': {'allowed': True, 'state': 'running',
                                'reason': 'authorized'}}
        resp = client.post('/agent/run', headers=auth,
                           data=json.dumps({'objective': 'assess',
                                            'target': 'lab.example.com'}))
        job_id = resp_json(resp)['job_id']
        jobs = resp_json(client.get('/jobs', headers=auth))
        ids = [j.get('id') for j in jobs] if isinstance(jobs, list) else [
            j.get('id') for j in jobs.get('jobs', [])]
        assert job_id in ids

    @patch('athena._run_background_agent', new_callable=AsyncMock)
    @patch('athena._authorize_scan_targets')
    def test_status_exposes_agent_progress(self, mock_authz, mock_bg,
                                           client, auth):
        import athena
        mock_authz.return_value = {
            'lab.example.com': {'allowed': True, 'state': 'running',
                                'reason': 'authorized'}}
        resp = client.post('/agent/run', headers=auth,
                           data=json.dumps({'objective': 'assess',
                                            'target': 'lab.example.com'}))
        job_id = resp_json(resp)['job_id']
        athena.update_agent_progress(job_id, {
            'event': 'agent_progress', 'state': 'running', 'iteration': 2,
            'tool_executions': 1, 'current_action': 'discover:probe',
            'completed_actions': 1, 'evidence_collected': 1,
            'stop_reason': ''})
        data = resp_json(client.get(f'/scan/status/{job_id}', headers=auth))
        progress = data['agent_progress']
        assert progress['iteration'] == 2
        assert progress['current_action'] == 'discover:probe'
        assert progress['state'] == 'running'


# ---------------------------------------------------------------------------
# update_agent_progress sanitization
# ---------------------------------------------------------------------------


class TestAgentProgressSanitization:

    @pytest.fixture()
    def job(self, monkeypatch, tmp_path):
        import athena
        # Never touch a real DB, even when this file runs standalone.
        monkeypatch.setenv('ATHENA_DB_PATH',
                           str(tmp_path / 'progress.db'))
        jid = 'test-agent-progress-job'
        with athena._JOBS_LOCK:
            athena.JOBS[jid] = {'id': jid, 'status': 'RUNNING'}
        yield jid
        with athena._JOBS_LOCK:
            athena.JOBS.pop(jid, None)

    def test_whitelist_drops_sensitive_fields(self, job):
        import athena
        athena.update_agent_progress(job, {
            'state': 'running',
            'iteration': 3,
            'reasoning_summary': 'secret internal reasoning',
            'tool_output': 'password=hunter2',
            'evidence_content': 'full HTTP response body',
            'target': 'https://lab.example.com',
            'api_key': 'sk-live-secret',
        })
        with athena._JOBS_LOCK:
            progress = athena.JOBS[job]['agent_progress']
        assert 'reasoning_summary' not in progress
        assert 'tool_output' not in progress
        assert 'evidence_content' not in progress
        assert 'target' not in progress
        assert 'api_key' not in progress
        assert progress['iteration'] == 3
        blob = json.dumps(progress)
        assert 'hunter2' not in blob
        assert 'sk-live-secret' not in blob

    def test_text_fields_are_sanitized(self, job):
        import athena
        athena.update_agent_progress(job, {
            'state': 'running\nFAKE LOG LINE',
            'stop_reason': 'x' * 500,
        })
        with athena._JOBS_LOCK:
            progress = athena.JOBS[job]['agent_progress']
        assert '\n' not in progress['state']
        assert 'FAKE LOG LINE' in progress['state']
        assert len(progress['stop_reason']) <= 80

    def test_progress_notifies_sse_subscribers(self, job):
        import athena
        queue = athena._subscribe_progress(job)
        athena.update_agent_progress(job, {'state': 'stopped',
                                           'iteration': 5,
                                           'stop_reason': 'objective_achieved'})
        payload = json.loads(queue.get_nowait())
        assert payload['job_id'] == job
        assert payload['status'] == 'AGENT'
        detail = json.loads(payload['detail'])
        assert detail['state'] == 'stopped'
        assert detail['stop_reason'] == 'objective_achieved'

    def test_unknown_job_does_not_raise(self):
        import athena
        athena.update_agent_progress('no-such-job-id', {'state': 'running'})

    def test_error_text_redacts_url_keys(self):
        import athena
        exc = RuntimeError(
            "HTTP error for url 'https://generativelanguage.googleapis.com/"
            "v1beta/models/x:generateContent?key=AIzaSECRETVALUE'")
        text = athena._sanitize_error_text(exc)
        assert 'AIzaSECRETVALUE' not in text
        assert '[REDACTED]' in text


# ---------------------------------------------------------------------------
# Background agent runner
# ---------------------------------------------------------------------------


class TestBackgroundAgentRunner:

    @pytest.mark.asyncio
    async def test_runner_fails_closed_without_engagement(self, monkeypatch):
        import athena
        from modules.engagement import EngagementStore
        jid = 'test-agent-bg-job'
        with athena._JOBS_LOCK:
            athena.JOBS[jid] = {'id': jid, 'status': 'QUEUED'}
        monkeypatch.setenv('ATHENA_ENGAGEMENT_ID', 'does-not-exist')
        try:
            await athena._run_background_agent(
                jid, 'assess', ['lab.example.com'],
                engagement_id='does-not-exist')
        finally:
            monkeypatch.delenv('ATHENA_ENGAGEMENT_ID', raising=False)
        with athena._JOBS_LOCK:
            job = athena.JOBS.pop(jid, None)
        assert job['error']
        # Fail closed with a sanitized, generic message (no internal paths).
        assert 'could not be established' in job['error']

    @pytest.mark.asyncio
    async def test_runner_reports_progress_and_completes(self, monkeypatch):
        import athena
        from modules.agent_assessment import AgentAssessment, AgentBudget

        jid = 'test-agent-bg-ok'
        with athena._JOBS_LOCK:
            athena.JOBS[jid] = {'id': jid, 'status': 'QUEUED'}

        captured = {}

        class _StubAgent:
            def __init__(self, **kwargs):
                captured.update(kwargs)

            async def run(self, objective, targets, checkpoint_path=None):
                captured['progress_cb'](
                    {'state': 'running', 'iteration': 1,
                     'tool_executions': 0, 'completed_actions': 0,
                     'evidence_collected': 0, 'current_action': ''})
                return {'stop_reason': 'objective_achieved',
                        'iterations': 1, 'tool_executions': 0,
                        'evidence_ids': [], 'actions': []}

        monkeypatch.setattr(athena, '_build_agent_gate',
                            lambda *a, **k: object())
        import modules.agent_assessment as mod
        monkeypatch.setattr(mod, 'AgentAssessment', _StubAgent)
        await athena._run_background_agent(jid, 'assess', ['lab.example.com'])
        with athena._JOBS_LOCK:
            job = athena.JOBS.pop(jid, None)
        assert job['status'] == 'COMPLETE'
        assert job['finished_at']
        assert job['results']['stop_reason'] == 'objective_achieved'
        assert job['agent_progress']['state'] == 'running'
        assert captured['cancel_check']() is False
