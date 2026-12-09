"""
tests/test_api_authorization.py – Sprint 01: API Authorization & Scope Enforcement
==================================================================================

Focused tests for the authorization gap closed in the REST API background
scanning workflow:

  * valid authorized assessment -> accepted (202)
  * missing engagement / authorization context -> rejected (403)
  * out-of-scope target -> rejected (403)
  * expired engagement -> rejected (403)
  * inactive engagement -> rejected (403)
  * disallowed technique (restricted) -> rejected (403)
  * confirmation-required operation -> rejected until operator confirms
  * authorization failures recorded in the audit log

External security tools are mocked; no real targets are scanned.
"""

import json
import sys
from pathlib import Path
from unittest.mock import AsyncMock, patch

import pytest

HERE = Path(__file__).parent.parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

from modules import engagement as engagement_module
from modules.engagement import Engagement, EngagementStore


# ---------------------------------------------------------------------------
# App factory / fixtures (mirrors tests/test_api.py)
# ---------------------------------------------------------------------------


@pytest.fixture(scope='module')
def flask_app():
    """Build a Flask test app without binding to a port."""
    import os
    import tempfile
    os.environ.setdefault('ATHENA_API_KEY', 'test-api-key-athena-1234')
    os.environ.setdefault('REQUIRE_API_KEY', 'true')
    os.environ.setdefault('AETHELRED_SAFE_MODE', 'true')
    os.environ.setdefault('MAX_TARGETS_PER_REQUEST', '5')
    os.environ.setdefault('HTTPS_ENABLED', 'false')
    os.environ.setdefault('RATE_LIMIT_SCAN', '1000 per minute')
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
    monkeypatch.setenv('ATHENA_API_KEY', 'test-api-key-athena-1234')
    monkeypatch.delenv('ATHENA_ENGAGEMENT_ID', raising=False)
    return {'X-API-KEY': 'test-api-key-athena-1234', 'Content-Type': 'application/json'}


@pytest.fixture()
def no_auth():
    return {'Content-Type': 'application/json'}


@pytest.fixture()
def bad_auth():
    return {'X-API-KEY': 'totally-wrong', 'Content-Type': 'application/json'}


@pytest.fixture()
def engagement_store(monkeypatch, tmp_path):
    """Redirect the file-backed EngagementStore to an isolated temp file."""

    class _RedirectedStore(EngagementStore):
        def __init__(self, path=None):
            super().__init__(path=str(tmp_path / 'engagements.json'))

    monkeypatch.setattr(engagement_module, 'EngagementStore', _RedirectedStore)
    store = _RedirectedStore()
    yield store
    try:
        store.clear()
    except Exception:
        pass


@pytest.fixture()
def recording_audit(monkeypatch):
    from modules import logging_config as logging_module

    class _RecordingAudit:
        def __init__(self):
            self.events = []

        def log_operation(self, operator, action, target, result, **fields):
            self.events.append({
                'operator': operator, 'action': action, 'target': target,
                'result': result, **fields,
            })

    audit = _RecordingAudit()
    monkeypatch.setattr(logging_module, 'audit_logger', audit)
    return audit


def resp_json(resp) -> dict:
    try:
        return resp.get_json() or json.loads(resp.data)
    except Exception as exc:
        raise AssertionError(
            f'Response was not valid JSON. Status={resp.status_code} Body={resp.data[:200]}'
        ) from exc


def _seed_engagement(engagement_store, eid: str, in_scope, **kwargs) -> Engagement:
    eng = Engagement(
        name=f'Sprint01 Test {eid}',
        operator='api-tester',
        in_scope_targets=list(in_scope),
        id=eid,
        **kwargs,
    )
    return engagement_store.add(eng)


# ---------------------------------------------------------------------------
# Authorized / denied behaviour of POST /scan
# ---------------------------------------------------------------------------


class TestScanAuthorization:

    @patch('athena._run_background_scan', new_callable=AsyncMock)
    def test_authorized_adhoc_scan_is_dispatched(self, mock_bg, client, auth):
        """Ad-hoc API scan over explicitly requested target -> authorized."""
        resp = client.post('/scan', headers=auth,
                           data=json.dumps({'target': 'example.com'}))
        assert resp.status_code == 202
        assert mock_bg.called

    @patch('athena._run_background_scan', new_callable=AsyncMock)
    def test_authorized_in_scope_scan_is_dispatched(
        self, mock_bg, client, auth, engagement_store
    ):
        eng = _seed_engagement(
            engagement_store, 'eng-sprint01-ok', ['authorized.test'])
        resp = client.post('/scan', headers=auth, data=json.dumps({
            'target': 'authorized.test',
            'engagement_id': 'eng-sprint01-ok',
        }))
        assert resp.status_code == 202
        assert mock_bg.called

    @patch('athena._run_background_scan', new_callable=AsyncMock)
    def test_missing_engagement_context_is_rejected(
        self, mock_bg, client, auth, recording_audit
    ):
        """Unknown engagement id -> fail closed with 403 (no dispatch)."""
        resp = client.post('/scan', headers=auth, data=json.dumps({
            'target': 'example.com',
            'engagement_id': 'eng-sprint01-missing',
        }))
        assert resp.status_code == 403
        data = resp_json(resp)
        assert 'error' in data
        assert 'authorization' in data
        assert mock_bg.called is False
        # Authorization failure must be recorded in the audit trail.
        denied_events = [
            e for e in recording_audit.events if e.get('result') == 'DENIED'
        ]
        assert len(denied_events) == 1
        assert denied_events[0]['action'] == 'OPERATION_DENIED'

    @patch('athena._run_background_scan', new_callable=AsyncMock)
    def test_out_of_scope_target_is_rejected(
        self, mock_bg, client, auth, engagement_store
    ):
        _seed_engagement(
            engagement_store, 'eng-sprint01-scope', ['authorized.test'])
        resp = client.post('/scan', headers=auth, data=json.dumps({
            'target': 'unrelated-target.com',
            'engagement_id': 'eng-sprint01-scope',
        }))
        assert resp.status_code == 403
        data = resp_json(resp)
        assert data.get('targets') == ['unrelated-target.com']
        assert mock_bg.called is False

    @patch('athena._run_background_scan', new_callable=AsyncMock)
    def test_expired_engagement_is_rejected(
        self, mock_bg, client, auth, engagement_store
    ):
        _seed_engagement(
            engagement_store, 'eng-sprint01-expired', ['authorized.test'],
            end_time='2020-01-01T00:00:00+00:00')
        resp = client.post('/scan', headers=auth, data=json.dumps({
            'target': 'authorized.test',
            'engagement_id': 'eng-sprint01-expired',
        }))
        assert resp.status_code == 403
        assert mock_bg.called is False

    @patch('athena._run_background_scan', new_callable=AsyncMock)
    def test_inactive_engagement_is_rejected(
        self, mock_bg, client, auth, engagement_store
    ):
        _seed_engagement(
            engagement_store, 'eng-sprint01-inactive', ['authorized.test'],
            active=False)
        resp = client.post('/scan', headers=auth, data=json.dumps({
            'target': 'authorized.test',
            'engagement_id': 'eng-sprint01-inactive',
        }))
        assert resp.status_code == 403
        assert mock_bg.called is False

    @patch('athena._run_background_scan', new_callable=AsyncMock)
    def test_disallowed_technique_is_rejected(
        self, mock_bg, client, auth, engagement_store
    ):
        _seed_engagement(
            engagement_store, 'eng-sprint01-technique', ['authorized.test'],
            allowed_techniques=['recon'])
        resp = client.post('/scan', headers=auth, data=json.dumps({
            'target': 'authorized.test',
            'engagement_id': 'eng-sprint01-technique',
            'mode': '1',
        }))
        assert resp.status_code == 403
        assert mock_bg.called is False


# ---------------------------------------------------------------------------
# Sprint 01.1 Task 1: /scan/url authorization
# ---------------------------------------------------------------------------


class TestScanUrlAuthorization:

    @patch('athena._scan_single_url', new_callable=AsyncMock)
    def test_scan_url_authorized_request_accepted(self, mock_scan, client, auth):
        """Authorized single-URL scan -> 200 with the documented response shape."""
        mock_scan.return_value = []
        resp = client.post('/scan/url', headers=auth, data=json.dumps({
            'url': 'https://example.com',
        }))
        assert resp.status_code == 200
        data = resp_json(resp)
        assert data['url'] == 'https://example.com'
        assert data['findings'] == []
        assert data['count'] == 0
        assert mock_scan.called

    @patch('athena._scan_single_url', new_callable=AsyncMock)
    def test_scan_url_out_of_scope_request_rejected(
        self, mock_scan, client, auth, engagement_store
    ):
        _seed_engagement(
            engagement_store, 'eng-sprint01-scope-url', ['authorized.test'])
        resp = client.post('/scan/url', headers=auth, data=json.dumps({
            'url': 'https://unrelated-target.com',
            'engagement_id': 'eng-sprint01-scope-url',
        }))
        assert resp.status_code == 403
        data = resp_json(resp)
        assert data.get('error') == 'Operation denied'
        assert mock_scan.called is False

    @patch('athena._scan_single_url', new_callable=AsyncMock)
    def test_scan_url_unknown_engagement_rejected(self, mock_scan, client, auth):
        resp = client.post('/scan/url', headers=auth, data=json.dumps({
            'url': 'https://example.com',
            'engagement_id': 'eng-sprint01-missing-url',
        }))
        assert resp.status_code == 403
        assert mock_scan.called is False

    @patch('athena._scan_single_url', new_callable=AsyncMock)
    def test_scan_url_expired_engagement_rejected(
        self, mock_scan, client, auth, engagement_store
    ):
        _seed_engagement(
            engagement_store, 'eng-sprint01-expired-url', ['authorized.test'],
            end_time='2020-01-01T00:00:00+00:00')
        resp = client.post('/scan/url', headers=auth, data=json.dumps({
            'url': 'https://authorized.test',
            'engagement_id': 'eng-sprint01-expired-url',
        }))
        assert resp.status_code == 403
        assert mock_scan.called is False


# ---------------------------------------------------------------------------
# Sprint 01.1 Task 2/3: ad-hoc scoping + confirmation semantics
# ---------------------------------------------------------------------------


class TestAdHocAndConfirmationGating:

    def test_adhoc_authorization_restricted_to_requested_target(self):
        from athena import _authorize_scan_targets
        decisions = _authorize_scan_targets(
            ['example.com'], operator='api', technique='scanning')
        assert decisions['example.com']['allowed'] is True
        assert decisions['example.com']['plan']['target'] == 'example.com'
        assert decisions['example.com']['plan']['in_scope'] is True

    def test_confirmation_does_not_bypass_scope_check(self, engagement_store):
        _seed_engagement(
            engagement_store, 'eng-sprint01-scope-conf2', ['authorized.test'])
        from athena import _authorize_scan_targets
        decisions = _authorize_scan_targets(
            ['unrelated-target.com'], operator='api',
            engagement_id='eng-sprint01-scope-conf2',
            technique='scanning', confirmation=True)
        assert decisions['unrelated-target.com']['allowed'] is False
        assert decisions['unrelated-target.com']['state'] == 'blocked_by_scope'


# ---------------------------------------------------------------------------
# Sprint 01.1 Task 2: background revalidation behaviour
# ---------------------------------------------------------------------------


class TestBackgroundRevalidation:

    def test_background_revalidation_denies_without_valid_engagement(self):
        import asyncio
        import athena as athena_module
        job_id = 'job-sprint01-auth'
        athena_module.JOBS[job_id] = {
            'id': job_id, 'status': 'QUEUED', 'targets': ['example.com'],
            'mode': '1', 'started_at': '2026-01-01T00:00:00+00:00',
            'finished_at': None, 'error': None, 'results': None,
            'engagement_id': 'eng-sprint01-missing3',
            'confirmation_granted': True,
        }
        with patch('athena.run_scan_session', new_callable=AsyncMock) as mock_scan:
            asyncio.run(athena_module._run_background_scan(job_id, ['example.com'], '1'))
        assert athena_module.JOBS[job_id]['status'] == 'FAILED'
        assert not mock_scan.called


# ---------------------------------------------------------------------------
# Gate-level checks for confirmation-required operations
# ---------------------------------------------------------------------------


class TestScanAuthorizationHelper:

    def test_scanning_does_not_require_confirmation(self):
        from athena import _authorize_scan_targets
        decisions = _authorize_scan_targets(
            ['example.com'], operator='api', technique='scanning')
        assert decisions['example.com']['allowed'] is True

    def test_persistence_requires_operator_confirmation(self):
        from athena import _authorize_scan_targets
        decisions = _authorize_scan_targets(
            ['example.com'], operator='api', technique='persistence')
        assert decisions['example.com']['allowed'] is False
        assert decisions['example.com']['state'] == 'requires_authorization'

        granted = _authorize_scan_targets(
            ['example.com'], operator='api', technique='persistence',
            confirmation=True)
        assert granted['example.com']['allowed'] is True
