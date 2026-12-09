"""
tests/test_cli_authorization.py – Sprint 02: CLI Authorization Enforcement
===========================================================================

Focused tests for the OperationGate integration into the normal CLI scan
execution path (`_cli_denied_targets` + the `main()` pre-scan gate).

Covers:
  * authorized in-scope CLI scan -> allowed
  * out-of-scope target -> denied
  * missing / invalid engagement -> denied
  * expired engagement -> denied
  * disallowed technique -> denied
  * missing required confirmation -> denied
  * confirmation granted correctly -> allowed

External tools are mocked; no real targets are scanned.
"""

import argparse
import sys
from pathlib import Path

import pytest

HERE = Path(__file__).parent.parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

from modules import engagement as engagement_module
from modules.engagement import Engagement, EngagementStore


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


def _seed(engagement_store, eid: str, in_scope, **kwargs) -> Engagement:
    return engagement_store.add(Engagement(
        name=f"CLI Test {eid}", operator="cli-tester",
        in_scope_targets=list(in_scope), id=eid, **kwargs))


def _args(engagement_id=None, mode: str = 'full') -> argparse.Namespace:
    return argparse.Namespace(engagement_id=engagement_id, mode=mode)


class TestCliAuthorization:

    def test_authorized_in_scope_cli_scan_allowed(
        self, engagement_store, monkeypatch
    ):
        monkeypatch.delenv('ATHENA_ENGAGEMENT_ID', raising=False)
        _seed(engagement_store, 'eng-cli-ok', ['authorized.test'])
        from athena import _cli_denied_targets
        assert _cli_denied_targets(['authorized.test'], _args('eng-cli-ok')) == []

    def test_out_of_scope_cli_scan_denied(
        self, engagement_store, monkeypatch
    ):
        monkeypatch.delenv('ATHENA_ENGAGEMENT_ID', raising=False)
        _seed(engagement_store, 'eng-cli-oos', ['authorized.test'])
        from athena import _cli_denied_targets
        denied = _cli_denied_targets(['unrelated-target.com'], _args('eng-cli-oos'))
        assert denied == ['unrelated-target.com']

    def test_missing_engagement_denied(self, monkeypatch):
        monkeypatch.delenv('ATHENA_ENGAGEMENT_ID', raising=False)
        from athena import _cli_denied_targets
        denied = _cli_denied_targets(['example.com'], _args('eng-cli-missing'))
        assert denied != []

    def test_expired_engagement_denied(
        self, engagement_store, monkeypatch
    ):
        monkeypatch.delenv('ATHENA_ENGAGEMENT_ID', raising=False)
        _seed(engagement_store, 'eng-cli-exp', ['authorized.test'],
              end_time='2020-01-01T00:00:00+00:00')
        from athena import _cli_denied_targets
        denied = _cli_denied_targets(['authorized.test'], _args('eng-cli-exp'))
        assert denied != []

    def test_disallowed_technique_denied(
        self, engagement_store, monkeypatch
    ):
        monkeypatch.delenv('ATHENA_ENGAGEMENT_ID', raising=False)
        _seed(engagement_store, 'eng-cli-tech', ['authorized.test'],
              allowed_techniques=['recon'])
        from athena import _cli_denied_targets
        denied = _cli_denied_targets(['authorized.test'], _args('eng-cli-tech'))
        assert denied != []


class TestCliConfirmation:

    def test_missing_confirmation_denied(self):
        from athena import _authorize_scan_targets
        decisions = _authorize_scan_targets(
            ['example.com'], operator='cli', technique='persistence')
        assert decisions['example.com']['allowed'] is False
        assert decisions['example.com']['state'] == 'requires_authorization'

    def test_confirmation_granted_allowed(self):
        from athena import _authorize_scan_targets
        decisions = _authorize_scan_targets(
            ['example.com'], operator='cli', technique='persistence',
            confirmation=True)
        assert decisions['example.com']['allowed'] is True
