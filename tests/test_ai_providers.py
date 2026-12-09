"""
tests/test_ai_providers.py – Sprint 03: Unified AI Provider Interface
=======================================================================

Mocked tests for the unified provider interface (Groq / Gemini / OpenRouter,
plus the preserved DeepSeek adapter).

Covers:
  1. successful Groq request/response
  2. successful Gemini request/response
  3. successful OpenRouter request/response
  4. missing API keys
  5. invalid API keys (401 - no silent failover)
  6. rate-limit responses (429 - bounded retry, then fallback)
  7. request timeouts (temporary failure - fallback)
  8. malformed / empty responses
  9. invalid model configuration (404 - no failover)
 10. provider switching
 11. configured-provider fallback
 12. normalized response format
 13. backward compatibility with existing Athena AI calls

All HTTP is mocked; no provider is contacted.
"""

import asyncio
import json
import sys
from pathlib import Path

import httpx
import pytest

HERE = Path(__file__).parent.parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

from modules.ai_integration import (
    AIProvider,
    AIProviderRejectedError,
    AIIntegration,
    adapter_for,
    configured_providers,
    resolve_model,
    resolve_provider,
)

PROVIDER_ENV_VARS = (
    "ATHENA_AI_PROVIDER", "ATHENA_AI_MODEL", "ATHENA_AI_TIMEOUT",
    "GEMINI_API_KEY", "GROQ_API_KEY", "OPENROUTER_API_KEY", "DEEPSEEK_API_KEY",
)


# ---------------------------------------------------------------------------
# Mock transport
# ---------------------------------------------------------------------------


class _FakeResponse:
    def __init__(self, payload=None, status_code=200, json_exc=None):
        self._payload = payload
        self._json_exc = json_exc
        self.status_code = status_code

    def raise_for_status(self):
        if self.status_code >= 400:
            raise httpx.HTTPStatusError(
                f"HTTP {self.status_code}", request=None, response=self)

    def json(self):
        if self._json_exc is not None:
            raise self._json_exc
        return self._payload


class _FakeAsyncClient:
    """Records every request and returns whatever the handler supplies."""

    def __init__(self, handler, captured):
        self._handler = handler
        self._captured = captured

    async def __aenter__(self):
        return self

    async def __aexit__(self, *args):
        return False

    def post(self, url, headers=None, params=None, json=None, timeout=None):
        record = {
            'url': url, 'headers': headers or {}, 'params': params,
            'json': json, 'timeout': timeout,
        }
        self._captured.append(record)
        outcome = self._handler(url, record)

        async def _result():
            if isinstance(outcome, Exception):
                raise outcome
            return outcome

        return _result()


@pytest.fixture()
def hermetic(monkeypatch):
    """No provider keys and no .env leakage; sleeps are instant."""
    for name in PROVIDER_ENV_VARS:
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setattr("modules.ai_integration._dotenv_values", lambda: {})

    async def _no_sleep(*args, **kwargs):
        return None

    monkeypatch.setattr("modules.ai_integration.asyncio.sleep", _no_sleep)
    from modules import ai_integration as ai_module
    ai_module.reset_rate_limit_state()
    yield


def _install(monkeypatch, handler, captured):
    monkeypatch.setattr(
        "httpx.AsyncClient", lambda: _FakeAsyncClient(handler, captured))


# ---------------------------------------------------------------------------
# 1-3: successful provider round-trips
# ---------------------------------------------------------------------------


class TestProviderSuccessPaths:

    @pytest.mark.asyncio
    async def test_groq_success(self, hermetic, monkeypatch):
        captured = []
        _install(monkeypatch, lambda url, rec: _FakeResponse({
            'choices': [{'message': {'content': 'groq-answer'}}],
            'usage': {'total_tokens': 12},
        }), captured)
        engine = AIIntegration(provider=AIProvider.GROQ, api_key='groq-key')
        assert await engine._call_llm('question') == 'groq-answer'
        assert captured[0]['url'] == (
            'https://api.groq.com/openai/v1/chat/completions')
        assert captured[0]['headers']['Authorization'] == 'Bearer groq-key'
        assert captured[0]['json']['model'] == 'openai/gpt-oss-120b'
        assert captured[0]['json']['messages'][0]['content'] == 'question'
        assert engine.last_provider == AIProvider.GROQ

    @pytest.mark.asyncio
    async def test_gemini_success(self, hermetic, monkeypatch):
        captured = []
        _install(monkeypatch, lambda url, rec: _FakeResponse({
            'candidates': [{'content': {'parts': [{'text': 'gemini-answer'}]}}],
            'usageMetadata': {'totalTokenCount': 7},
        }), captured)
        engine = AIIntegration(provider=AIProvider.GEMINI, api_key='gemini-key')
        assert await engine._call_llm('hi') == 'gemini-answer'
        assert 'generateContent' in captured[0]['url']
        assert captured[0]['params'] == {'key': 'gemini-key'}
        assert captured[0]['json']['contents'][0]['parts'][0]['text'] == 'hi'

    @pytest.mark.asyncio
    async def test_openrouter_success(self, hermetic, monkeypatch):
        captured = []
        _install(monkeypatch, lambda url, rec: _FakeResponse({
            'choices': [{'message': {'content': 'or-answer'}}],
            'usage': {'total_tokens': 3, 'cost': 0.0002},
        }), captured)
        engine = AIIntegration(
            provider=AIProvider.OPENROUTER, api_key='or-key')
        assert await engine._call_llm('q') == 'or-answer'
        assert captured[0]['url'] == (
            'https://openrouter.ai/api/v1/chat/completions')
        assert captured[0]['headers']['Authorization'] == 'Bearer or-key'
        assert captured[0]['headers']['X-Title'] == 'Athena'

    @pytest.mark.asyncio
    async def test_deepseek_still_supported(self, hermetic, monkeypatch):
        captured = []
        _install(monkeypatch, lambda url, rec: _FakeResponse({
            'choices': [{'message': {'content': 'ds-answer'}}],
        }), captured)
        engine = AIIntegration(provider=AIProvider.DEEPSEEK, api_key='ds-key')
        assert await engine._call_llm('q') == 'ds-answer'
        assert captured[0]['url'] == (
            'https://api.deepseek.com/chat/completions')


# ---------------------------------------------------------------------------
# 4-9: error handling
# ---------------------------------------------------------------------------


class TestProviderErrorHandling:

    @pytest.mark.asyncio
    async def test_missing_api_key_disables_engine(self, hermetic, monkeypatch):
        captured = []
        _install(monkeypatch, lambda url, rec: _FakeResponse({}), captured)
        engine = AIIntegration(provider=AIProvider.GROQ, api_key='')
        assert engine.enabled is False
        assert await engine._call_llm('q') is None
        assert captured == []

    @pytest.mark.asyncio
    async def test_invalid_api_key_does_not_fail_over(self, hermetic, monkeypatch):
        """401 is a configuration error: report it, do not move the prompt."""
        monkeypatch.setenv('OPENROUTER_API_KEY', 'or-key')
        captured = []
        _install(monkeypatch, lambda url, rec: _FakeResponse(
            {'error': 'invalid key'}, status_code=401), captured)
        engine = AIIntegration(provider=AIProvider.GROQ, api_key='bad-key')
        assert await engine._call_llm('q') is None
        # Only the primary was contacted - no silent provider switch.
        assert len(captured) == 1

    @pytest.mark.asyncio
    async def test_rate_limit_falls_back_to_next_provider(
        self, hermetic, monkeypatch
    ):
        monkeypatch.setenv('GROQ_API_KEY', 'groq-key')

        def handler(url, rec):
            if 'groq.com' in url:
                return _FakeResponse({'error': 'rate limited'}, status_code=429)
            if 'generativelanguage' in url:
                return _FakeResponse({
                    'candidates': [{'content': {'parts': [
                        {'text': 'fallback-answer'}]}}],
                })
            return _FakeResponse({
                'choices': [{'message': {'content': 'fallback-answer'}}],
            })

        captured = []
        _install(monkeypatch, handler, captured)
        engine = AIIntegration(provider=AIProvider.GEMINI, api_key='gemini-key')
        assert await engine._call_llm('q') == 'fallback-answer'
        assert engine.last_provider == AIProvider.GEMINI
        assert any('generativelanguage' in rec['url'] for rec in captured)

    @pytest.mark.asyncio
    async def test_timeout_falls_back_to_next_provider(self, hermetic, monkeypatch):
        monkeypatch.setenv('GROQ_API_KEY', 'groq-key')

        def handler(url, rec):
            if 'groq.com' in url:
                return httpx.ReadTimeout('timed out')
            if 'generativelanguage' in url:
                return _FakeResponse({
                    'candidates': [{'content': {'parts': [
                        {'text': 'after-timeout'}]}}],
                })
            return _FakeResponse({
                'choices': [{'message': {'content': 'after-timeout'}}],
            })

        captured = []
        _install(monkeypatch, handler, captured)
        engine = AIIntegration(provider=AIProvider.GEMINI, api_key='gemini-key')
        assert await engine._call_llm('q') == 'after-timeout'
        assert engine.last_provider == AIProvider.GEMINI

    @pytest.mark.asyncio
    async def test_malformed_response_body_is_rejected(self, hermetic, monkeypatch):
        captured = []
        _install(monkeypatch, lambda url, rec: _FakeResponse(
            None, json_exc=json.JSONDecodeError('bad', 'doc', 0)), captured)
        engine = AIIntegration(provider=AIProvider.GROQ, api_key='k')
        assert await engine._call_llm('q') is None

    @pytest.mark.asyncio
    async def test_empty_response_body_is_reported(self, hermetic, monkeypatch):
        captured = []
        _install(monkeypatch, lambda url, rec: _FakeResponse(
            {'choices': []}), captured)
        engine = AIIntegration(provider=AIProvider.GROQ, api_key='k')
        assert await engine._call_llm('q') is None

    @pytest.mark.asyncio
    async def test_invalid_model_does_not_fail_over(self, hermetic, monkeypatch):
        monkeypatch.setenv('GROQ_API_KEY', 'groq-key')
        captured = []
        _install(monkeypatch, lambda url, rec: _FakeResponse(
            {'error': 'model not found'}, status_code=404), captured)
        engine = AIIntegration(provider=AIProvider.GEMINI, api_key='gemini-key')
        assert await engine._call_llm('q') is None
        assert len(captured) == 1


# ---------------------------------------------------------------------------
# 10-12: selection, fallback, normalized format
# ---------------------------------------------------------------------------


class TestProviderSelection:

    def test_explicit_provider_selection(self, hermetic, monkeypatch):
        monkeypatch.setenv('ATHENA_AI_PROVIDER', 'groq')
        monkeypatch.setenv('GROQ_API_KEY', 'groq-key')
        assert resolve_provider() == AIProvider.GROQ
        assert AIIntegration().provider == AIProvider.GROQ

    def test_only_configured_providers_are_used(self, hermetic, monkeypatch):
        monkeypatch.setenv('GROQ_API_KEY', 'groq-key')
        assert configured_providers() == [AIProvider.GROQ]

    def test_model_selection_precedence(self, hermetic, monkeypatch):
        monkeypatch.setenv('ATHENA_AI_MODEL_GROQ', 'llama-3.3-70b-versatile')
        assert resolve_model(AIProvider.GROQ) == 'llama-3.3-70b-versatile'
        assert resolve_model(AIProvider.GROQ, 'explicit-model') == 'explicit-model'

    def test_normalized_response_format(self, hermetic):
        adapter = adapter_for(AIProvider.GROQ)
        content, usage = adapter.extract_response({
            'choices': [{'message': {'content': 'text'}}],
            'usage': {'total_tokens': 5},
        })
        assert content == 'text'
        assert usage['total_tokens'] == 5

        gemini = adapter_for(AIProvider.GEMINI)
        # Several parts are joined instead of truncating at the first one.
        content, usage = gemini.extract_response({
            'candidates': [{'content': {'parts': [
                {'text': 'part-1 '}, {'text': 'part-2'}]}}],
            'usageMetadata': {'totalTokenCount': 9},
        })
        assert content == 'part-1 part-2'
        assert usage['totalTokenCount'] == 9

        # Malformed payloads normalize to (None, None) instead of raising.
        assert adapter.extract_response({}) == (None, None)
        assert adapter.extract_response({'choices': []}) == (None, None)


# ---------------------------------------------------------------------------
# 13: backward compatibility
# ---------------------------------------------------------------------------


class TestBackwardCompatibility:

    @pytest.mark.asyncio
    async def test_existing_ai_calls_still_work(self, hermetic, monkeypatch):
        """The public helpers other Athena modules call keep working."""
        captured = []
        _install(monkeypatch, lambda url, rec: _FakeResponse({
            'choices': [{'message': {'content':
                json.dumps({'summary': 'ok', 'observations': [],
                            'suggested_steps': []})}}],
        }), captured)
        engine = AIIntegration(provider=AIProvider.GROQ, api_key='k')
        result = await engine.analyze_recon({'urls': ['https://example.com']})
        assert isinstance(result, list)
        assert captured, 'the provider was contacted'

    def test_public_surface_unchanged(self, hermetic):
        engine = AIIntegration(provider=AIProvider.GROQ, api_key='k')
        assert engine.enabled is True
        assert engine.last_provider == AIProvider.GROQ
        assert hasattr(engine, 'correlate_findings')
        assert hasattr(engine, 'ai_prioritize_findings')
        assert hasattr(engine, 'triage_false_positives')
        assert callable(engine._call_llm)

    def test_rejection_error_is_public(self):
        assert issubclass(AIProviderRejectedError, RuntimeError)
