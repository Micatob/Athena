"""Live AI provider smoke test (opt-in, uses the operator's own keys).

The default suite is hermetic: ``tests/test_ai_integration.py`` stubs the
network so no key is ever consumed by CI or a routine ``pytest`` run.

This file is the deliberate exception.  It proves the configured providers
actually answer Athena, which is the runtime behaviour that matters for a
scan.  Run it explicitly when you want to verify keys/models/failover:

    ATHENA_LIVE_AI=1 python -m pytest tests/test_ai_live.py -v

Without ``ATHENA_LIVE_AI=1`` the test is skipped and makes no network call.
"""

import os
import sys
from pathlib import Path

import pytest

HERE = Path(__file__).parent.parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

from modules.ai_integration import AIIntegration, configured_providers

pytestmark = pytest.mark.skipif(
    os.getenv("ATHENA_LIVE_AI") != "1",
    reason="live AI disabled; set ATHENA_LIVE_AI=1 to use configured keys",
)


@pytest.mark.asyncio
async def test_configured_provider_answers_athena():
    providers = configured_providers()
    if not providers:
        pytest.skip("no AI provider key configured in env/.env")

    ai = AIIntegration()
    assert ai.enabled, "AIIntegration should enable itself from the configured key"

    text = await ai._call_llm(
        "Reply with exactly the token ATHENA_OK and nothing else.")
    assert text, "configured provider returned no text"
    assert "ATHENA_OK" in text
    assert ai.call_failures == 0, (
        f"{ai.call_failures} provider call(s) failed; last provider="
        f"{ai.last_provider.value}"
    )
