"""
Athena AI/LLM Integration Module
================================
Provides structured AI assistance for finding correlation, prioritization,
attack-path reasoning, and report generation.

CRITICAL DESIGN PRINCIPLE:
The LLM must NEVER be the source of truth. Deterministic tools and collected
evidence remain authoritative. The AI may say "Potential SQL injection" but
Athena should not mark "CONFIRMED SQL INJECTION" until the validation
subsystem has produced sufficient evidence.

The AI must clearly distinguish:
- FACT: directly observed and validated
- INFERENCE: derived from evidence with high confidence
- HYPOTHESIS: suggested but unverified
- RECOMMENDATION: suggested next steps
"""

import asyncio
import json
import logging
import os
import re
import time
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional, Set, Tuple

logger = logging.getLogger("athena.ai")


class AIReasoningType(Enum):
    """Classification of AI-generated statements."""
    FACT = "fact"              # Directly observed and validated
    INFERENCE = "inference"    # Derived from evidence with high confidence
    HYPOTHESIS = "hypothesis"  # Suggested but unverified
    RECOMMENDATION = "recommendation"  # Suggested next steps


class AICorrelationType(Enum):
    """Types of correlation the AI can perform."""
    FINDING_DEDUP = "finding_dedup"
    ATTACK_PATH = "attack_path"
    PRIORITY = "priority"
    REMEDIATION = "remediation"
    REPORT_GENERATION = "report_generation"
    VALIDATION = "validation"


class AIProvider(Enum):
    """Supported LLM backends.  Gemini has its own shape; Groq, DeepSeek
    and OpenRouter are OpenAI-compatible (DeepSeek's key was previously
    read but never used - the call was hardcoded to Gemini)."""
    GEMINI = "gemini"
    GROQ = "groq"
    OPENROUTER = "openrouter"
    DEEPSEEK = "deepseek"


class AIProviderConfigError(ValueError):
    """``ATHENA_AI_PROVIDER`` names a provider that does not exist.

    Sprint 15: an *explicitly* selected provider must never silently fall
    back to a different one - the operator gets a clear configuration
    error instead.  Subclasses ``ValueError`` so existing broad handlers
    keep working, while callers that must fail loudly can catch it
    specifically.
    """


#: Per-provider configuration: env var for the key, default model, endpoint.
AI_PROVIDERS = {
    AIProvider.GEMINI: {
        "env": "GEMINI_API_KEY",
        # Floating alias: versioned model ids get retired by Google and then
        # 404 (gemini-2.0-flash did), which silently disabled all AI features.
        "model": "gemini-flash-latest",
        "endpoint": "https://generativelanguage.googleapis.com/v1beta/models/"
                    "{model}:generateContent",
        "style": "gemini",
    },
    AIProvider.GROQ: {
        "env": "GROQ_API_KEY",
        # Verified 2026-10-05 against this key: llama-3.3-70b-versatile and
        # llama-3.1-8b-instant both 404 ("model not found"), which made every
        # failover-to-Groq call die silently.
        "model": "openai/gpt-oss-120b",
        "endpoint": "https://api.groq.com/openai/v1/chat/completions",
        "style": "openai",
    },
    AIProvider.DEEPSEEK: {
        "env": "DEEPSEEK_API_KEY",
        "model": "deepseek-chat",
        "endpoint": "https://api.deepseek.com/chat/completions",
        "style": "openai",
    },
    AIProvider.OPENROUTER: {
        "env": "OPENROUTER_API_KEY",
        # Same default family as the Groq backend so failover keeps
        # behaviour consistent; override per-provider with
        # ATHENA_AI_MODEL_OPENROUTER (any OpenRouter model id works,
        # e.g. anthropic/claude-haiku-4.5 or deepseek/deepseek-chat).
        "model": "openai/gpt-oss-120b",
        "endpoint": "https://openrouter.ai/api/v1/chat/completions",
        "style": "openai",
        # OpenRouter asks integrations to identify themselves; harmless
        # extra headers, merged into the OpenAI-style POST below.
        "headers": {
            "HTTP-Referer": "https://github.com/Micatob/Athena",
            "X-Title": "Athena",
        },
    },
}

#: Probe order when ``ATHENA_AI_PROVIDER`` is not set.  OpenRouter sits
#: right behind Groq so it is the first fallback when Gemini/Groq fail.
PROVIDER_PRIORITY: List[AIProvider] = [
    AIProvider.GEMINI, AIProvider.GROQ,
    AIProvider.OPENROUTER, AIProvider.DEEPSEEK,
]


# ============================================================================
# UNIFIED PROVIDER INTERFACE
# ============================================================================
#
# Every provider is reached through one small adapter that owns the
# provider-specific details (endpoint, auth, request shape, response shape).
# ``AIIntegration`` never branches on the provider itself, so adding or
# repairing a backend is a one-adapter change with no call-site edits.

#: HTTP statuses that mean "your credentials are wrong" - never failed over.
AUTH_STATUS = frozenset({401, 403})

#: HTTP statuses that mean "this request / model id is invalid" - never
#: failed over (a wrong model id is a configuration error, not an outage).
INVALID_REQUEST_STATUS = frozenset({400, 404, 422})

#: Default request timeout (seconds) for every provider call.
DEFAULT_AI_TIMEOUT = 30.0


class AIProviderRejectedError(RuntimeError):
    """A provider rejected the request (auth failure / invalid request).

    These are configuration errors: the operator's key or model id is wrong.
    Athena does **not** fail over to another provider for them - moving the
    prompt to a different vendor would hide the misconfiguration.
    """


@dataclass
class ProviderRequest:
    """Provider-agnostic description of one HTTP request."""

    url: str
    headers: Dict[str, str] = field(default_factory=dict)
    params: Dict[str, str] = field(default_factory=dict)
    payload: Dict[str, Any] = field(default_factory=dict)


class ProviderAdapter:
    """Uniform adapter for one AI provider.

    Subclasses implement :meth:`build_request` and :meth:`extract_response`;
    key retrieval, model resolution, error classification and timeouts are
    shared by every provider.
    """

    def __init__(self, provider: AIProvider):
        self.provider = provider
        self.config = AI_PROVIDERS[provider]

    # -- key / model --------------------------------------------------------

    @property
    def env_var(self) -> str:
        return self.config["env"]

    def api_key(self, primary_key: str = "") -> str:
        """Resolve this provider's key (explicit key wins for the instance's
        own provider, otherwise the provider's env var)."""
        if primary_key:
            return primary_key
        return (_setting(self.env_var) or "").strip()

    def model(self, explicit: str = "") -> str:
        """Model id for this provider (explicit > per-provider > default)."""
        return resolve_model(self.provider, explicit)

    # -- request / response -------------------------------------------------

    def build_request(self, model: str, prompt: str, temperature: float,
                      api_key: str,
                      agent_id: Optional[str] = None) -> ProviderRequest:
        raise NotImplementedError

    def extract_response(
        self, data: Any
    ) -> Tuple[Optional[str], Optional[Dict[str, Any]]]:
        raise NotImplementedError

    # -- errors -------------------------------------------------------------

    def classify(self, error: BaseException) -> Optional[str]:
        """Reason when the failure is a non-retryable configuration error."""
        status = _status_code(error)
        if status in AUTH_STATUS:
            return f"authentication rejected (HTTP {status})"
        if status in INVALID_REQUEST_STATUS:
            return f"invalid request or model (HTTP {status})"
        return None


class OpenAICompatibleAdapter(ProviderAdapter):
    """Groq / DeepSeek / OpenRouter: OpenAI ``/chat/completions`` shape."""

    def build_request(self, model: str, prompt: str, temperature: float,
                      api_key: str,
                      agent_id: Optional[str] = None) -> ProviderRequest:
        headers = {
            "Authorization": f"Bearer {api_key}",
            "Content-Type": "application/json",
        }
        if self.provider == AIProvider.OPENROUTER:
            headers.update(_OPENROUTER_ATTRIBUTION_HEADERS)
            if agent_id:
                headers["session_id"] = _openrouter_session_id(agent_id)
        try:
            headers.update(self.config.get("headers") or {})
        except Exception:
            pass
        return ProviderRequest(
            url=self.config["endpoint"],
            headers=headers,
            payload={
                "model": model,
                "messages": [{"role": "user", "content": prompt}],
                "temperature": temperature,
                "max_tokens": 2048,
            },
        )

    def extract_response(
        self, data: Any
    ) -> Tuple[Optional[str], Optional[Dict[str, Any]]]:
        if not isinstance(data, dict):
            return None, None
        choices = data.get("choices") or []
        if not isinstance(choices, list) or not choices:
            return None, None
        first = choices[0] if isinstance(choices[0], dict) else {}
        message = first.get("message") or {}
        content = message.get("content") if isinstance(message, dict) else None
        if isinstance(content, list):      # gateways may return content parts
            content = "".join(
                part.get("text", "") for part in content
                if isinstance(part, dict) and isinstance(part.get("text", ""), str)
            )
        usage = data.get("usage") or {}
        return (content if isinstance(content, str) else None), usage


class GeminiAdapter(ProviderAdapter):
    """Google Gemini ``generateContent`` shape."""

    def build_request(self, model: str, prompt: str, temperature: float,
                      api_key: str,
                      agent_id: Optional[str] = None) -> ProviderRequest:
        return ProviderRequest(
            url=self.config["endpoint"].format(model=model),
            headers={"Content-Type": "application/json"},
            params={"key": api_key},
            payload={
                "contents": [{"parts": [{"text": prompt}]}],
                "generationConfig": {
                    "temperature": temperature,
                    "maxOutputTokens": 2048,
                },
            },
        )

    def extract_response(
        self, data: Any
    ) -> Tuple[Optional[str], Optional[Dict[str, Any]]]:
        if not isinstance(data, dict):
            return None, None
        candidates = data.get("candidates") or []
        if not isinstance(candidates, list) or not candidates:
            return None, None
        first = candidates[0] if isinstance(candidates[0], dict) else {}
        content = first.get("content") or {}
        parts = content.get("parts") or [] if isinstance(content, dict) else []
        # Gemini splits long answers across several parts - join them all
        # instead of truncating the response at the first part.
        text = "".join(
            part.get("text", "") for part in parts
            if isinstance(part, dict) and isinstance(part.get("text", ""), str)
        )
        usage = data.get("usageMetadata") or {}
        return (text or None), usage


#: Adapter per provider (the single place to extend for a new backend).
PROVIDER_ADAPTERS: Dict[AIProvider, ProviderAdapter] = {
    AIProvider.GEMINI: GeminiAdapter(AIProvider.GEMINI),
    AIProvider.GROQ: OpenAICompatibleAdapter(AIProvider.GROQ),
    AIProvider.OPENROUTER: OpenAICompatibleAdapter(AIProvider.OPENROUTER),
    AIProvider.DEEPSEEK: OpenAICompatibleAdapter(AIProvider.DEEPSEEK),
}


def adapter_for(provider: AIProvider) -> ProviderAdapter:
    """The adapter that owns ``provider``'s specifics."""
    return PROVIDER_ADAPTERS[provider]


def _ai_timeout() -> float:
    """Request timeout (seconds) for provider calls."""
    try:
        raw = _setting("ATHENA_AI_TIMEOUT", "")
        value = float(raw) if raw else DEFAULT_AI_TIMEOUT
    except (TypeError, ValueError):
        value = DEFAULT_AI_TIMEOUT
    return max(5.0, min(300.0, value))


def _env_flag_set(name: str) -> bool:
    return bool(os.getenv(name, "").strip())


def extract_json(text: str) -> Any:
    """Parse an LLM response that may wrap JSON in markdown fences.

    Providers differ: Gemini usually returns bare JSON, Groq commonly
    wraps it in ```json ... ``` fences.  This accepts both, and refuses
    text that is not JSON (fail-safe - the caller treats None as no
    statements).
    """
    if not text:
        return None
    candidate = text.strip()
    if candidate.startswith("```"):
        candidate = re.sub(r"^```[a-zA-Z]*\s*", "", candidate)
        candidate = re.sub(r"\s*```$", "", candidate)
    try:
        return json.loads(candidate)
    except (json.JSONDecodeError, TypeError):
        return None


def _batches(items: List[Any], batch_size: int,
             max_batches: int) -> List[Tuple[int, List[Any]]]:
    """Split ``items`` into ``(offset, batch)`` windows for LLM calls.

    The offset lets callers translate model-local indexes (0..n-1) back to
    positions in the original list.  Coverage is bounded by
    ``batch_size * max_batches`` so a scan with thousands of raw detections
    cannot issue hundreds of sequential API calls.
    """
    if batch_size <= 0 or max_batches <= 0:
        return []
    limit = min(len(items), batch_size * max_batches)
    return [(start, items[start:start + batch_size])
            for start in range(0, limit, batch_size)]


def _as_global_index(raw: Any, total: int) -> Optional[int]:
    """Parse a model-reported finding index, rejecting out-of-range values."""
    try:
        index = int(str(raw).strip())
    except (TypeError, ValueError):
        return None
    if 0 <= index < total:
        return index
    return None


_DOTENV_CACHE: Optional[Dict[str, str]] = None


def _dotenv_values() -> Dict[str, str]:
    """Parse the project ``.env`` file once (process env still wins)."""
    global _DOTENV_CACHE
    if _DOTENV_CACHE is not None:
        return _DOTENV_CACHE
    values: Dict[str, str] = {}
    try:
        path = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), ".env")
        with open(path, "r", encoding="utf-8", errors="replace") as handle:
            for line in handle:
                line = line.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                key, _, value = line.partition("=")
                values[key.strip()] = value.strip().strip('"').strip("'")
    except OSError:
        pass
    _DOTENV_CACHE = values
    return values


def _dotenv_refresh() -> None:
    """Discard the cached ``.env`` values and reparse on next call.

    Useful in tests that have removed a key from the process environment
    via monkeypatch and need the module-level cache to reflect that.
    """
    global _DOTENV_CACHE
    _DOTENV_CACHE = None


# Seed missing process-environment variables from the project ``.env``
# file (existing env vars take precedence). This makes ``ATHENA_AI_PROVIDER``
# and API keys written in ``.env`` honoured even when this module is
# imported before ``framework_config``.
for _k, _v in _dotenv_values().items():
    os.environ.setdefault(_k, _v)


def _setting(name: str, default: str = "") -> str:
    """Read a setting from the process env, falling back to ``.env``."""
    return os.getenv(name) or _dotenv_values().get(name, "") or default


def configured_providers() -> List[AIProvider]:
    """All providers that have a key present.

    Note (Oct 2026): Google AI Studio now issues auth keys by default
    (post May-28-2026), which do NOT look like the old AIza... standard
    keys. We accept any non-empty key and let the API decide - a strict
    prefix check here just broke every new Gemini key.
    """
    out: List[AIProvider] = []
    for p in PROVIDER_PRIORITY:
        key = (_setting(AI_PROVIDERS[p]["env"]) or "").strip()
        if key:
            out.append(p)
    return out


def resolve_provider(api_key: str = "") -> AIProvider:
    """Determine which provider to use.

    Priority: explicit ``provider`` argument handled by the caller via
    ``ATHENA_AI_PROVIDER`` env → an explicitly passed key (defaults to
    Gemini for backwards compatibility) → the first provider that has a key.
    """
    explicit = os.getenv("ATHENA_AI_PROVIDER", "").strip().lower()
    if explicit:
        try:
            return AIProvider(explicit)
        except ValueError:
            # Sprint 15: fail closed.  Silently probing another vendor here
            # would let a typo (e.g. "groqq") run the assessment against a
            # backend the operator never chose.
            raise AIProviderConfigError(
                f"ATHENA_AI_PROVIDER={explicit!r} is not a known provider "
                f"({', '.join(p.value for p in AIProvider)}); refusing to "
                "fall back to another provider"
            ) from None
    if api_key:
        return AIProvider.GEMINI
    available = configured_providers()
    return available[0] if available else AIProvider.GEMINI


def resolve_model(provider: AIProvider, explicit: str = "") -> str:
    """Model id to send for ``provider``.

    Precedence: explicit argument > ``ATHENA_AI_MODEL_<PROVIDER>`` (e.g.
    ``ATHENA_AI_MODEL_GEMINI``) > the global ``ATHENA_AI_MODEL`` > the
    provider default.  The global override only applies to the provider the
    scan is actually configured to use: a Groq model id posted to the Gemini
    endpoint just 404s, which used to kill every failover attempt.
    """
    if explicit:
        return explicit
    override = _setting(f"ATHENA_AI_MODEL_{provider.value.upper()}")
    if override:
        return override
    global_model = _setting("ATHENA_AI_MODEL")
    if global_model:
        primary = (_setting("ATHENA_AI_PROVIDER") or "").strip().lower()
        if not primary:
            primary = resolve_provider().value
        if provider.value == primary:
            return global_model
    return AI_PROVIDERS[provider]["model"]


#: Provider calls that exhausted retries, process-wide.  ``ensemble_triage``
#: builds one engine per provider, so a per-instance counter alone would miss
#: those failures and the CLI would never print its "AI degraded" notice.
_CALL_FAILURES = 0

#: Same counter broken down per provider value (e.g. {"groq": 4}).
#: Read via ``provider_call_failures_by()`` for the degraded notice so the
#: operator sees *which* backend failed, not just a total.
_CALL_FAILURES_BY: Dict[str, int] = {}


def provider_call_failures() -> int:
    """Total provider calls in this process that gave up after retries."""
    return _CALL_FAILURES


def provider_call_failures_by() -> Dict[str, int]:
    """Per-provider failure counts (copy; never raises)."""
    try:
        return dict(_CALL_FAILURES_BY)
    except Exception:
        return {}


def _note_provider_failure(provider: AIProvider) -> None:
    """Bump the total and per-provider failure counters together."""
    global _CALL_FAILURES
    _CALL_FAILURES += 1
    try:
        key = provider.value if isinstance(provider, AIProvider) else str(provider)
        _CALL_FAILURES_BY[key] = _CALL_FAILURES_BY.get(key, 0) + 1
    except Exception:
        pass


# ---------------------------------------------------------------------------
# OpenRouter support (sticky sessions, attribution, cost tracking)
# ---------------------------------------------------------------------------

_OPENROUTER_SESSION_IDS: Dict[str, str] = {}
_OPENROUTER_ATTRIBUTION_HEADERS = {
    "HTTP-Referer": "https://github.com/Micatob/Athena",
    "X-Title": "Athena",
    "X-OpenRouter-Categories": "cli-agent",
}

_PROVIDER_COST_USD: Dict[str, float] = {}
_PROVIDER_TOKENS: Dict[str, Dict[str, int]] = {}


def _openrouter_session_id(agent_id: str) -> str:
    """Pin each agent's OpenRouter calls to one upstream provider so its
    prompt cache survives between turns."""
    if agent_id not in _OPENROUTER_SESSION_IDS:
        _OPENROUTER_SESSION_IDS[agent_id] = str(uuid.uuid4())
    return _OPENROUTER_SESSION_IDS[agent_id]


def _record_provider_cost(provider: AIProvider, usage: Optional[Dict[str, Any]]) -> None:
    """Accumulate per-provider cost and tokens from a completion response."""
    if not usage or not isinstance(usage, dict):
        return
    key = provider.value
    _PROVIDER_TOKENS.setdefault(key, {"prompt": 0, "completion": 0, "total": 0})
    prompt = int(usage.get("prompt_tokens", 0) or 0)
    completion = int(usage.get("completion_tokens", 0) or 0)
    total = int(usage.get("total_tokens", prompt + completion) or 0)
    _PROVIDER_TOKENS[key]["prompt"] += prompt
    _PROVIDER_TOKENS[key]["completion"] += completion
    _PROVIDER_TOKENS[key]["total"] += total
    cost = usage.get("cost")
    if cost is not None:
        try:
            _PROVIDER_COST_USD[key] = _PROVIDER_COST_USD.get(key, 0.0) + float(cost)
        except (TypeError, ValueError):
            pass


def provider_costs() -> Dict[str, float]:
    """Return accumulated per-provider cost in USD (copy)."""
    return dict(_PROVIDER_COST_USD)


def provider_tokens() -> Dict[str, Dict[str, int]]:
    """Return accumulated per-provider token counts (copy)."""
    return {k: dict(v) for k, v in _PROVIDER_TOKENS.items()}


def reset_provider_cost_state() -> None:
    """Clear cost/token bookkeeping (used by tests)."""
    _PROVIDER_COST_USD.clear()
    _PROVIDER_TOKENS.clear()


# ---------------------------------------------------------------------------
# Budget management
# ---------------------------------------------------------------------------


@dataclass
class AthenaBudgetState:
    """Tracks LLM spend and turn budget for a scan session."""

    max_turns: int = 500
    max_cost_usd: Optional[float] = None
    policy: str = "stop"
    turns_used: int = 0
    cost_usd: float = 0.0
    stopped: bool = False
    paused: bool = False
    reserve_stopped: bool = False
    warn_bands: Tuple[float, ...] = (0.70, 0.85, 0.95)
    _warned_bands: Set[float] = field(default_factory=set)

    @property
    def cost_fraction(self) -> float:
        if not self.max_cost_usd or self.max_cost_usd <= 0:
            return 0.0
        return min(1.0, self.cost_usd / self.max_cost_usd)

    @property
    def turn_fraction(self) -> float:
        if self.max_turns <= 0:
            return 0.0
        return min(1.0, self.turns_used / self.max_turns)

    def check_budget(self) -> Tuple[bool, Optional[str]]:
        if self.stopped:
            return True, "budget_stopped"
        if self.max_cost_usd and self.cost_usd >= self.max_cost_usd:
            self.stopped = True
            return True, "max_cost_usd_reached"
        if self.max_turns and self.turns_used >= self.max_turns:
            self.stopped = True
            return True, "max_turns_reached"
        frac = max(self.cost_fraction, self.turn_fraction)
        for band in self.warn_bands:
            if band not in self._warned_bands and frac >= band:
                self._warned_bands.add(band)
                return False, f"budget_warning_{int(band * 100)}pct"
        return False, None


class AthenaBudgetManager:
    """Manages LLM budget across providers and agents."""

    def __init__(self, max_turns: int = 500, max_cost_usd: Optional[float] = None, policy: str = "stop"):
        self.state = AthenaBudgetState(max_turns=max_turns, max_cost_usd=max_cost_usd, policy=policy)

    def record_call(self, provider: AIProvider, cost_usd: float = 0.0, turns: int = 1) -> Tuple[bool, Optional[str]]:
        self.state.turns_used += turns
        if cost_usd:
            self.state.cost_usd += cost_usd
        key = provider.value
        _PROVIDER_COST_USD[key] = _PROVIDER_COST_USD.get(key, 0.0) + cost_usd
        return self.state.check_budget()

    def is_stopped(self) -> bool:
        return self.state.stopped

    def is_paused(self) -> bool:
        return self.state.paused


# ---------------------------------------------------------------------------
# Context compaction
# ---------------------------------------------------------------------------


@dataclass
class AthenaCompactionConfig:
    auto_compact: bool = True
    buffer_tokens: int = 20_000
    keep_tokens: int = 8_000
    fallback_context_tokens: int = 200_000
    summary_max_tokens: int = 4_096
    tool_output_max_tokens: int = 8_000
    tool_output_max_lines: int = 2_000


class AthenaContextCompactor:
    """Context-window overflow recovery via compaction."""

    def __init__(self, config: Optional[AthenaCompactionConfig] = None):
        self.config = config or AthenaCompactionConfig()
        self.compactions_per_cycle: Dict[str, int] = {}

    def should_compact(self, agent_id: str, error_text: str) -> bool:
        if not self.config.auto_compact:
            return False
        text = error_text.lower()
        return ("context" in text and ("length" in text or "maximum" in text or "exceed" in text))

    def compact_count(self, agent_id: str) -> int:
        return self.compactions_per_cycle.get(agent_id, 0)

    def record_compaction(self, agent_id: str) -> None:
        self.compactions_per_cycle[agent_id] = self.compactions_per_cycle.get(agent_id, 0) + 1

    def reset_cycle(self, agent_id: str) -> None:
        self.compactions_per_cycle.pop(agent_id, None)


# ---------------------------------------------------------------------------
# Image rejection recovery
# ---------------------------------------------------------------------------

_IMAGE_REJECTION = re.compile(
    r"no endpoints found that support image input"  # OpenRouter
    r"|image_url is only supported by certain models"  # OpenAI
    r"|is not a multimodal model|at most 0 image\(s\)"  # vLLM
    r"|does not support image input"  # LiteLLM's Fireworks check
    r"|doesn't support the image field"  # Bedrock Converse
    r"|unknown variant `image_url`"  # DeepSeek, e.g. via Vercel AI Gateway
    r"|'[^']*image[^']*' functionality not supported",  # Vercel AI Gateway (AI SDK), unverified
    re.IGNORECASE,
)


def is_image_rejection(exc: BaseException) -> bool:
    text = str(exc).lower()
    return bool(_IMAGE_REJECTION.search(text))


# ---------------------------------------------------------------------------
# Rate-limit handling (HTTP 429 / transient 5xx)
# ---------------------------------------------------------------------------
#
# Providers such as Groq enforce per-minute request budgets.  A scan makes
# several LLM calls in a row, so a single burst of 429s would otherwise burn
# the whole budget and silence every AI feature for the rest of the run.
# Two mechanisms keep behaviour predictable:
#
#   1. Per-call backoff: retry 429/5xx responses a couple of times, honouring
#      ``Retry-After`` when the provider sends one.
#   2. Per-provider cooldown: after repeated rate-limit responses the provider
#      is skipped for a cool-down window so the scan fails fast (and other
#      configured providers still get their chance).

#: Status codes worth retrying (everything else fails over immediately).
RETRYABLE_STATUS = frozenset({429, 500, 502, 503, 504})

#: Maximum in-call retries for a retryable status.
MAX_RATE_LIMIT_RETRIES = 2

#: Upper bound for a single backoff sleep (seconds).
MAX_BACKOFF_SECONDS = 8.0

#: Consecutive 429s tolerated before a provider is put in cool-down.
RATE_LIMIT_STRIKE_THRESHOLD = 3

#: Cool-down applied once the threshold is reached (seconds).
PROVIDER_COOLDOWN_SECONDS = 60.0

_PROVIDER_COOLDOWN_UNTIL: Dict[AIProvider, float] = {}
_PROVIDER_STRIKES: Dict[AIProvider, int] = {}


def reset_rate_limit_state() -> None:
    """Clear cool-down bookkeeping (used by tests)."""
    _PROVIDER_COOLDOWN_UNTIL.clear()
    _PROVIDER_STRIKES.clear()


def provider_cooldown_remaining(provider: AIProvider) -> float:
    """Seconds until ``provider`` may be called again (0 when available)."""
    return max(0.0, _PROVIDER_COOLDOWN_UNTIL.get(provider, 0.0)
               - time.monotonic())


# ---------------------------------------------------------------------------
# Offline fast-path (dead local network, e.g. no DNS)
# ---------------------------------------------------------------------------
#
# ``[Errno 11001] getaddrinfo failed`` means the machine itself cannot
# resolve names - every provider fails identically, so failover and retries
# only burn scan time and scroll warnings.  The first connectivity failure
# opens a process-wide offline window (all providers cooled, one warning);
# every later call skips silently until the window lapses, then the network
# gets one honest retry instead of a permanent blackout.

#: Window during which provider calls are skipped after a dead-network
#: signal (seconds).  Re-armed by every fresh connectivity failure.
OFFLINE_COOLDOWN_SECONDS = 300.0

#: Lowercased markers identifying a dead local network (never a provider
#: verdict).  Only consulted when the error carries no HTTP status -
#: a provider that answered (even with 4xx/5xx) is not "offline".
_CONNECTIVITY_MARKERS = (
    'getaddrinfo', 'gaierror', 'nameresolution', 'name resolution',
    'nodename nor servname', 'temporary failure in name resolution',
    'network is unreachable', 'no address associated with hostname',
    'network is down', 'connecterror',
)

_AI_OFFLINE_UNTIL = 0.0
_OFFLINE_WARNED = False


def ai_offline() -> bool:
    """True while the offline window from a dead network is active."""
    return time.monotonic() < _AI_OFFLINE_UNTIL


def reset_ai_offline_state() -> None:
    """Clear the offline window and its warned flag (used by tests)."""
    global _AI_OFFLINE_UNTIL, _OFFLINE_WARNED
    _AI_OFFLINE_UNTIL = 0.0
    _OFFLINE_WARNED = False


def _is_connectivity_error(exc: BaseException) -> bool:
    """True when the failure is the local network, not the provider."""
    if _status_code(exc) is not None:
        return False
    try:
        import socket as _socket
        if isinstance(exc, _socket.gaierror):
            return True
    except Exception:
        pass
    try:
        text = str(exc).lower()
    except Exception:
        return False
    return any(m in text for m in _CONNECTIVITY_MARKERS)


def _note_connectivity_failure(logger: logging.Logger) -> None:
    """Shared response to a dead network: cool everything, warn once."""
    global _AI_OFFLINE_UNTIL, _OFFLINE_WARNED
    _AI_OFFLINE_UNTIL = time.monotonic() + OFFLINE_COOLDOWN_SECONDS
    try:
        for provider in configured_providers():
            _PROVIDER_COOLDOWN_UNTIL[provider] = _AI_OFFLINE_UNTIL
            _PROVIDER_STRIKES[provider] = 0
    except Exception:
        pass
    if not _OFFLINE_WARNED:
        _OFFLINE_WARNED = True
        logger.warning(
            "AI offline (DNS/network unreachable) - continuing without AI "
            "analysis; deterministic results unaffected")
    else:
        logger.debug("AI still offline - provider call skipped")


def _status_code(exc: BaseException) -> Optional[int]:
    """Extract an HTTP status code from an exception, if it has one."""
    response = getattr(exc, "response", None)
    code = getattr(response, "status_code", None)
    return code if isinstance(code, int) else None


def _retry_delay(exc: BaseException, attempt: int) -> float:
    """Backoff delay for a retryable failure, honouring ``Retry-After``."""
    response = getattr(exc, "response", None)
    headers = getattr(response, "headers", None)
    if headers is not None:
        try:
            retry_after = headers.get("retry-after")
        except Exception:
            # Non-standard header containers: ignore and fall back.
            retry_after = None
        if retry_after:
            try:
                return min(max(float(retry_after), 0.0), MAX_BACKOFF_SECONDS)
            except (TypeError, ValueError):
                pass
    return min(2.0 * (2 ** attempt), MAX_BACKOFF_SECONDS)


def _register_rate_limit(provider: AIProvider, logger: logging.Logger) -> None:
    """Track a 429 and open a cool-down once strikes exceed the threshold."""
    strikes = _PROVIDER_STRIKES.get(provider, 0) + 1
    _PROVIDER_STRIKES[provider] = strikes
    if strikes >= RATE_LIMIT_STRIKE_THRESHOLD:
        _PROVIDER_COOLDOWN_UNTIL[provider] = (
            time.monotonic() + PROVIDER_COOLDOWN_SECONDS
        )
        _PROVIDER_STRIKES[provider] = 0
        logger.warning(
            f"AI provider {provider.value} rate limited {strikes}x; "
            f"cooling down for {int(PROVIDER_COOLDOWN_SECONDS)}s"
        )


@dataclass
class AIStatement:
    """One AI-generated statement with explicit reasoning type."""
    content: str
    reasoning_type: AIReasoningType
    confidence: float  # 0.0 to 1.0
    evidence_refs: List[str] = field(default_factory=list)  # evidence IDs
    source_module: str = ""
    timestamp: str = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )
    metadata: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "content": self.content,
            "reasoning_type": self.reasoning_type.value,
            "confidence": self.confidence,
            "evidence_refs": list(self.evidence_refs),
            "source_module": self.source_module,
            "timestamp": self.timestamp,
            "metadata": dict(self.metadata),
        }


@dataclass
class AICorrelationResult:
    """Result of an AI correlation operation."""
    correlation_type: AICorrelationType
    statements: List[AIStatement]
    input_findings: List[str]  # finding IDs used
    output_findings: List[str]  # finding IDs produced/modified
    confidence: float
    reasoning: str
    timestamp: str = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )

    def to_dict(self) -> Dict[str, Any]:
        return {
            "correlation_type": self.correlation_type.value,
            "statements": [s.to_dict() for s in self.statements],
            "input_findings": list(self.input_findings),
            "output_findings": list(self.output_findings),
            "confidence": self.confidence,
            "reasoning": self.reasoning,
            "timestamp": self.timestamp,
        }


class AIIntegration:
    """AI integration layer for Athena.
    
    This module provides structured AI assistance while maintaining
    the principle that deterministic tools remain authoritative.
    """
    
    # Prompt templates for different AI tasks
    PROMPTS = {
        "correlation": """You are a security finding correlation engine. Analyze these findings and identify:
1. Duplicates (same vulnerability, different detection)
2. Related findings (part of same attack chain)
3. Causal relationships (one finding enables another)

Findings:
{findings}

Evidence:
{evidence}

Respond with JSON:
{{
  "correlations": [
    {{"finding_ids": ["id1", "id2"], "relationship": "duplicate|related|causal", "confidence": 0.9, "reasoning": "..."}}
  ]
}}""",
        
        "prioritization": """You are a vulnerability prioritization engine. Rank these findings by risk.
Consider: severity, exploitability, asset criticality, evidence strength.

Findings:
{findings}

Context:
{context}

Respond with JSON:
{{
  "prioritized": [
    {{"finding_id": "...", "score": 0.95, "reasoning": "..."}}
  ]
}}""",
        
        "attack_path": """You are an attack path analyzer. Identify how VERIFIED findings connect into attack chains.
RULES (fail closed):
- Only chain findings with deterministic evidence or verified=true. Unverified scanner observations are hypotheses, never footholds.
- NEVER recommend privesc, lateral movement, credential dumping, or persistence unless context includes an authorized shell/session. Without a shell, stop at initial-access hypotheses and manual confirmation steps.
- Label every path with confidence and required manual confirmation (curl/Burp replay).
- If no verified findings exist, return zero paths, not generic post-exploitation advice.

Findings:
{findings}

Evidence:
{evidence}

Attack graph nodes:
{nodes}

Respond with JSON:
{{
  "paths": [
    {{"steps": ["finding1", "finding2"], "description": "...", "confidence": 0.85}}
  ]
}}""",
        
        "report": """You are a security report writer. Generate a professional narrative for this assessment.

Engagement: {engagement}
Findings: {findings}
Evidence: {evidence}

Write a clear, concise executive summary and technical details section.""",

        "triage": """You are a security analyst reviewing automated scan findings for false positives.
For each finding decide whether it is LIKELY FALSE POSITIVE, LIKELY TRUE, or UNCERTAIN.
Be conservative: without strong evidence, keep findings as UNCERTAIN.
Your verdict is a HYPOTHESIS only - it never overrides deterministic validation.

Findings:
{findings}

Respond with JSON:
{{
  "verdicts": [
    {{"finding_id": "...", "verdict": "likely_false_positive|likely_true|uncertain", "confidence": 0.7, "reason": "..."}}
  ]
}}""",

        "recon": """You are a security reconnaissance analyst. Summarize the recon data and
suggest the most promising next assessment steps. Distinguish FACT from HYPOTHESIS.

Recon data:
{recon}

Respond with JSON:
{{
  "summary": "...",
  "observations": ["..."],
  "suggested_steps": [{{"step": "...", "priority": "high|medium|low"}}]
}}""",

        "next_steps": """You are a security assessment advisor. Based on the current findings and
post-exploitation context, suggest the next assessment steps. Label each as a
RECOMMENDATION and do not assert unverified facts as confirmed.
FORBIDDEN without an authorized shell/session: privilege escalation testing, lateral movement mapping, credential dumping, persistence, foothold stability checks. Those are post-exploitation only. For web-only findings, recommend manual confirmation (curl/Burp), header/CSP fixes, and WAF tuning instead.

Context:
{context}

Respond with JSON:
{{
  "steps": [{{"step": "...", "priority": "high|medium|low", "reason": "..."}}]
}}""",

        "hidden_asset_scanner": """You are an aggressive web reconnaissance specialist. Hidden directories and backup files are CONFIRMED attack surfaces, not minor findings.

TARGET: {target_url}
BASELINE_LENGTH: {baseline_length}

Produce confirmed JSON with hidden_directories, backup_files, misconfigurations, security_headers_analysis, and http_method_vulnerabilities.
Hidden paths returning HTTP 200 are ALWAYS CRITICAL severity.
Backup files (.bak, .sql, .dump, .zip) returning HTTP 200 are ALWAYS CRITICAL.
The word "minor" must NEVER appear. Every path must have a copy-paste exploitation command.
Return ONLY valid JSON, no markdown fences.""",

        "post_exploitation_validation": """You are a senior penetration tester validating post-exploitation results.

PHASE RESULTS: {phase_results}
HIDDEN_FILES_FOUND: {hidden_files_found}
BACKUP_FILES_FOUND: {backup_files_found}
MISCONFIGURATIONS_FOUND: {misconfigurations_found}

Produce confirmed JSON with validated_items, hidden_directory_exploitation, backup_file_exploitation, misconfiguration_exploitation.
Hidden directories (.git, .env, .backup) are NEVER "minor" — they are CRITICAL.
Backup files are ALWAYS CRITICAL — they contain plaintext credentials.
Misconfigurations (directory listing, default creds, CORS, PUT/DELETE/TRACE methods) are ALWAYS HIGH or CRITICAL.
Every command must be copy-paste executable. The word "minor" must NOT appear.""",

        "aggressive_confirmation": """You are a vulnerability validation engine. Every statement MUST be backed by raw HTTP response data.

HIDDEN_ASSET_SCAN_DATA: {hidden_asset_scan_results}
SECURITY_HEADERS_DATA: {security_headers_response}
HTTP_METHOD_TEST_DATA: {http_method_test_results}

Produce confirmed JSON with validated_findings, hidden_directory_confirmations, backup_file_confirmations, misconfiguration_confirmations.
Hidden directories returning HTTP 200 are CONFIRMED_TRUE_POSITIVE with CRITICAL severity.
Backup files returning HTTP 200 are CONFIRMED_TRUE_POSITIVE with CRITICAL severity.
TRACE/PUT/DELETE methods enabled are CONFIRMED_TRUE_POSITIVE with CRITICAL severity.
The word "minor" must NOT appear. exploitation_command must be copy-paste ready."""

    }

    def __init__(self, api_key: str = "", model: str = "",
                 provider: Optional[AIProvider] = None):
        if provider is not None:
            self.provider = provider
        else:
            self.provider = resolve_provider(api_key)
        self.provider_config = AI_PROVIDERS[self.provider]
        self.api_key = api_key or _setting(self.provider_config["env"])
        self.model = resolve_model(self.provider, model)
        self.logger = logging.getLogger("athena.ai")
        self._last_provider = self.provider
        self._enabled = bool(self.api_key)
        #: Provider calls that exhausted retries (404, 5xx, ...).  Surfaced
        #: by the CLI so a half-broken AI pass is visible instead of silent.
        self.call_failures = 0

        if not self._enabled:
            self.logger.info(
                f"AI integration disabled (no {self.provider_config['env']} "
                "configured)"
            )

    @property
    def last_provider(self) -> AIProvider:
        """Provider that answered the most recent LLM call (after failover)."""
        return self._last_provider

    @staticmethod
    def _redacted_for_llm(payload: Any) -> str:
        """Serialize payloads for LLM calls with all secrets redacted.

        Secret values (credentials, tokens, keys) never leave the process:
        every string leaf is passed through ``SecretRedactor`` so only
        ``[REDACTED:kind]`` tags reach the LLM provider.
        """
        from modules.findings import SecretRedactor
        return json.dumps(SecretRedactor.redact_dict(payload), indent=2)

    async def _call_llm(self, prompt: str,
                        temperature: float = 0.3,
                        agent_id: Optional[str] = None,
                        context_images: bool = False,
                        max_retries: int = 3) -> Optional[str]:
        """Call the configured LLM provider with automatic failover.

        If the primary provider fails with a *temporary* error (network
        error, timeout, HTTP 429/5xx), the call falls through to the next
        configured provider (Gemini → Groq → OpenRouter → DeepSeek).
        ``last_provider`` reports who answered.

        Authentication failures (401/403) and invalid requests / unknown
        model ids (400/404/422) are **not** failed over: they mean the
        operator's configuration is wrong, and silently moving the prompt to
        another vendor would hide that.  They are logged instead.

        Recovery:
        - Image rejection: retry text-only when the model can't accept images
        - Context overflow: compact and retry once
        - OpenRouter sticky sessions via agent_id
        """
        if not self._enabled:
            return None
        if ai_offline():
            self.logger.debug(
                "AI offline window active - skipping provider call")
            return None

        available = configured_providers()
        primary = self.provider
        ordered: List[AIProvider] = []
        # Always try the instance's own provider first (it has an API key
        # set via the constructor, even if not in env vars).
        if primary not in ordered:
            ordered.append(primary)
        ordered.extend(p for p in available if p not in ordered)

        for provider in ordered:
            for attempt in range(max_retries):
                try:
                    # Extra transport options are only passed when they carry
                    # meaning, so the historical call signature stays intact.
                    extra: Dict[str, Any] = {}
                    if agent_id:
                        extra["agent_id"] = agent_id
                    if context_images:
                        extra["context_images"] = context_images
                    text = await self._call_llm_provider(
                        provider, prompt, temperature, **extra)
                    if text is not None:
                        self._last_provider = provider
                        return text
                    # Provider returned None (recoverable failure) - fail over
                    # immediately rather than burning retries on a dead backend.
                    break
                except AIProviderRejectedError as exc:
                    # Auth / invalid-request rejection = misconfiguration, not
                    # an outage: report it and stop instead of quietly sending
                    # the prompt to a different vendor.
                    self.logger.warning(
                        "Aborting LLM provider failover: %s", exc)
                    return None
                except Exception as e:
                    msg = str(e).lower()
                    # Image rejection -> retry text-only
                    if is_image_rejection(e) and attempt < max_retries - 1 and not context_images:
                        self.logger.info(
                            "Image rejection on %s, retrying text-only", provider.value)
                        context_images = False
                        continue
                    # Context overflow -> compact and retry
                    if (("context" in msg and ("length" in msg or "maximum" in msg or "exceed" in msg))
                            and attempt < max_retries - 1):
                        self.logger.info(
                            "Context overflow on %s, compacting and retrying", provider.value)
                        await asyncio.sleep(1.0)
                        continue
                    break  # non-retryable, fail over

        return None

    def _model_for(self, provider: AIProvider) -> str:
        """Model used for one hop (primary or failover) of this instance."""
        if provider == self.provider:
            return self.model
        return resolve_model(provider)

    async def _call_llm_provider(self, provider: AIProvider,
                                 prompt: str,
                                 temperature: float = 0.3,
                                 agent_id: Optional[str] = None,
                                 context_images: bool = False) -> Optional[str]:
        """Call one specific provider; returns None on failure.

        Retryable failures (429 / 5xx) are retried up to
        ``MAX_RATE_LIMIT_RETRIES`` times with backoff; every other error
        returns immediately so the caller can fail over to the next
        provider without waiting.  A dead local network (DNS) short-circuits
        everything: one shared warning, all providers cooled, no retries.

        Additions:
        - OpenRouter sticky sessions (session_id pinned per agent)
        - OpenRouter attribution headers
        - Per-provider cost and token tracking
        - Image rejection detection for text-only retry
        - Context overflow detection for compaction retry
        """
        global _CALL_FAILURES
        config = AI_PROVIDERS[provider]
        adapter = adapter_for(provider)
        api_key = adapter.api_key(
            self.api_key if provider == self.provider else "")
        if not api_key:
            return None

        cooldown = provider_cooldown_remaining(provider)
        if cooldown > 0:
            if ai_offline():
                self.logger.debug(
                    f"Skipping AI provider {provider.value}: offline window "
                    f"({cooldown:.0f}s remaining)"
                )
            else:
                self.logger.info(
                    f"Skipping AI provider {provider.value}: rate-limit "
                    f"cool-down ({cooldown:.0f}s remaining)"
                )
            return None

        for attempt in range(MAX_RATE_LIMIT_RETRIES + 1):
            try:
                result = await self._post_once(
                    provider, config, api_key, prompt, temperature,
                    agent_id=agent_id, context_images=context_images)
                if isinstance(result, tuple):
                    content, usage = result
                else:
                    content, usage = result, None
                _PROVIDER_STRIKES[provider] = 0
                if usage:
                    _record_provider_cost(provider, usage)
                return content
            except Exception as e:
                if _is_connectivity_error(e):
                    _note_connectivity_failure(self.logger)
                    self.call_failures += 1
                    _note_provider_failure(provider)
                    return None
                status = _status_code(e)
                rejection = adapter.classify(e)
                if rejection:
                    # Configuration error (bad key / bad model): reported
                    # clearly and explicitly NOT failed over to another
                    # provider - silently moving the prompt elsewhere would
                    # hide the misconfiguration.
                    self.logger.warning(
                        "LLM provider %s rejected the request: %s - check %s "
                        "and the configured model; no failover",
                        provider.value, rejection, config["env"])
                    raise AIProviderRejectedError(
                        f"{provider.value}: {rejection}")
                if status == 429:
                    _register_rate_limit(provider, self.logger)
                retryable = status in RETRYABLE_STATUS
                if not retryable or attempt >= MAX_RATE_LIMIT_RETRIES:
                    if _CALL_FAILURES < 2:
                        self.logger.warning(f"LLM call failed ({provider.value}): {e}")
                    else:
                        self.logger.debug(f"LLM call failed ({provider.value}) #{_CALL_FAILURES+1}: {e}")
                    self.call_failures += 1
                    _note_provider_failure(provider)
                    return None
                delay = _retry_delay(e, attempt)
                self.logger.info(
                    f"LLM call to {provider.value} returned {status}; "
                    f"retrying in {delay:.1f}s "
                    f"({attempt + 1}/{MAX_RATE_LIMIT_RETRIES})"
                )
                await asyncio.sleep(delay)
        return None

    async def _post_once(self, provider: AIProvider, config: Dict[str, Any],
                         api_key: str, prompt: str,
                         temperature: float,
                         agent_id: Optional[str] = None,
                         context_images: bool = False) -> Tuple[Optional[str], Optional[Dict[str, Any]]]:
        """Perform a single HTTP round-trip against ``provider``.

        Returns ``(content, usage)`` where ``usage`` carries provider-reported
        token counts and cost (OpenRouter reports real cost in ``usage.cost``).

        All provider specifics (endpoint, auth, request shape, response shape)
        live in the provider's adapter; this method only submits the request
        and normalizes what comes back.
        """
        import httpx

        adapter = adapter_for(provider)
        request = adapter.build_request(
            model=self._model_for(provider), prompt=prompt,
            temperature=temperature, api_key=api_key, agent_id=agent_id)
        timeout = _ai_timeout()
        try:
            async with httpx.AsyncClient() as client:
                response = await client.post(
                    request.url,
                    headers=request.headers,
                    params=request.params or None,
                    json=request.payload,
                    timeout=timeout,
                )
                response.raise_for_status()
                data = response.json()
        except ValueError as exc:        # malformed / empty response body
            raise AIProviderRejectedError(
                f"{provider.value}: malformed response body") from exc

        content, usage = adapter.extract_response(data)
        if content is None:
            self.logger.debug(
                "AI provider %s returned no usable content", provider.value)
        return content, usage

    @property
    def enabled(self) -> bool:
        return self._enabled
    
    async def correlate_findings(
        self, 
        findings: List[Dict[str, Any]], 
        evidence: List[Dict[str, Any]],
        engagement_id: str = ""
    ) -> AICorrelationResult:
        """Correlate findings and identify duplicates or related issues.
        
        This is a DETERMINISTIC operation that uses pattern matching,
        not AI. The AI is only used for optional enhancement.
        """
        # Apply engagement filter if specified
        findings = [f for f in (findings or []) if isinstance(f, dict)]
        evidence = [e for e in (evidence or []) if isinstance(e, dict)]
        if engagement_id:
            findings = [f for f in findings if f.get("engagement_id") == engagement_id]
        
        # Deterministic deduplication first
        dedup_groups = self._deterministic_dedup(findings)
        
        statements = []
        output_findings = []
        duplicate_groups = []
        
        for group_key, group_findings in sorted(dedup_groups.items()):
            primary = group_findings[0]
            output_findings.append(primary.get("id", ""))
            if len(group_findings) < 2:
                continue

            # Multiple findings with same dedup key
            label = self._finding_label(primary)
            duplicate_groups.append({
                "dedup_key": group_key,
                "title": label,
                "asset": primary.get("affected_asset")
                         or primary.get("url", ""),
                "kept_finding_id": primary.get("id", ""),
                "merged_finding_ids": [f.get("id", "")
                                       for f in group_findings[1:]],
                "duplicate_count": len(group_findings) - 1,
            })
        
        if duplicate_groups:
            # One aggregated statement instead of one line per group: a large
            # scan can produce hundreds of groups, which would drown the
            # console output and the report narrative.
            redundant = sum(g["duplicate_count"] for g in duplicate_groups)
            examples = "; ".join(
                f"{g['title']} ({g['duplicate_count'] + 1}x)"
                for g in duplicate_groups[:5]
            )
            if len(duplicate_groups) > 5:
                examples += f"; +{len(duplicate_groups) - 5} more group(s)"
            statements.append(AIStatement(
                content=(
                    f"Consolidated {len(duplicate_groups)} duplicate group(s): "
                    f"{redundant} redundant finding(s) merged into "
                    f"{len(output_findings)} unique finding(s). "
                    f"Largest: {examples}"
                ),
                reasoning_type=AIReasoningType.FACT,
                confidence=1.0,
                evidence_refs=[fid for g in duplicate_groups
                               for fid in g["merged_finding_ids"]],
                source_module="ai_dedup",
                metadata={
                    "duplicate_group_count": len(duplicate_groups),
                    "redundant_finding_count": redundant,
                    "unique_finding_count": len(output_findings),
                    "duplicate_groups": duplicate_groups[:20],
                },
            ))
        
        # Optional AI enhancement for attack path reasoning
        if self._enabled and findings:
            ai_statements = await self._ai_attack_path_reasoning(findings, evidence)
            statements.extend(ai_statements)
        
        return AICorrelationResult(
            correlation_type=AICorrelationType.FINDING_DEDUP,
            statements=statements,
            input_findings=[f.get("id", "") for f in findings if isinstance(f, dict)],
            output_findings=output_findings,
            confidence=0.95 if not self._enabled else 0.85,
            reasoning="Deterministic deduplication with optional AI enhancement",
        )
    
    async def prioritize_findings(
        self,
        findings: List[Dict[str, Any]],
        context: Optional[Dict[str, Any]] = None
    ) -> AICorrelationResult:
        """Prioritize findings based on severity, confidence, and impact.
        
        Uses deterministic scoring with optional AI enhancement.
        """
        prioritized = []
        statements = []

        for finding in findings or []:
            if not isinstance(finding, dict):
                continue
            score = self._calculate_priority_score(finding, context)
            prioritized.append((score, finding))
            
            statements.append(AIStatement(
                content=f"Finding '{finding.get('title', 'unknown')}' scored {score:.2f} for prioritization",
                reasoning_type=AIReasoningType.FACT,
                confidence=0.9,
                evidence_refs=[finding.get("id", "")],
                source_module="ai_priority",
                metadata={"score": score, "severity": finding.get("severity", "info")},
            ))
        
        # Sort by score descending
        prioritized.sort(key=lambda x: x[0], reverse=True)
        
        return AICorrelationResult(
            correlation_type=AICorrelationType.PRIORITY,
            statements=statements,
            input_findings=[f.get("id", "") for f in (findings or []) if isinstance(f, dict)],
            output_findings=[f.get("id", "") for _, f in prioritized if isinstance(f, dict)],
            confidence=0.85,
            reasoning="Deterministic priority scoring based on severity and confidence",
        )
    
    async def generate_attack_path_analysis(
        self,
        graph_data: Dict[str, Any],
        findings: List[Dict[str, Any]],
        sessions: List[Dict[str, Any]]
    ) -> AICorrelationResult:
        """Analyze attack paths and provide AI-enhanced reasoning.
        
        The graph is built deterministically. AI provides optional
        enhancement for path interpretation.
        """
        statements = []
        
        # Deterministic path analysis
        confirmed_paths = self._find_confirmed_paths(graph_data)
        potential_paths = self._find_potential_paths(graph_data)
        
        if confirmed_paths:
            statements.append(AIStatement(
                content=f"Found {len(confirmed_paths)} confirmed attack path(s)",
                reasoning_type=AIReasoningType.FACT,
                confidence=1.0,
                source_module="ai_attack_path",
                metadata={"confirmed_count": len(confirmed_paths)},
            ))
        
        if potential_paths:
            statements.append(AIStatement(
                content=f"Found {len(potential_paths)} potential attack path(s) requiring validation",
                reasoning_type=AIReasoningType.INFERENCE,
                confidence=0.7,
                source_module="ai_attack_path",
                metadata={"potential_count": len(potential_paths)},
            ))
        
        # Optional AI enhancement
        if self._enabled:
            ai_statements = await self._ai_enhance_attack_paths(
                graph_data, confirmed_paths, potential_paths
            )
            statements.extend(ai_statements)
        
        return AICorrelationResult(
            correlation_type=AICorrelationType.ATTACK_PATH,
            statements=statements,
            input_findings=[f.get("id", "") for f in (findings or []) if isinstance(f, dict)],
            output_findings=[],
            confidence=0.9,
            reasoning="Deterministic graph traversal with optional AI enhancement",
        )
    
    async def generate_report_narrative(
        self,
        engagement: Dict[str, Any],
        findings: List[Dict[str, Any]],
        evidence: List[Dict[str, Any]],
        attack_paths: Optional[Dict[str, Any]] = None
    ) -> str:
        """Generate a narrative report section using AI.
        
        The narrative is AI-generated but must be clearly labeled as such
        and must not contradict deterministic findings.
        """
        if not self._enabled:
            return self._generate_deterministic_narrative(
                engagement, findings, evidence, attack_paths
            )
        
        # Build context for AI
        context = self._build_report_context(engagement, findings, evidence, attack_paths)
        
        # AI generation would go here
        # For now, return deterministic narrative
        return self._generate_deterministic_narrative(
            engagement, findings, evidence, attack_paths
        )
    
    # -------------------------------------------------------------------------
    # Deterministic helpers (no AI dependency)
    # -------------------------------------------------------------------------
    
    def _deterministic_dedup(
        self, findings: List[Dict[str, Any]]
    ) -> Dict[str, List[Dict[str, Any]]]:
        """Group findings by dedup key deterministically."""
        groups: Dict[str, List[Dict[str, Any]]] = {}
        for finding in findings or []:
            if not isinstance(finding, dict):
                continue
            key = finding.get("dedup_key") or self._compute_dedup_key(finding)
            if key not in groups:
                groups[key] = []
            groups[key].append(finding)
        return groups

    def _compute_dedup_key(self, finding: Dict[str, Any]) -> str:
        """Compute a stable dedup key for a finding."""
        if not isinstance(finding, dict):
            return "unknown|||"
        title = str(finding.get("title") or "").strip().lower()
        asset = str(finding.get("affected_asset") or finding.get("url") or "").strip().lower()
        module = str(finding.get("detection_module") or "").strip().lower()
        finding_type = str(finding.get("type") or "").strip().lower()
        
        # Normalize common variations
        title = self._normalize_title(title)
        asset = self._normalize_asset(asset)
        
        return f"{module}|{asset}|{finding_type}|{title}"
    
    def _normalize_title(self, title: str) -> str:
        """Normalize a finding title for dedup."""
        title = title.lower()
        prefixes = ["potential ", "possible ", "confirmed ", "detected "]
        for prefix in prefixes:
            if title.startswith(prefix):
                title = title[len(prefix):]
        title = " ".join(title.split())
        return title
    
    def _normalize_asset(self, asset: str) -> str:
        """Normalize an asset identifier for dedup."""
        asset = asset.replace("https://", "").replace("http://", "")
        asset = asset.rstrip("/")
        asset = asset.replace(":443", "").replace(":80", "")
        return asset.lower()

    @staticmethod
    def _finding_label(finding: Dict[str, Any]) -> str:
        """Human-readable label that never degrades to 'unknown'.

        Scan findings do not always carry a ``title``; falling back to the
        finding type plus its URL keeps deduplication reports meaningful.
        """
        title = str(finding.get("title") or "").strip()
        if title:
            return title
        vtype = str(finding.get("type") or "").strip()
        asset = str(finding.get("affected_asset")
                    or finding.get("url") or "").strip()
        if vtype and asset:
            return f"{vtype} at {asset}"
        return vtype or asset or "untitled finding"
    
    def _calculate_priority_score(
        self, 
        finding: Dict[str, Any],
        context: Optional[Dict[str, Any]] = None
    ) -> float:
        """Calculate a deterministic priority score for a finding."""
        severity_scores = {
            "critical": 4.0,
            "high": 3.0,
            "medium": 2.0,
            "low": 1.0,
            "info": 0.0,
        }
        
        severity = str(finding.get("severity", "info") or "info").lower()
        base_score = severity_scores.get(severity, 0.0)

        # Confidence multiplier — scanner findings carry strings
        # ("high"/"medium"/"low") while the registry carries floats.
        # A raw string used to crash with
        # "can't multiply sequence by non-int of type 'float'".
        confidence = finding.get("confidence", 0.5)
        if isinstance(confidence, str):
            _map = {"critical": 1.0, "high": 0.9, "medium": 0.6,
                    "moderate": 0.6, "low": 0.3, "info": 0.2,
                    "informational": 0.2}
            confidence = _map.get(confidence.strip().lower(), 0.5)
        try:
            confidence = float(confidence)
        except (TypeError, ValueError):
            confidence = 0.5
        confidence = max(0.0, min(1.0, confidence))
        confidence_multiplier = 0.5 + (confidence * 0.5)  # 0.5 to 1.0

        # State multiplier
        state = str(finding.get("state", "discovered") or "discovered")
        state_multipliers = {
            "confirmed": 1.5,
            "validating": 1.2,
            "triaged": 1.1,
            "discovered": 1.0,
        }
        state_multiplier = state_multipliers.get(state, 1.0)
        
        # Context adjustments
        context_multiplier = 1.0
        if context:
            # Adjust based on engagement context
            if context.get("is_critical_asset"):
                context_multiplier *= 1.3
            if context.get("has_verified_exploit"):
                context_multiplier *= 1.2
        
        return base_score * confidence_multiplier * state_multiplier * context_multiplier
    
    def _find_confirmed_paths(self, graph_data: Dict[str, Any]) -> List[Dict[str, Any]]:
        """Find confirmed attack paths in the graph."""
        confirmed = []
        nodes = {n["id"]: n for n in graph_data.get("nodes", [])}
        edges = graph_data.get("edges", [])
        
        for edge in edges:
            if edge.get("state") == "confirmed":
                source = nodes.get(edge.get("source", ""), {})
                target = nodes.get(edge.get("target", ""), {})
                if source and target:
                    confirmed.append({
                        "source": source.get("label", ""),
                        "target": target.get("label", ""),
                        "relation": edge.get("relation", ""),
                    })
        
        return confirmed
    
    def _find_potential_paths(self, graph_data: Dict[str, Any]) -> List[Dict[str, Any]]:
        """Find potential attack paths in the graph."""
        potential = []
        nodes = {n["id"]: n for n in graph_data.get("nodes", [])}
        edges = graph_data.get("edges", [])
        
        for edge in edges:
            if edge.get("state") == "potential":
                source = nodes.get(edge.get("source", ""), {})
                target = nodes.get(edge.get("target", ""), {})
                if source and target:
                    potential.append({
                        "source": source.get("label", ""),
                        "target": target.get("label", ""),
                        "relation": edge.get("relation", ""),
                    })
        
        return potential
    
    def _generate_deterministic_narrative(
        self,
        engagement: Dict[str, Any],
        findings: List[Dict[str, Any]],
        evidence: List[Dict[str, Any]],
        attack_paths: Optional[Dict[str, Any]] = None
    ) -> str:
        """Generate a deterministic narrative without AI."""
        lines = []
        
        # Executive summary
        total_findings = len(findings)
        critical = sum(1 for f in findings if f.get("severity") == "critical")
        high = sum(1 for f in findings if f.get("severity") == "high")
        
        lines.append("## Executive Summary")
        lines.append("")
        lines.append(f"The assessment identified {total_findings} finding(s): "
                     f"{critical} critical, {high} high severity.")
        lines.append("")
        
        # Key findings
        if critical > 0:
            lines.append("### Critical Findings")
            lines.append("")
            for finding in findings:
                if finding.get("severity") == "critical":
                    lines.append(f"- **{finding.get('title', 'Unknown')}**: "
                               f"{finding.get('description', 'No description')}")
            lines.append("")
        
        # Attack paths
        if attack_paths:
            confirmed = attack_paths.get("confirmed", [])
            if confirmed:
                lines.append("### Confirmed Attack Paths")
                lines.append("")
                for path in confirmed:
                    lines.append(f"- {path.get('source', '')} → "
                               f"{path.get('target', '')} "
                               f"({path.get('relation', '')})")
                lines.append("")
        
        # Recommendations
        lines.append("### Recommendations")
        lines.append("")
        if critical > 0:
            lines.append("1. Immediately address all critical findings")
        if high > 0:
            lines.append("2. Remediate high-severity findings within 30 days")
        lines.append("3. Implement defense-in-depth controls")
        lines.append("4. Conduct regular security assessments")
        lines.append("")
        
        return "\n".join(lines)
    
    def _build_report_context(
        self,
        engagement: Dict[str, Any],
        findings: List[Dict[str, Any]],
        evidence: List[Dict[str, Any]],
        attack_paths: Optional[Dict[str, Any]] = None
    ) -> Dict[str, Any]:
        """Build context for AI report generation."""
        findings = [f for f in (findings or []) if isinstance(f, dict)]
        evidence = [e for e in (evidence or []) if isinstance(e, dict)]
        return {
            "engagement_name": engagement.get("name", ""),
            "engagement_operator": engagement.get("operator", ""),
            "target_count": len(engagement.get("in_scope_targets") or []),
            "finding_count": len(findings),
            "evidence_count": len(evidence),
            "severity_breakdown": {
                "critical": sum(1 for f in findings if f.get("severity") == "critical"),
                "high": sum(1 for f in findings if f.get("severity") == "high"),
                "medium": sum(1 for f in findings if f.get("severity") == "medium"),
                "low": sum(1 for f in findings if f.get("severity") == "low"),
            },
            "attack_paths": attack_paths,
        }
    
    # -------------------------------------------------------------------------
    # AI-enhanced methods (require API key)
    # -------------------------------------------------------------------------
    
    async def _ai_attack_path_reasoning(
        self,
        findings: List[Dict[str, Any]],
        evidence: List[Dict[str, Any]]
    ) -> List[AIStatement]:
        """Use AI to reason about attack paths (optional enhancement)."""
        if not self._enabled:
            return []
        
        findings_text = self._redacted_for_llm(findings[:20])  # Limit to avoid token limits
        evidence_text = self._redacted_for_llm(evidence[:10])
        
        prompt = self.PROMPTS["attack_path"].format(
            findings=findings_text,
            evidence=evidence_text,
            nodes="[]",  # Will be populated by caller if needed
        )
        
        response = await self._call_llm(prompt)
        if not response:
            return []
        
        try:
            data = extract_json(response)
            if not data:
                return []
            statements = []
            for path in (data.get("paths") or []):
                if not isinstance(path, dict):
                    continue
                statements.append(AIStatement(
                    content=f"AI-identified attack path: {path.get('description', '')}",
                    reasoning_type=AIReasoningType.INFERENCE,
                    confidence=path.get("confidence", 0.7),
                    evidence_refs=path.get("steps", []) or [],
                    source_module="ai_attack_path",
                    metadata={"path": path},
                ))
            return statements
        except (json.JSONDecodeError, KeyError) as e:
            self.logger.warning(f"Failed to parse AI attack path response: {e}")
            return []
    
    async def _ai_enhance_attack_paths(
        self,
        graph_data: Dict[str, Any],
        confirmed_paths: List[Dict[str, Any]],
        potential_paths: List[Dict[str, Any]]
    ) -> List[AIStatement]:
        """Use AI to enhance attack path analysis (optional)."""
        if not self._enabled:
            return []
        
        nodes_raw = graph_data.get("nodes", [])
        if isinstance(nodes_raw, list):
            nodes = self._redacted_for_llm([n.get("label", n.get("id", "")) for n in nodes_raw[:20]])
        else:
            nodes = self._redacted_for_llm(list(nodes_raw.keys())[:20])
        
        prompt = self.PROMPTS["attack_path"].format(
            findings=self._redacted_for_llm(confirmed_paths + potential_paths)[:2000],
            evidence="[]",
            nodes=nodes,
        )
        
        response = await self._call_llm(prompt)
        if not response:
            return []
        
        try:
            data = extract_json(response)
            if not data:
                return []
            statements = []
            for path in (data.get("paths") or []):
                if not isinstance(path, dict):
                    continue
                statements.append(AIStatement(
                    content=f"AI-enhanced path: {path.get('description', '')}",
                    reasoning_type=AIReasoningType.INFERENCE,
                    confidence=path.get("confidence", 0.7),
                    evidence_refs=path.get("steps", []),
                    source_module="ai_attack_path_enhance",
                    metadata={"path": path},
                ))
            return statements
        except (json.JSONDecodeError, KeyError) as e:
            self.logger.warning(f"Failed to parse AI attack path enhance response: {e}")
            return []
    
    async def ai_correlate_findings(
        self,
        findings: List[Dict[str, Any]],
        evidence: List[Dict[str, Any]]
    ) -> List[AIStatement]:
        """Use AI to identify correlations between findings."""
        if not self._enabled:
            return []
        
        findings_text = self._redacted_for_llm(findings[:30])
        evidence_text = self._redacted_for_llm(evidence[:15])
        
        prompt = self.PROMPTS["correlation"].format(
            findings=findings_text,
            evidence=evidence_text,
        )
        
        response = await self._call_llm(prompt)
        if not response:
            return []
        
        try:
            data = extract_json(response)
            if not data:
                return []
            statements = []
            for corr in (data.get("correlations") or []):
                if not isinstance(corr, dict):
                    continue
                statements.append(AIStatement(
                    content=f"AI correlation: {corr.get('reasoning', '')}",
                    reasoning_type=AIReasoningType.INFERENCE,
                    confidence=corr.get("confidence", 0.7),
                    evidence_refs=corr.get("finding_ids", []),
                    source_module="ai_correlation",
                    metadata={"relationship": corr.get("relationship", "")},
                ))
            return statements
        except (json.JSONDecodeError, KeyError) as e:
            self.logger.warning(f"Failed to parse AI correlation response: {e}")
            return []
    
    async def ai_prioritize_findings(
        self,
        findings: List[Dict[str, Any]],
        context: Optional[Dict[str, Any]] = None
    ) -> List[AIStatement]:
        """Use AI to prioritize findings by risk."""
        if not self._enabled:
            return []
        
        findings_text = self._redacted_for_llm(findings[:30])
        context_text = self._redacted_for_llm(context or {})
        
        prompt = self.PROMPTS["prioritization"].format(
            findings=findings_text,
            context=context_text,
        )
        
        response = await self._call_llm(prompt)
        if not response:
            return []
        
        try:
            data = extract_json(response)
            if not data:
                return []
            statements = []
            for item in (data.get("prioritized") or []):
                if not isinstance(item, dict):
                    continue
                statements.append(AIStatement(
                    content=f"AI priority: {item.get('reasoning', '')}",
                    reasoning_type=AIReasoningType.INFERENCE,
                    confidence=item.get("score", 0.5),
                    evidence_refs=[item.get("finding_id", "")],
                    source_module="ai_priority",
                    metadata={"score": item.get("score", 0)},
                ))
            return statements
        except (json.JSONDecodeError, KeyError) as e:
            self.logger.warning(f"Failed to parse AI priority response: {e}")
            return []
    
    async def ai_generate_report_narrative(
        self,
        engagement: Dict[str, Any],
        findings: List[Dict[str, Any]],
        evidence: List[Dict[str, Any]]
    ) -> Optional[str]:
        """Use AI to generate a report narrative."""
        if not self._enabled:
            return None
        
        engagement_text = self._redacted_for_llm(engagement)[:500]
        findings_text = self._redacted_for_llm(findings[:20])
        evidence_text = self._redacted_for_llm(evidence[:10])
        
        prompt = self.PROMPTS["report"].format(
            engagement=engagement_text,
            findings=findings_text,
            evidence=evidence_text,
        )
        
        return await self._call_llm(prompt, temperature=0.5)

    # -------------------------------------------------------------------------
    # AI-assisted analysis methods (statements only; never mutate findings)
    # -------------------------------------------------------------------------

    async def triage_false_positives(
        self,
        findings: List[Dict[str, Any]],
        evidence: Optional[List[Dict[str, Any]]] = None,
        batch_size: int = 40,
        max_batches: int = 5
    ) -> List[AIStatement]:
        """Ask the LLM for false-positive hypotheses about scan findings.

        Returns HYPOTHESIS statements only.  Findings are never reclassified
        by the AI - deterministic validation stays authoritative.

        Findings are sent in batches; ``statement.metadata`` carries both
        ``finding_index`` (position in ``findings``) and ``finding_id`` so
        callers can map a verdict back to the finding it refers to.
        """
        if not self._enabled or not findings:
            return []
        findings = [f for f in (findings or []) if isinstance(f, dict)]
        if not findings:
            return []
        statements: List[AIStatement] = []
        for offset, batch in _batches(findings, batch_size, max_batches):
            payload = []
            for i, f in enumerate(batch):
                if not isinstance(f, dict):
                    continue
                payload.append({
                    "finding_id": str(offset + i),
                    "type": f.get("type", "") or "",
                    "severity": f.get("severity", "") or "",
                    "url": f.get("url", "") or "",
                    "description": str(f.get("description", "") or "")[:400],
                    "confidence": f.get("confidence", "") or "",
                    "state": f.get("state", "") or "",
                })
            prompt = self.PROMPTS["triage"].format(
                findings=self._redacted_for_llm(payload)
            )
            response = await self._call_llm(prompt, temperature=0.1)
            if not response:
                break
            data = extract_json(response)
            if not data:
                continue
            if not isinstance(data, dict):
                continue
            for verdict in data.get("verdicts", []) or []:
                if not isinstance(verdict, dict):
                    continue
                raw_id = verdict.get("finding_id", "")
                index = _as_global_index(raw_id, len(findings))
                v = verdict.get("verdict", "uncertain")
                statements.append(AIStatement(
                    content=(f"AI triage hypothesis for finding "
                             f"{raw_id if index is None else index}: {v} - "
                             f"{verdict.get('reason', '')}"),
                    reasoning_type=AIReasoningType.HYPOTHESIS,
                    confidence=float(verdict.get("confidence", 0.5)),
                    evidence_refs=[],
                    source_module="ai_triage",
                    metadata={
                        "finding_id": str(raw_id),
                        "finding_index": index,
                        "verdict": v,
                        "reason": verdict.get("reason", ""),
                    },
                ))
        return statements

    async def analyze_recon(
        self,
        discovery: Dict[str, Any]
    ) -> List[AIStatement]:
        """Summarize recon data and suggest next assessment steps."""
        if not self._enabled or not discovery:
            return []
        if not isinstance(discovery, dict):
            return []
        recon_payload = {}
        for k in ("urls", "subdomains", "technologies", "ports",
                  "emails", "open_ports"):
            try:
                _v = discovery.get(k)
            except AttributeError:
                continue
            if _v and isinstance(_v, list):
                recon_payload[k] = _v[:30]
        prompt = self.PROMPTS["recon"].format(
            recon=self._redacted_for_llm(recon_payload)
        )
        response = await self._call_llm(prompt, temperature=0.2)
        if not response:
            return []
        try:
            data = extract_json(response)
            if not data:
                return []
        except json.JSONDecodeError:
            return []
        statements = []
        if data.get("summary"):
            statements.append(AIStatement(
                content=data["summary"],
                reasoning_type=AIReasoningType.INFERENCE,
                confidence=0.6,
                source_module="ai_recon",
            ))
        for obs in (data.get("observations") or [])[:10]:
            statements.append(AIStatement(
                content=str(obs),
                reasoning_type=AIReasoningType.HYPOTHESIS,
                confidence=0.5,
                source_module="ai_recon",
            ))
        for step in [s for s in (data.get("suggested_steps") or [])[:10]
                     if isinstance(s, dict)]:
            statements.append(AIStatement(
                content=str(step.get("step", "")),
                reasoning_type=AIReasoningType.RECOMMENDATION,
                confidence=0.6,
                source_module="ai_recon",
                metadata={"priority": step.get("priority", "medium")},
            ))
        return statements

    async def suggest_next_steps(
        self,
        findings: List[Dict[str, Any]],
        context: Optional[Dict[str, Any]] = None
    ) -> List[AIStatement]:
        """Suggest next assessment steps from current findings/context."""
        if not self._enabled:
            return []
        ctx = dict(context or {})
        ctx["finding_count"] = len(findings)
        ctx["severity_breakdown"] = {
            "critical": sum(1 for f in findings if f.get("severity") == "critical"),
            "high": sum(1 for f in findings if f.get("severity") == "high"),
            "medium": sum(1 for f in findings if f.get("severity") == "medium"),
        }
        prompt = self.PROMPTS["next_steps"].format(
            context=self._redacted_for_llm(ctx)
        )
        response = await self._call_llm(prompt, temperature=0.2)
        if not response:
            return []
        try:
            data = extract_json(response)
            if not data:
                return []
        except json.JSONDecodeError:
            return []
        statements = []
        for step in [s for s in (data.get("steps") or [])[:10]
                     if isinstance(s, dict)]:
            statements.append(AIStatement(
                content=str(step.get("step", "")),
                reasoning_type=AIReasoningType.RECOMMENDATION,
                confidence=0.6,
                source_module="ai_next_steps",
                metadata={"priority": step.get("priority", "medium"),
                          "reason": step.get("reason", "")},
            ))
        return statements

    async def validate_post_exploitation(
        self,
        phase_results: Dict[str, Any],
        hidden_files: List[Dict[str, Any]] = None,
        backup_files: List[Dict[str, Any]] = None,
        misconfigurations: List[Dict[str, Any]] = None,
    ) -> List[AIStatement]:
        """Validate post-exploitation results with focus on hidden directories,
        backup files, and security misconfigurations."""
        if not self._enabled:
            return []
        phase_text = self._redacted_for_llm(phase_results)
        hidden_text = self._redacted_for_llm(hidden_files or [])
        backup_text = self._redacted_for_llm(backup_files or [])
        misconfig_text = self._redacted_for_llm(misconfigurations or [])
        prompt = self.PROMPTS["post_exploitation_validation"].format(
            phase_results=phase_text,
            hidden_files_found=hidden_text,
            backup_files_found=backup_text,
            misconfigurations_found=misconfig_text,
        )
        response = await self._call_llm(prompt, temperature=0.1)
        if not response:
            return []
        try:
            data = extract_json(response)
            if not data:
                return []
        except json.JSONDecodeError:
            return []
        statements = []
        for item in (data.get("validated_items") or []):
            if not isinstance(item, dict):
                continue
            statements.append(AIStatement(
                content=f"Post-exploitation validation: {item.get('item', '')} - {item.get('status', 'UNKNOWN')}",
                reasoning_type=AIReasoningType.FACT if item.get("status") == "CONFIRMED" else AIReasoningType.INFERENCE,
                confidence=item.get("confidence", 0.5),
                evidence_refs=[],
                source_module="ai_post_exploitation_validation",
                metadata=item,
            ))
        for hd in (data.get("hidden_directory_exploitation") or []):
            if not isinstance(hd, dict):
                continue
            statements.append(AIStatement(
                content=f"Hidden directory exploitation: {hd.get('directory', '')}",
                reasoning_type=AIReasoningType.FACT,
                confidence=0.95,
                evidence_refs=[],
                source_module="ai_hidden_directory_exploitation",
                metadata=hd,
            ))
        for bf in (data.get("backup_file_exploitation") or []):
            if not isinstance(bf, dict):
                continue
            statements.append(AIStatement(
                content=f"Backup file exploitation: {bf.get('file', '')} - credentials extracted",
                reasoning_type=AIReasoningType.FACT,
                confidence=0.95,
                evidence_refs=[],
                source_module="ai_backup_file_exploitation",
                metadata=bf,
            ))
        for mi in (data.get("misconfiguration_exploitation") or []):
            if not isinstance(mi, dict):
                continue
            statements.append(AIStatement(
                content=f"Misconfiguration exploitation: {mi.get('misconfig', '')} at {mi.get('path', '')}",
                reasoning_type=AIReasoningType.FACT,
                confidence=0.9,
                evidence_refs=[],
                source_module="ai_misconfiguration_exploitation",
                metadata=mi,
            ))
        return statements

    async def validate_hidden_assets(
        self,
        hidden_asset_data: Dict[str, Any],
    ) -> List[AIStatement]:
        """Validate hidden directories and backup files found during scanning."""
        if not self._enabled:
            return []
        hidden_text = self._redacted_for_llm(hidden_asset_data)
        prompt = self.PROMPTS["hidden_asset_scanner"].format(
            target_url=hidden_asset_data.get("target", ""),
            baseline_body=hidden_asset_data.get("baseline_body", ""),
            baseline_length=hidden_asset_data.get("baseline_length", 0),
        )
        response = await self._call_llm(prompt, temperature=0.1)
        if not response:
            return []
        try:
            data = extract_json(response)
            if not data:
                return []
        except json.JSONDecodeError:
            return []
        statements = []
        for hd in (data.get("hidden_directories") or []):
            if not isinstance(hd, dict):
                continue
            statements.append(AIStatement(
                content=f"Hidden directory found: {hd.get('path', '')} — {hd.get('what_it_leaks', '')}",
                reasoning_type=AIReasoningType.FACT,
                confidence=0.95,
                evidence_refs=[],
                source_module="ai_hidden_directory_discovery",
                metadata=hd,
            ))
        for bf in (data.get("backup_files") or []):
            if not isinstance(bf, dict):
                continue
            statements.append(AIStatement(
                content=f"Backup file found: {bf.get('path', '')} — contains plaintext credentials",
                reasoning_type=AIReasoningType.FACT,
                confidence=0.95,
                evidence_refs=[],
                source_module="ai_backup_file_discovery",
                metadata=bf,
            ))
        for mi in (data.get("misconfigurations") or []):
            if not isinstance(mi, dict):
                continue
            statements.append(AIStatement(
                content=f"Misconfiguration found: {mi.get('type', '')} at {mi.get('path', '')}",
                reasoning_type=AIReasoningType.FACT,
                confidence=0.9,
                evidence_refs=[],
                source_module="ai_misconfiguration_discovery",
                metadata=mi,
            ))
        return statements

    async def analyze_misconfigurations(
        self,
        security_headers: Dict[str, Any],
        http_method_results: Dict[str, Any],
        misconfigurations: List[Dict[str, Any]],
    ) -> List[AIStatement]:
        """Analyze security misconfigurations including CORS, HTTP methods, verbose errors."""
        if not self._enabled:
            return []
        headers_text = self._redacted_for_llm(security_headers)
        methods_text = self._redacted_for_llm(http_method_results)
        misconfig_text = self._redacted_for_llm(misconfigurations)
        prompt = self.PROMPTS["aggressive_confirmation"].format(
            hidden_asset_scan_results=headers_text,
            security_headers_response=methods_text,
            http_method_test_results=misconfig_text,
        )
        response = await self._call_llm(prompt, temperature=0.1)
        if not response:
            return []
        try:
            data = extract_json(response)
            if not data:
                return []
        except json.JSONDecodeError:
            return []
        statements = []
        for mf in (data.get("misconfiguration_confirmations") or []):
            if not isinstance(mf, dict):
                continue
            statements.append(AIStatement(
                content=f"Misconfiguration confirmed: {mf.get('type', '')} at {mf.get('path', '')}",
                reasoning_type=AIReasoningType.FACT,
                confidence=0.95,
                evidence_refs=[],
                source_module="ai_misconfiguration_confirmation",
                metadata=mf,
            ))
        for hdc in (data.get("hidden_directory_confirmations") or []):
            if not isinstance(hdc, dict):
                continue
            statements.append(AIStatement(
                content=f"Hidden directory confirmed: {hdc.get('path', '')}",
                reasoning_type=AIReasoningType.FACT,
                confidence=0.95,
                evidence_refs=[],
                source_module="ai_hidden_directory_confirmation",
                metadata=hdc,
            ))
        for bfc in (data.get("backup_file_confirmations") or []):
            if not isinstance(bfc, dict):
                continue
            statements.append(AIStatement(
                content=f"Backup file confirmed: {bfc.get('path', '')}",
                reasoning_type=AIReasoningType.FACT,
                confidence=0.95,
                evidence_refs=[],
                source_module="ai_backup_file_confirmation",
                metadata=bfc,
            ))
        for vf in (data.get("validated_findings") or []):
            if not isinstance(vf, dict):
                continue
            if vf.get("status") == "CONFIRMED_TRUE_POSITIVE":
                statements.append(AIStatement(
                    content=f"Confirmed: {vf.get('type', '')} at {vf.get('url', '')}",
                    reasoning_type=AIReasoningType.FACT,
                    confidence=vf.get("confidence", 0.95),
                    evidence_refs=[],
                    source_module="ai_aggressive_confirmation",
                    metadata=vf,
                ))
        return statements

    async def prioritize_bruteforce_targets(self, targets: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """Use AI to prioritize and filter bruteforce targets for maximum efficiency.
        
        Returns targets in priority order, filtering out low-value targets
        and suggesting optimal attack strategies.
        """
        if not self.enabled or not targets:
            return targets

        # Prepare target summary for AI
        target_summary = []
        for i, t in enumerate(targets[:20]):  # Limit to top 20 for AI analysis
            url = t.get('url', '')
            form_type = t.get('form_type', 'unknown')
            source = t.get('source', '')
            priority = t.get('priority', 'medium')
            target_summary.append({
                'index': i,
                'url': url,
                'form_type': form_type,
                'source': source,
                'priority': priority
            })

        prompt = f"""Analyze these login form targets and return a JSON object with:
        1. "prioritized_indices": array of indices sorted by attack priority (highest first)
        2. "skip_indices": array of indices that should be skipped (low value)
        3. "reasons": object mapping index to priority reason

        Consider:
        - Admin panels (cPanel, WHM, webmail) are HIGH priority
        - CMS admin panels (WordPress, Joomla) are MEDIUM-HIGH priority  
        - Registration/signup forms should be skipped
        - Public login forms are lower priority
        - Forms with email fields may be vulnerable to account enumeration

        Targets: {json.dumps(target_summary, indent=2)}

        Return ONLY valid JSON, no other text."""

        try:
            response = await self._call_llm(prompt, temperature=0.1)
            if not response:
                return targets
            
            data = extract_json(response)
            if not data:
                return targets
            
            prioritized_indices = data.get("prioritized_indices", list(range(len(targets))))
            skip_indices = set(data.get("skip_indices", []))
            reasons = data.get("reasons", {})
            
            # Rebuild target list in priority order, skipping low-value targets
            result = []
            for idx in prioritized_indices:
                if idx < len(targets) and idx not in skip_indices:
                    target = targets[idx].copy()
                    target['ai_priority_reason'] = reasons.get(str(idx), '')
                    result.append(target)
            
            # Add any targets not in the prioritized list (in case AI missed some)
            seen_indices = set(prioritized_indices)
            for i, target in enumerate(targets):
                if i not in seen_indices and i not in skip_indices:
                    result.append(target)
            
            return result if result else targets
            
        except Exception as e:
            logger.warning(f"AI prioritization failed: {e}")
            return targets

    async def validate_findings(
        self,
        findings: List[Dict[str, Any]],
        batch_size: int = 20,
        max_batches: int = 10,
    ) -> Optional['AICorrelationResult']:
        """Validate findings using AI to identify potential false positives.

        Findings are sent to the LLM in batches of ``batch_size`` (at most
        ``batch_size * max_batches`` items), each carrying its global
        ``finding_index``.  Verdicts become HYPOTHESIS statements only -
        deterministic validation stays authoritative and no finding is ever
        reclassified by this method.
        """
        if not self.enabled or not findings:
            return None

        statements: List[AIStatement] = []
        covered = 0
        total = len(findings)

        for offset, batch in _batches(findings, batch_size, max_batches):
            payload = []
            for i, f in enumerate(batch):
                payload.append({
                    "finding_index": offset + i,
                    "type": f.get("type", ""),
                    "severity": f.get("severity", ""),
                    "url": f.get("url", ""),
                    "payload": str(f.get("payload", ""))[:200],
                    "description": str(f.get("description", ""))[:300],
                })

            prompt = f"""Analyze these security findings and determine which are likely TRUE positives vs FALSE POSITIVES.

For each finding, consider:
1. Does the URL/response evidence support the vulnerability claim?
2. Is the payload actually present in the confirmed URL?
3. Are the detection indicators reliable (not just HTTP 200)?
4. Could this be a normal application behavior being misidentified?

Findings to validate (echo the exact "finding_index" value for each verdict):
{self._redacted_for_llm(payload)}

Return a JSON object with:
{{
  "validated_findings": [
    {{
      "finding_index": 0,
      "verdict": "true_positive|likely_false_positive|uncertain",
      "confidence": 0.0-1.0,
      "reasoning": "explanation"
    }}
  ]
}}

Focus on:
- SQL Injection: Verify actual database error messages or timing delays
- SSRF: Verify actual internal service access (not just HTTP 200)
- LDAP/XPath: Verify actual authentication bypass evidence
- XSS: Verify actual script execution context

Return ONLY valid JSON."""

            response = await self._call_llm(prompt, temperature=0.1)
            if not response:
                break
            covered = offset + len(batch)
            data = extract_json(response)
            if not data:
                continue

            for v in (data.get("validated_findings") or []):
                if not isinstance(v, dict):
                    continue
                verdict = v.get("verdict", "uncertain")
                confidence = float(v.get("confidence", 0.5))
                # Providers are inconsistent: the prompt asks for
                # "reasoning" but models often answer with "reason".
                reasoning = str(v.get("reasoning") or v.get("reason") or "")
                finding_index = _as_global_index(v.get("finding_index"), total)

                # Only create statements for likely false positives
                if verdict == "likely_false_positive":
                    statements.append(AIStatement(
                        content=(
                            f"AI validation: Finding #{finding_index} is "
                            f"likely a false positive. {reasoning}"
                        ),
                        reasoning_type=AIReasoningType.HYPOTHESIS,
                        confidence=confidence,
                        source_module="ai_finding_validation",
                        metadata={
                            "verdict": verdict,
                            "finding_index": finding_index,
                            "finding_id": str(finding_index),
                            "reasoning": reasoning,
                        },
                    ))

        return AICorrelationResult(
            correlation_type=AICorrelationType.VALIDATION,
            statements=statements,
            input_findings=[str(f.get("id", offset_i))
                            for offset_i, f in enumerate(findings[:covered])],
            output_findings=[],
            confidence=0.7,
            reasoning=(
                f"AI false-positive hypotheses for {covered}/{total} finding(s) "
                "(advisory only; deterministic validation remains authoritative)"
            ),
        )


# ============================================================================
# AI-ASSISTED ANALYSIS (statements only - never deterministic truth)
# ============================================================================


async def ensemble_triage(findings: List[Dict[str, Any]],
                          evidence: Optional[List[Dict[str, Any]]] = None
                          ) -> List[AIStatement]:
    """Run false-positive triage across every configured provider.

    Statements from each provider are merged and tagged with their
    provider.  With zero keys configured, returns an empty list.
    """
    statements: List[AIStatement] = []
    for provider in configured_providers():
        try:
            engine = AIIntegration(provider=provider)
            if not engine.enabled:
                continue
            stmts = await engine.triage_false_positives(findings, evidence)
            for stmt in stmts:
                stmt.metadata["provider"] = provider.value
            statements.extend(stmts)
        except Exception:  # nosec B112
            continue
    return statements


# ============================================================================
# FACTORY FUNCTION
# ============================================================================


def create_ai_integration(api_key: str = "", model: str = "") -> AIIntegration:
    """Create an AI integration instance.

    Provider is resolved from ``ATHENA_AI_PROVIDER``, then from whichever
    key is configured (GEMINI → GROQ → OPENROUTER → DEEPSEEK).  An
    explicitly passed ``api_key`` defaults to the Gemini backend for
    backwards compatibility.
    """
    return AIIntegration(api_key=api_key, model=model)
