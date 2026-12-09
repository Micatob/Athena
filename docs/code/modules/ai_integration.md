<!-- GENERATED FILE - DO NOT EDIT BY HAND.
     Regenerate: python scripts/gen_module_docs.py
     Verify:     python scripts/gen_module_docs.py --check -->

# `modules/ai_integration.py`

> Athena AI/LLM Integration Module Provides structured AI assistance for finding correlation, prioritization, attack-path reasoning, and report generation.

| Stat | Value |
|---|---|
| Source | `modules/ai_integration.py` |
| Lines | 2603 (1977 non-blank) |
| SHA-256 | `d8c82b1b9527f4463493f5820a435deaeffc186f9ff2d179320e8b5de0c79eed` |
| Classes | 16 |
| Module functions | 17 |
| Public methods | 39 |

## Athena-internal imports

- `modules.findings`

## Classes

### `AIReasoningType` (line 35)

**Bases:** `Enum`

Classification of AI-generated statements.

### `AICorrelationType` (line 43)

**Bases:** `Enum`

Types of correlation the AI can perform.

### `AIProvider` (line 53)

**Bases:** `Enum`

Supported LLM backends.  Gemini has its own shape; Groq, DeepSeek and OpenRouter are OpenAI-compatible (DeepSeek's key was previously read but never used - the call was hardcoded to Gemini).

### `AIProviderConfigError` (line 63)

**Bases:** `ValueError`

``ATHENA_AI_PROVIDER`` names a provider that does not exist.

### `AIProviderRejectedError` (line 146)

**Bases:** `RuntimeError`

A provider rejected the request (auth failure / invalid request).

### `ProviderRequest` (line 156)

Provider-agnostic description of one HTTP request.

### `ProviderAdapter` (line 165)

Uniform adapter for one AI provider.

| Method | Signature | Summary |
|---|---|---|
| `env_var` *(property)* | `def env_var(self) -> str` |  |
| `api_key` | `def api_key(self, primary_key: str='') -> str` | Resolve this provider's key (explicit key wins for the instance's own provider, otherwise the provider's env var). |
| `model` | `def model(self, explicit: str='') -> str` | Model id for this provider (explicit > per-provider > default). |
| `build_request` | `def build_request(self, model: str, prompt: str, temperature: float, api_key: str, agent_id: Optional[str]=None) -> ProviderRequest` |  |
| `extract_response` | `def extract_response(self, data: Any) -> Tuple[Optional[str], Optional[Dict[str, Any]]]` |  |
| `classify` | `def classify(self, error: BaseException) -> Optional[str]` | Reason when the failure is a non-retryable configuration error. |

### `OpenAICompatibleAdapter` (line 218)

**Bases:** `ProviderAdapter`

Groq / DeepSeek / OpenRouter: OpenAI ``/chat/completions`` shape.

| Method | Signature | Summary |
|---|---|---|
| `build_request` | `def build_request(self, model: str, prompt: str, temperature: float, api_key: str, agent_id: Optional[str]=None) -> ProviderRequest` |  |
| `extract_response` | `def extract_response(self, data: Any) -> Tuple[Optional[str], Optional[Dict[str, Any]]]` |  |

### `GeminiAdapter` (line 267)

**Bases:** `ProviderAdapter`

Google Gemini ``generateContent`` shape.

| Method | Signature | Summary |
|---|---|---|
| `build_request` | `def build_request(self, model: str, prompt: str, temperature: float, api_key: str, agent_id: Optional[str]=None) -> ProviderRequest` |  |
| `extract_response` | `def extract_response(self, data: Any) -> Tuple[Optional[str], Optional[Dict[str, Any]]]` |  |

### `AthenaBudgetState` (line 595)

Tracks LLM spend and turn budget for a scan session.

| Method | Signature | Summary |
|---|---|---|
| `cost_fraction` *(property)* | `def cost_fraction(self) -> float` |  |
| `turn_fraction` *(property)* | `def turn_fraction(self) -> float` |  |
| `check_budget` | `def check_budget(self) -> Tuple[bool, Optional[str]]` |  |

### `AthenaBudgetManager` (line 638)

Manages LLM budget across providers and agents.

| Method | Signature | Summary |
|---|---|---|
| `record_call` | `def record_call(self, provider: AIProvider, cost_usd: float=0.0, turns: int=1) -> Tuple[bool, Optional[str]]` |  |
| `is_stopped` | `def is_stopped(self) -> bool` |  |
| `is_paused` | `def is_paused(self) -> bool` |  |

### `AthenaCompactionConfig` (line 665)

### `AthenaContextCompactor` (line 675)

Context-window overflow recovery via compaction.

| Method | Signature | Summary |
|---|---|---|
| `should_compact` | `def should_compact(self, agent_id: str, error_text: str) -> bool` |  |
| `compact_count` | `def compact_count(self, agent_id: str) -> int` |  |
| `record_compaction` | `def record_compaction(self, agent_id: str) -> None` |  |
| `reset_cycle` | `def reset_cycle(self, agent_id: str) -> None` |  |

### `AIStatement` (line 883)

One AI-generated statement with explicit reasoning type.

| Method | Signature | Summary |
|---|---|---|
| `to_dict` | `def to_dict(self) -> Dict[str, Any]` |  |

### `AICorrelationResult` (line 908)

Result of an AI correlation operation.

| Method | Signature | Summary |
|---|---|---|
| `to_dict` | `def to_dict(self) -> Dict[str, Any]` |  |

### `AIIntegration` (line 932)

AI integration layer for Athena.

| Method | Signature | Summary |
|---|---|---|
| `last_provider` *(property)* | `def last_provider(self) -> AIProvider` | Provider that answered the most recent LLM call (after failover). |
| `enabled` *(property)* | `def enabled(self) -> bool` |  |
| `correlate_findings` | `async def correlate_findings(self, findings: List[Dict[str, Any]], evidence: List[Dict[str, Any]], engagement_id: str='') -> AICorrelationResult` | Correlate findings and identify duplicates or related issues. |
| `prioritize_findings` | `async def prioritize_findings(self, findings: List[Dict[str, Any]], context: Optional[Dict[str, Any]]=None) -> AICorrelationResult` | Prioritize findings based on severity, confidence, and impact. |
| `generate_attack_path_analysis` | `async def generate_attack_path_analysis(self, graph_data: Dict[str, Any], findings: List[Dict[str, Any]], sessions: List[Dict[str, Any]]) -> AICorrelationResult` | Analyze attack paths and provide AI-enhanced reasoning. |
| `generate_report_narrative` | `async def generate_report_narrative(self, engagement: Dict[str, Any], findings: List[Dict[str, Any]], evidence: List[Dict[str, Any]], attack_paths: Optional[Dict[str, Any]]=None) -> str` | Generate a narrative report section using AI. |
| `ai_correlate_findings` | `async def ai_correlate_findings(self, findings: List[Dict[str, Any]], evidence: List[Dict[str, Any]]) -> List[AIStatement]` | Use AI to identify correlations between findings. |
| `ai_prioritize_findings` | `async def ai_prioritize_findings(self, findings: List[Dict[str, Any]], context: Optional[Dict[str, Any]]=None) -> List[AIStatement]` | Use AI to prioritize findings by risk. |
| `ai_generate_report_narrative` | `async def ai_generate_report_narrative(self, engagement: Dict[str, Any], findings: List[Dict[str, Any]], evidence: List[Dict[str, Any]]) -> Optional[str]` | Use AI to generate a report narrative. |
| `triage_false_positives` | `async def triage_false_positives(self, findings: List[Dict[str, Any]], evidence: Optional[List[Dict[str, Any]]]=None, batch_size: int=40, max_batches: int=5) -> List[AIStatement]` | Ask the LLM for false-positive hypotheses about scan findings. |
| `analyze_recon` | `async def analyze_recon(self, discovery: Dict[str, Any]) -> List[AIStatement]` | Summarize recon data and suggest next assessment steps. |
| `suggest_next_steps` | `async def suggest_next_steps(self, findings: List[Dict[str, Any]], context: Optional[Dict[str, Any]]=None) -> List[AIStatement]` | Suggest next assessment steps from current findings/context. |
| `validate_post_exploitation` | `async def validate_post_exploitation(self, phase_results: Dict[str, Any], hidden_files: List[Dict[str, Any]]=None, backup_files: List[Dict[str, Any]]=None, misconfigurations: List[Dict[str, Any]]=None) -> List[AIStatement]` | Validate post-exploitation results with focus on hidden directories, backup files, and security misconfigurations. |
| `validate_hidden_assets` | `async def validate_hidden_assets(self, hidden_asset_data: Dict[str, Any]) -> List[AIStatement]` | Validate hidden directories and backup files found during scanning. |
| `analyze_misconfigurations` | `async def analyze_misconfigurations(self, security_headers: Dict[str, Any], http_method_results: Dict[str, Any], misconfigurations: List[Dict[str, Any]]) -> List[AIStatement]` | Analyze security misconfigurations including CORS, HTTP methods, verbose errors. |
| `prioritize_bruteforce_targets` | `async def prioritize_bruteforce_targets(self, targets: List[Dict[str, Any]]) -> List[Dict[str, Any]]` | Use AI to prioritize and filter bruteforce targets for maximum efficiency. |
| `validate_findings` | `async def validate_findings(self, findings: List[Dict[str, Any]], batch_size: int=20, max_batches: int=10) -> Optional['AICorrelationResult']` | Validate findings using AI to identify potential false positives. |

## Module functions

| Function | Signature | Summary |
|---|---|---|
| `adapter_for` | `def adapter_for(provider: AIProvider) -> ProviderAdapter` | The adapter that owns ``provider``'s specifics. |
| `extract_json` | `def extract_json(text: str) -> Any` | Parse an LLM response that may wrap JSON in markdown fences. |
| `configured_providers` | `def configured_providers() -> List[AIProvider]` | All providers that have a key present. |
| `resolve_provider` | `def resolve_provider(api_key: str='') -> AIProvider` | Determine which provider to use. |
| `resolve_model` | `def resolve_model(provider: AIProvider, explicit: str='') -> str` | Model id to send for ``provider``. |
| `provider_call_failures` | `def provider_call_failures() -> int` | Total provider calls in this process that gave up after retries. |
| `provider_call_failures_by` | `def provider_call_failures_by() -> Dict[str, int]` | Per-provider failure counts (copy; never raises). |
| `provider_costs` | `def provider_costs() -> Dict[str, float]` | Return accumulated per-provider cost in USD (copy). |
| `provider_tokens` | `def provider_tokens() -> Dict[str, Dict[str, int]]` | Return accumulated per-provider token counts (copy). |
| `reset_provider_cost_state` | `def reset_provider_cost_state() -> None` | Clear cost/token bookkeeping (used by tests). |
| `is_image_rejection` | `def is_image_rejection(exc: BaseException) -> bool` |  |
| `reset_rate_limit_state` | `def reset_rate_limit_state() -> None` | Clear cool-down bookkeeping (used by tests). |
| `provider_cooldown_remaining` | `def provider_cooldown_remaining(provider: AIProvider) -> float` | Seconds until ``provider`` may be called again (0 when available). |
| `ai_offline` | `def ai_offline() -> bool` | True while the offline window from a dead network is active. |
| `reset_ai_offline_state` | `def reset_ai_offline_state() -> None` | Clear the offline window and its warned flag (used by tests). |
| `ensemble_triage` | `async def ensemble_triage(findings: List[Dict[str, Any]], evidence: Optional[List[Dict[str, Any]]]=None) -> List[AIStatement]` | Run false-positive triage across every configured provider. |
| `create_ai_integration` | `def create_ai_integration(api_key: str='', model: str='') -> AIIntegration` | Create an AI integration instance. |
