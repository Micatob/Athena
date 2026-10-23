# Feasibility & Plan: `modules/ai_integration.py`

## Overview

Multi-provider LLM integration (Gemini, Groq, OpenRouter, DeepSeek) with automatic failover. Provides finding correlation, prioritization, attack-path reasoning, and report generation. LLM is advisory-only — never the source of truth. ~2379 lines, 10 classes.

## Feasibility Analysis

### Technical Feasibility
- **Buildable:** Yes — `aiohttp` for HTTP, `python-dotenv` for config
- **Dependencies:** `aiohttp`, `python-dotenv`; optional provider SDKs behind try/import
- **Complexity:** High — multi-provider failover, rate-limit cooldown, connectivity fast-path, structured JSON parsing
- **Risk:** Medium — depends on external API availability and keys; 429 rate limits degrade AI triage on big scans

### Operational Feasibility
- **Deployable:** Yes — degrades gracefully to empty results when no API key configured
- **Performance:** AI calls add latency; batched triage (40x5) to bound call count
- **Reliability:** Provider failover chain (Gemini → Groq → OpenRouter → DeepSeek); 300s cool-down for DNS/connectivity failures

### Security Feasibility
- **Safe-mode compliant:** Yes — AI never modifies targets; read-only analysis
- **Data handling:** Findings sent to LLM providers; operator should review `.env` key rotation (keys appeared in chat history — rotate them)

## Plan

### Current State
- `AIProvider` enum: GEMINI, GROQ, OPENROUTER, DEEPSEEK
- Failover across all configured providers; `last_provider` reports who answered
- Offline fast-path: cools all providers for 300s on DNS/connectivity failures
- `configured_providers()` simplified; auth-key format support (post May-2026 Google `AQ.Ab...`)

### Short-term (next session)
- Fix remaining 12 flake8 findings (2x E127 + 1 E501/F841 + 9 unused imports F401) — CI lint job is red on Python 3.10-3.12
- Add per-provider model override env vars (`ATHENA_AI_MODEL_GEMINI`, etc.)

### Long-term
- Local model option (Ollama) for air-gapped deployments
- Prompt versioning and A/B testing

### Risks & Mitigations
| Risk | Mitigation |
|------|------------|
| API keys in chat history | Rotate all keys (Groq, Gemini, OpenRouter) |
| Groq free-tier 429s (~70 findings) | Add DeepSeek/NVD keys; deterministic dedup still works without AI |
| LLM hallucination as proof | AI is downgrade-only; never confirms vulnerabilities |

## Related Docs
- Generated code map: `docs/code/modules/ai_integration.md`
- Enhancement prompt: `ENHANCEMENT_PROMPT.md`
- README: `README.md` §AI Integration
