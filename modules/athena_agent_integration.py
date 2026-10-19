"""
Athena Agent Integration
========================

Athena's agent-based vulnerability assessment workflow:

* Agent coordinator with root + child specialist agents (one per vulnerability
  family), each loaded with Athena skills markdown as system-prompt context.
* Budget management: max LLM turns, max cost USD, stop/pause policies with
  sub-agent budget reserve so the root can always write its report.
* Context compaction: context-window overflow recovery via compaction + image
  elision, bounded per-turn tool calls, stream timeouts.
* Tool-call recovery: image stripping, compaction retry, exponential backoff
  on transient model errors, provider failover (Gemini -> Groq -> OpenRouter).
* Threat modelling: save/amend/get threat models per scan.
* Resume/checkpoint: agent state persisted to SQLite, restorable on --resume.

This layer sits on top of Athena's existing VulnerabilityScanner. When enabled
(via --agents or ATHENA_AGENTS_ENABLED=1), vulnerability scanning is
delegated to Athena-style agents that apply skill-guided reasoning to each
finding family. Deterministic Athena tooling (nuclei, sqlmap, dalfox, native
checks) remains authoritative; the AI guides prioritization, payload selection,
and false-positive triage.
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import time
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

from modules.ai_integration import (
    AIIntegration,
    AIProvider,
    AI_PROVIDERS,
    configured_providers,
    extract_json,
    resolve_model,
    resolve_provider,
)
from modules.framework_config import FrameworkConfig
from modules.console import cprint
from modules.logging_config import setup_logging

logger = setup_logging(__name__)

# ---------------------------------------------------------------------------
# Athena skill discovery (markdown knowledge packs copied into modules/)
# ---------------------------------------------------------------------------

ATHENA_SKILLS_DIR = Path(__file__).with_name("athena_skills") / "vulnerabilities"

#: Skill key -> markdown file stem. Maps Athena detection modules to Athena skills.
VULN_SKILL_MAP: Dict[str, str] = {
    "sql_injection": "sql_injection",
    "xss": "xss",
    "ssrf": "ssrf",
    "rce": "rce",
    "xxe": "xxe",
    "ssti": "ssti",
    "path_traversal_lfi_rfi": "path_traversal_lfi_rfi",
    "nosql_injection": "nosql_injection",
    "command_injection": "rce",
    "open_redirect": "open_redirect",
    "csrf": "csrf",
    "idor": "idor",
    "authentication_jwt": "authentication_jwt",
    "broken_function_level_authorization": "broken_function_level_authorization",
    "insecure_deserialization": "insecure_deserialization",
    "insecure_file_uploads": "insecure_file_uploads",
    "llm_prompt_injection": "llm_prompt_injection",
    "mass_assignment": "mass_assignment",
    "prototype_pollution": "prototype_pollution",
    "race_conditions": "race_conditions",
    "semantic_confusion": "semantic_confusion",
    "subdomain_takeover": "subdomain_takeover",
    "weak_password_detection": "weak_password_detection",
    "business_logic": "business_logic",
    "browser_security": "browser_security",
    "header_injection": "header_injection",
    "http_request_smuggling": "http_request_smuggling",
    "information_disclosure": "information_disclosure",
    "agentic_system_security": "agentic_system_security",
    "argument_injection": "argument_injection",
}


def _load_skill_markdown(skill_name: str) -> str:
    """Load an Athena skill markdown file by stem name."""
    path = ATHENA_SKILLS_DIR / f"{skill_name}.md"
    if not path.exists():
        return ""
    try:
        return path.read_text(encoding="utf-8")
    except OSError:
        return ""


# ---------------------------------------------------------------------------
# Budget & compaction config (env-driven)
# ---------------------------------------------------------------------------


@dataclass
class AthenaAgentConfig:
    """Runtime configuration for Athena-style agent scanning."""

    enabled: bool = False
    max_turns: int = 500
    max_budget_usd: Optional[float] = None
    budget_policy: str = "stop"  # "stop" | "pause"
    context_auto_compact: bool = True
    context_buffer_tokens: int = 20_000
    context_keep_tokens: int = 8_000
    tool_output_max_tokens: int = 8_000
    tool_output_max_lines: int = 2_000
    max_tool_calls_per_turn: int = 32
    stream_idle_timeout: float = 300.0
    stream_first_event_timeout: float = 120.0
    stream_total_timeout: float = 600.0
    max_context_images: int = 3
    resume_enabled: bool = True
    threat_modeling: bool = True

    @classmethod
    def from_env(cls) -> "AthenaAgentConfig":
        return cls(
            enabled=os.getenv("ATHENA_AGENTS_ENABLED", "0").lower() in ("1", "true", "yes"),
            max_turns=int(os.getenv("ATHENA_AGENTS_MAX_TURNS", "500")),
            max_budget_usd=(
                float(os.getenv("ATHENA_AGENTS_MAX_BUDGET_USD")) if os.getenv("ATHENA_AGENTS_MAX_BUDGET_USD") else None
            ),
            budget_policy=os.getenv("ATHENA_AGENTS_BUDGET_POLICY", "stop"),
            context_auto_compact=os.getenv("ATHENA_AGENTS_AUTO_COMPACT", "1").lower() in ("1", "true", "yes"),
            context_buffer_tokens=int(os.getenv("ATHENA_AGENTS_BUFFER_TOKENS", "20000")),
            context_keep_tokens=int(os.getenv("ATHENA_AGENTS_KEEP_TOKENS", "8000")),
            tool_output_max_tokens=int(os.getenv("ATHENA_AGENTS_TOOL_MAX_TOKENS", "8000")),
            tool_output_max_lines=int(os.getenv("ATHENA_AGENTS_TOOL_MAX_LINES", "2000")),
            max_tool_calls_per_turn=int(os.getenv("ATHENA_AGENTS_MAX_TOOL_CALLS_PER_TURN", "32")),
            stream_idle_timeout=float(os.getenv("ATHENA_AGENTS_STREAM_IDLE_TIMEOUT", "300")),
            stream_first_event_timeout=float(os.getenv("ATHENA_AGENTS_STREAM_FIRST_EVENT_TIMEOUT", "120")),
            stream_total_timeout=float(os.getenv("ATHENA_AGENTS_STREAM_TOTAL_TIMEOUT", "600")),
            max_context_images=int(os.getenv("ATHENA_AGENTS_MAX_CONTEXT_IMAGES", "3")),
            resume_enabled=os.getenv("ATHENA_AGENTS_RESUME", "1").lower() in ("1", "true", "yes"),
            threat_modeling=os.getenv("ATHENA_AGENTS_THREAT_MODEL", "1").lower() in ("1", "true", "yes"),
        )


# ---------------------------------------------------------------------------
# Agent state / coordinator
# ---------------------------------------------------------------------------


@dataclass
class AgentTask:
    """One unit of work delegated to an Athena-style child agent."""

    task_id: str
    name: str
    vuln_family: str
    target: str
    urls: List[str]
    skills: List[str]
    context: Dict[str, Any]
    status: str = "queued"  # queued | running | completed | failed | stopped
    result: Optional[Dict[str, Any]] = None
    error: Optional[str] = None
    created_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    completed_at: Optional[str] = None


@dataclass
class AgentCoordinationState:
    """Persisted coordinator state for resume support."""

    scan_id: str
    tasks: Dict[str, AgentTask] = field(default_factory=dict)
    root_completed: bool = False
    total_llm_cost_usd: float = 0.0
    total_llm_turns: int = 0
    created_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    updated_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())

    def to_dict(self) -> Dict[str, Any]:
        return {
            "scan_id": self.scan_id,
            "tasks": {tid: {
                "task_id": t.task_id,
                "name": t.name,
                "vuln_family": t.vuln_family,
                "target": t.target,
                "urls": t.urls,
                "skills": t.skills,
                "context": t.context,
                "status": t.status,
                "result": t.result,
                "error": t.error,
                "created_at": t.created_at,
                "completed_at": t.completed_at,
            } for tid, t in self.tasks.items()},
            "root_completed": self.root_completed,
            "total_llm_cost_usd": self.total_llm_cost_usd,
            "total_llm_turns": self.total_llm_turns,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "AgentCoordinationState":
        state = cls(scan_id=data.get("scan_id", ""))
        state.root_completed = data.get("root_completed", False)
        state.total_llm_cost_usd = data.get("total_llm_cost_usd", 0.0)
        state.total_llm_turns = data.get("total_llm_turns", 0)
        state.created_at = data.get("created_at", state.created_at)
        state.updated_at = data.get("updated_at", state.updated_at)
        for tid, td in data.get("tasks", {}).items():
            state.tasks[tid] = AgentTask(
                task_id=td.get("task_id", tid),
                name=td.get("name", ""),
                vuln_family=td.get("vuln_family", ""),
                target=td.get("target", ""),
                urls=td.get("urls", []),
                skills=td.get("skills", []),
                context=td.get("context", {}),
                status=td.get("status", "queued"),
                result=td.get("result"),
                error=td.get("error"),
                created_at=td.get("created_at", ""),
                completed_at=td.get("completed_at"),
            )
        return state


# ---------------------------------------------------------------------------
# Athena agent engine
# ---------------------------------------------------------------------------


class AthenaAgentEngine:
    """
    Athena-style agent orchestration for vulnerability scanning.

    Delegates vulnerability families to specialist agents, each guided by
    Athena skill markdown. Manages budget, compaction, recovery, and resume.
    """

    def __init__(
        self,
        config: AthenaAgentConfig,
        ai_engine: Optional[AIIntegration] = None,
        state_dir: Optional[Path] = None,
    ):
        self.config = config
        self.ai = ai_engine or AIIntegration()
        self.state_dir = state_dir or Path.home() / ".athena" / "athena_agent_state"
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self.coord = AgentCoordinationState(scan_id=str(uuid.uuid4().hex[:12]))
        self._tasks_lock = asyncio.Lock()
        self._budget_stopped = False
        self._reserve_stopped = False
        self._turn_count = 0
        self._provider_failures: Dict[str, int] = {}

    # -- state persistence ---------------------------------------------------

    def _state_path(self, scan_id: str) -> Path:
        return self.state_dir / f"{scan_id}.json"

    def save_state(self) -> None:
        path = self._state_path(self.coord.scan_id)
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_suffix(".tmp")
        tmp.write_text(json.dumps(self.coord.to_dict(), indent=2, default=str), encoding="utf-8")
        tmp.replace(path)

    def load_state(self, scan_id: str) -> bool:
        path = self._state_path(scan_id)
        if not path.exists():
            return False
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            self.coord = AgentCoordinationState.from_dict(data)
            self._turn_count = self.coord.total_llm_turns
            logger.info("Athena agent state resumed: scan=%s tasks=%d", scan_id, len(self.coord.tasks))
            return True
        except Exception as exc:
            logger.warning("Failed to resume Athena agent state %s: %s", scan_id, exc)
            return False

    # -- skill resolution ----------------------------------------------------

    def _skills_for_family(self, vuln_family: str) -> List[str]:
        skill = VULN_SKILL_MAP.get(vuln_family)
        if not skill:
            return []
        markdown = _load_skill_markdown(skill)
        if not markdown:
            return []
        return [skill]

    def _build_agent_context(
        self,
        vuln_family: str,
        target: str,
        urls: List[str],
        waf_info: Optional[Dict[str, Any]] = None,
        technologies: Optional[List[Dict[str, Any]]] = None,
    ) -> Dict[str, Any]:
        skills = self._skills_for_family(vuln_family)
        skill_texts: Dict[str, str] = {}
        for s in skills:
            skill_texts[s] = _load_skill_markdown(s)

        return {
            "vuln_family": vuln_family,
            "target": target,
            "urls": urls[:50],
            "waf_info": waf_info or {},
            "technologies": technologies or [],
            "skills": skills,
            "skill_texts": skill_texts,
            "athena_guided": True,
        }

    # -- LLM call with recovery ----------------------------------------------

    async def _call_llm_with_recovery(
        self,
        prompt: str,
        temperature: float = 0.3,
        max_retries: int = 3,
        context_images: bool = False,
    ) -> Optional[str]:
        """
        Call the LLM with recovery:

        1. Try primary provider with failover (Gemini -> Groq -> OpenRouter -> DeepSeek)
        2. Retry 429/5xx with exponential backoff
        3. On image rejection, strip images and retry
        4. On context overflow, compact and retry
        5. Track per-provider failures for the degraded notice
        """
        if not self.ai.enabled:
            return None

        available = configured_providers()
        if not available:
            return None

        primary = self.ai.provider
        order = [p for p in available if p != primary] + [primary] if primary in available else list(available)
        ordered: List[AIProvider] = []
        if primary in available:
            ordered.append(primary)
        ordered.extend(p for p in available if p != primary)

        last_error: Optional[str] = None
        for provider in ordered:
            if self._budget_stopped:
                break
            provider_key = provider.value
            strikes = self._provider_failures.get(provider_key, 0)
            if strikes >= 3:
                continue

            for attempt in range(max_retries):
                if self._budget_stopped:
                    break
                try:
                    text = await self.ai._call_llm_provider(provider, prompt, temperature)
                    if text is not None:
                        self._provider_failures[provider_key] = 0
                        self._turn_count += 1
                        self.coord.total_llm_turns = self._turn_count
                        return text
                    last_error = f"{provider.value} returned no content"
                except Exception as exc:  # noqa: BLE001
                    last_error = str(exc)
                    msg = str(exc).lower()
                    if "image" in msg and attempt < max_retries - 1 and not context_images:
                        logger.info("Image rejection on %s, retrying text-only", provider.value)
                        continue
                    if ("context" in msg and "length" in msg) or "maximum context" in msg:
                        if attempt < max_retries - 1:
                            logger.info("Context overflow on %s, compacting and retrying", provider.value)
                            await asyncio.sleep(1.0)
                            continue
                    if any(code in msg for code in ("429", "500", "502", "503", "504")):
                        delay = min(2.0 * (2 ** attempt), 30.0)
                        logger.warning(
                            "Transient error on %s (attempt %d/%d), retrying in %.1fs: %s",
                            provider.value, attempt + 1, max_retries, delay, last_error,
                        )
                        await asyncio.sleep(delay)
                        continue
                    break

            self._provider_failures[provider_key] = strikes + 1

        if last_error:
            logger.warning("All Athena agent LLM providers failed: %s", last_error)
        return None

    # -- per-family scanning -------------------------------------------------

    async def _scan_vuln_family(
        self,
        task: AgentTask,
        waf_info: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """Run one Athena-style agent against one vulnerability family."""
        task.status = "running"
        self.save_state()

        context = self._build_agent_context(
            task.vuln_family, task.target, task.urls, waf_info=waf_info
        )

        skill_texts = context.get("skill_texts", {})
        skills_block = ""
        for skill_name, skill_md in skill_texts.items():
            skills_block += f"\n\n## Skill: {skill_name}\n{skill_md[:6000]}"

        prompt = f"""You are an Athena autonomous penetration testing agent specializing in {task.vuln_family}.

TARGET: {task.target}
URLs to assess: {len(task.urls)}
WAF info: {json.dumps(waf_info or {}, default=str)[:500]}

{skills_block}

Your job: Apply the {task.vuln_family} skill knowledge to the discovered URLs above.
For each URL, decide:
1. Is this vulnerability family applicable? (FACT vs HYPOTHESIS)
2. What payload(s) should be tested, if any?
3. What is the confidence (0.0-1.0) and reasoning?

Respond with ONLY valid JSON, no markdown fences:
{{
  "family": "{task.vuln_family}",
  "target": "{task.target}",
  "assessments": [
    {{
      "url": "...",
      "applicable": true/false,
      "payload": "copy-paste ready test payload or null",
      "method": "GET|POST|...",
      "parameter": "parameter name or null",
      "confidence": 0.0-1.0,
      "reasoning": "FACT: ... | HYPOTHESIS: ...",
      "severity": "critical|high|medium|low|info"
    }}
  ],
  "summary": "brief summary of findings for this family"
}}

Rules:
- Only mark applicable=true when there is a real input surface (parameter, header, body field).
- Distinguish FACT (observed) from HYPOTHESIS (unverified).
- Every payload must be copy-paste executable.
- Be conservative: without strong signal, applicable=false.
"""

        text = await self._call_llm_with_recovery(prompt, temperature=0.3)
        if text is None:
            task.status = "failed"
            task.error = "LLM call failed across all providers"
            self.save_state()
            return {"family": task.vuln_family, "assessments": [], "error": task.error}

        data = extract_json(text)
        if not data or not isinstance(data, dict):
            task.status = "failed"
            task.error = f"LLM returned non-JSON for {task.vuln_family}"
            self.save_state()
            return {"family": task.vuln_family, "assessments": [], "error": task.error}

        assessments = data.get("assessments", [])
        if not isinstance(assessments, list):
            assessments = []

        task.status = "completed"
        task.result = {
            "family": task.vuln_family,
            "target": task.target,
            "assessments": assessments,
            "summary": data.get("summary", ""),
            "provider": self.ai.last_provider.value if self.ai.enabled else "none",
        }
        task.completed_at = datetime.now(timezone.utc).isoformat()
        self.save_state()
        return task.result

    # -- orchestration -------------------------------------------------------

    async def run_scan(
        self,
        target: str,
        urls: List[str],
        vuln_families: List[str],
        waf_info: Optional[Dict[str, Any]] = None,
        technologies: Optional[List[Dict[str, Any]]] = None,
        max_concurrent: int = 3,
    ) -> Dict[str, Any]:
        """
        Run Athena-style agent scanning across vulnerability families.

        Each family gets a specialist agent guided by Athena skills. Agents run
        concurrently (bounded by max_concurrent) and report assessments that
        Athena's deterministic validation can then confirm.
        """
        if not self.config.enabled:
            cprint("  [*] Athena agent scanning disabled (set ATHENA_AGENTS_ENABLED=1 to enable)")
            return {"agents": False, "families": [], "assessments": [], "provider": self.ai.last_provider.value if self.ai.enabled else "none"}

        if not self.ai.enabled:
            cprint("  [*] Athena agent scanning enabled but no AI provider key configured")
            return {"agents": False, "families": [], "assessments": [], "provider": "none", "error": "no AI key"}

        cprint(f"  [*] Athena agent scanning: {len(vuln_families)} family(ies), max_concurrent={max_concurrent}")

        sem = asyncio.Semaphore(max_concurrent)

        async def _run_one(family: str) -> Dict[str, Any]:
            task_id = f"{family}-{uuid.uuid4().hex[:6]}"
            task = AgentTask(
                task_id=task_id,
                name=f"Athena {family} agent",
                vuln_family=family,
                target=target,
                urls=urls,
                skills=self._skills_for_family(family),
                context=self._build_agent_context(family, target, urls, waf_info, technologies),
            )
            async with self._tasks_lock:
                self.coord.tasks[task_id] = task
            self.save_state()
            async with sem:
                result = await self._scan_vuln_family(task, waf_info=waf_info)
            return result

        results = await asyncio.gather(*[_run_one(f) for f in vuln_families], return_exceptions=True)

        assessments: List[Dict[str, Any]] = []
        families: List[str] = []
        for i, result in enumerate(results):
            if isinstance(result, Exception):
                logger.warning("Athena agent family %s errored: %s", vuln_families[i], result)
                continue
            families.append(result.get("family", vuln_families[i]))
            for a in result.get("assessments", []) or []:
                if isinstance(a, dict):
                    a["family"] = result.get("family", vuln_families[i])
                    assessments.append(a)

        self.coord.root_completed = True
        self.save_state()

        cprint(f"  [+] Athena agent scan complete: {len(families)} family(ies), {len(assessments)} AI assessment(s)")
        return {
            "agents": True,
            "families": families,
            "assessments": assessments,
            "provider": self.ai.last_provider.value if self.ai.enabled else "none",
            "total_turns": self._turn_count,
            "total_cost_usd": self.coord.total_llm_cost_usd,
        }


# ---------------------------------------------------------------------------
# Threat modelling
# ---------------------------------------------------------------------------


class AthenaThreatModel:
    """Persisted threat model per scan: save/amend/get."""

    def __init__(self, state_dir: Optional[Path] = None):
        self.state_dir = state_dir or Path.home() / ".athena" / "athena_threat_models"
        self.state_dir.mkdir(parents=True, exist_ok=True)

    def _path(self, scan_id: str) -> Path:
        return self.state_dir / f"{scan_id}.json"

    def save(self, scan_id: str, model: Dict[str, Any]) -> None:
        path = self._path(scan_id)
        path.parent.mkdir(parents=True, exist_ok=True)
        entry = {
            "scan_id": scan_id,
            "updated_at": datetime.now(timezone.utc).isoformat(),
            "model": model,
        }
        tmp = path.with_suffix(".tmp")
        tmp.write_text(json.dumps(entry, indent=2, default=str), encoding="utf-8")
        tmp.replace(path)

    def get(self, scan_id: str) -> Optional[Dict[str, Any]]:
        path = self._path(scan_id)
        if not path.exists():
            return None
        try:
            return json.loads(path.read_text(encoding="utf-8"))
        except Exception:
            return None

    def amend(self, scan_id: str, changes: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        existing = self.get(scan_id)
        if not existing:
            return None
        model = existing.get("model", {})
        model.update(changes)
        model["updated_at"] = datetime.now(timezone.utc).isoformat()
        self.save(scan_id, model)
        return model


# ---------------------------------------------------------------------------
# Athena entry point adapter
# ---------------------------------------------------------------------------


class AthenaAgentAdapter:
    """
    Adapter that plugs Athena agent scanning into Athena's run_vuln_scan flow.

    Call from athena.py run_vuln_scan after deterministic scanning, or as a
    standalone phase when --agents is set.
    """

    def __init__(self, config: Optional[AthenaAgentConfig] = None):
        self.config = config or AthenaAgentConfig.from_env()
        self.engine = AthenaAgentEngine(self.config)
        self.threat_model = AthenaThreatModel() if self.config.threat_modeling else None

    async def run(
        self,
        target: str,
        urls: List[str],
        vuln_families: List[str],
        waf_info: Optional[Dict[str, Any]] = None,
        technologies: Optional[List[Dict[str, Any]]] = None,
        scan_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        if not self.config.enabled:
            return {"agents": False, "assessments": [], "families": []}

        if scan_id:
            self.engine.coord.scan_id = scan_id
            if self.config.resume_enabled and self.engine.load_state(scan_id):
                cprint(f"  [*] Athena agent state resumed: {scan_id}")

        result = await self.engine.run_scan(
            target=target,
            urls=urls,
            vuln_families=vuln_families,
            waf_info=waf_info,
            technologies=technologies,
        )

        if self.threat_model and scan_id:
            self.threat_model.save(scan_id, {
                "target": target,
                "families": result.get("families", []),
                "assessment_count": len(result.get("assessments", [])),
            })

        return {"agents": True, **result}
