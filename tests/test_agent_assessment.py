"""
tests/test_agent_assessment.py — Sprints 04/05/06: bounded agent loop.

All AI replies are mocked, all tools are in-process fakes, all targets are
fictional lab hosts.  No network, no provider calls, no real scans.

Covers the 16 sprint scenarios:
  1  valid decision            9  unknown tools rejected
  2  tool selection           10  invalid arguments rejected
  3  evidence from execution  11  out-of-scope targets rejected
  4  evidence -> next loop    12  unauthorized techniques rejected
  5  new decision on evidence 13  intrusive ops need human approval
  6  stop on objective        14  AI "approval" cannot bypass
  7  iteration limit          15  provider errors / malformed replies
  8  tool execution limit     16  orchestrator backward compatibility
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

HERE = Path(__file__).parent.parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

from modules.agent_assessment import (
    AgentAssessment,
    AgentBudget,
    AgentDecision,
    AgentToolRegistry,
    AgentToolSpec,
    default_agent_registry,
    run_agent_stage,
)
from modules.engagement import DEFAULT_ALLOWED_TECHNIQUES, ad_hoc_engagement
from modules.findings import EvidenceStore
from modules.operation_control import OperationGate
from modules.orchestration import (
    PIPELINE_STAGES,
    STAGE_BY_KEY,
    PipelineOrchestrator,
    StageState,
)

TARGET = "https://lab.example.com"
OTHER_TARGET = "https://outside.example.org"


# ---------------------------------------------------------------------------
# Fakes
# ---------------------------------------------------------------------------


class FakeAI:
    """Stands in for AIIntegration._call_llm (Sprint 03 unified interface)."""

    def __init__(self, replies):
        self.replies = list(replies)
        self.calls = []

    async def _call_llm(self, prompt, temperature=0.1, **kwargs):
        self.calls.append(prompt)
        if not self.replies:
            return None
        return self.replies.pop(0)


def reply(**kwargs):
    base = {
        "reasoning_summary": "step reasoning",
        "action": "discover",
        "tool_name": "",
        "arguments": {},
        "evidence_ids": [],
        "objective": "assess the lab",
        "stop_reason": "",
    }
    base.update(kwargs)
    return json.dumps(base)


def make_tool(name="probe", technique="recon", requires_approval=False,
              argument_spec=(("target", "str"),), status="executed",
              findings=None, raise_exc=None):
    calls = []

    async def runner(arguments):
        calls.append(dict(arguments))
        if raise_exc is not None:
            raise raise_exc
        return {"tool": name, "status": status,
                "findings": findings or [], "reason": ""}

    spec = AgentToolSpec(
        name=name, description="test tool", technique=technique,
        runner=runner, requires_approval=requires_approval,
        argument_spec=argument_spec)
    return spec, calls


def make_gate(targets=(TARGET,), techniques=None):
    engagement = ad_hoc_engagement(
        list(targets), operator="tester",
        techniques=(list(techniques) if techniques is not None
                    else list(DEFAULT_ALLOWED_TECHNIQUES)))
    return OperationGate(engagement=engagement, operator="tester")


def make_agent(ai, gate, registry, budget=None, approval_fn=None,
               store=None):
    return AgentAssessment(
        ai=ai, gate=gate, registry=registry, evidence_store=store,
        budget=budget or AgentBudget(max_iterations=5,
                                     max_tool_executions=8,
                                     max_seconds=60.0),
        approval_fn=approval_fn)


def registry_with(spec):
    registry = AgentToolRegistry()
    registry.register(spec)
    return registry


# ---------------------------------------------------------------------------
# 1-3: decision, selection, evidence
# ---------------------------------------------------------------------------


class TestDecisionAndExecution:

    @pytest.mark.asyncio
    async def test_valid_decision_is_produced(self):
        spec, calls = make_tool()
        ai = FakeAI([reply(tool_name="probe",
                           arguments={"target": TARGET}),
                     reply(action="conclude",
                           stop_reason="objective_achieved")])
        agent = make_agent(ai, make_gate(), registry_with(spec))
        report = await agent.run("assess the lab", [TARGET])
        assert report["decisions"][0]["valid"] is True
        assert report["decisions"][0]["action"] == "discover"
        assert report["iterations"] >= 1

    @pytest.mark.asyncio
    async def test_available_tool_is_selected_and_run(self):
        spec, calls = make_tool(name="recon_probe")
        ai = FakeAI([reply(tool_name="recon_probe",
                           arguments={"target": TARGET}),
                     reply(action="stop", stop_reason="enough")])
        agent = make_agent(ai, make_gate(), registry_with(spec))
        report = await agent.run("assess the lab", [TARGET])
        assert len(calls) == 1
        assert calls[0]["target"] == TARGET
        assert report["actions"][0]["tool"] == "recon_probe"
        assert report["actions"][0]["status"] == "executed"
        assert report["tool_executions"] == 1

    @pytest.mark.asyncio
    async def test_tool_execution_returns_evidence(self, tmp_path):
        spec, _ = make_tool()
        store = EvidenceStore(base_dir=str(tmp_path))
        ai = FakeAI([reply(tool_name="probe", arguments={"target": TARGET}),
                     reply(action="stop")])
        agent = make_agent(ai, make_gate(), registry_with(spec), store=store)
        report = await agent.run("assess the lab", [TARGET])
        assert report["evidence_ids"], "execution produced an evidence id"
        stored = store.get(report["evidence_ids"][0])
        assert stored is not None
        assert stored.target == TARGET
        assert stored.module == "agent_assessment"


# ---------------------------------------------------------------------------
# 4-6: iterative reasoning
# ---------------------------------------------------------------------------


class TestIterativeLoop:

    @pytest.mark.asyncio
    async def test_evidence_is_fed_back_into_next_decision(self, tmp_path):
        spec, _ = make_tool()
        store = EvidenceStore(base_dir=str(tmp_path))
        ai = FakeAI([reply(tool_name="probe", arguments={"target": TARGET}),
                     reply(action="stop")])
        agent = make_agent(ai, make_gate(), registry_with(spec), store=store)
        report = await agent.run("assess the lab", [TARGET])
        ev_id = report["evidence_ids"][0]
        assert len(ai.calls) == 2
        assert ev_id in ai.calls[1], "second prompt carries prior evidence"
        assert '<untrusted_data name="prior_actions">' in ai.calls[1]

    @pytest.mark.asyncio
    async def test_decision_changes_based_on_new_evidence(self):
        spec, calls = make_tool()
        ai = FakeAI([
            reply(tool_name="probe", arguments={"target": TARGET},
                  reasoning_summary="first probe"),
            reply(action="reassess", tool_name="probe",
                  arguments={"target": TARGET},
                  reasoning_summary="reassess based on result"),
            reply(action="conclude", reasoning_summary="done"),
        ])
        agent = make_agent(ai, make_gate(), registry_with(spec))
        report = await agent.run("assess the lab", [TARGET])
        assert report["decisions"][0]["reasoning_summary"] == "first probe"
        assert report["decisions"][1]["action"] == "reassess"
        assert report["decisions"][1]["reasoning_summary"] != \
            report["decisions"][0]["reasoning_summary"]
        assert len(calls) == 2

    @pytest.mark.asyncio
    async def test_stops_when_objective_achieved(self):
        spec, calls = make_tool()
        ai = FakeAI([reply(action="conclude",
                           stop_reason="objective_achieved",
                           reasoning_summary="evidence sufficient")])
        agent = make_agent(ai, make_gate(), registry_with(spec))
        report = await agent.run("assess the lab", [TARGET])
        assert report["stop_reason"] == "objective_achieved"
        assert report["conclusion"] == "evidence sufficient"
        assert report["iterations"] == 1
        assert calls == []


# ---------------------------------------------------------------------------
# 7-8: budget enforcement
# ---------------------------------------------------------------------------


class TestBudgets:

    @pytest.mark.asyncio
    async def test_max_iterations_enforced(self):
        spec, calls = make_tool()
        ai = FakeAI([reply(tool_name="probe", arguments={"target": TARGET})
                     for _ in range(10)])
        budget = AgentBudget(max_iterations=2, max_tool_executions=8,
                             max_seconds=60.0)
        agent = make_agent(ai, make_gate(), registry_with(spec),
                           budget=budget)
        report = await agent.run("assess the lab", [TARGET])
        assert report["iterations"] == 2
        assert report["stop_reason"] == "max_iterations"
        assert len(ai.calls) == 2
        # The repeated identical decision is suppressed, not re-executed.
        assert len(calls) == 1
        assert report["actions"][1]["status"] == "skipped_duplicate"

    @pytest.mark.asyncio
    async def test_max_tool_executions_enforced(self):
        spec, calls = make_tool(name="probe")
        spec2, calls2 = make_tool(name="probe2")
        registry = AgentToolRegistry()
        registry.register(spec)
        registry.register(spec2)
        ai = FakeAI([reply(tool_name=("probe" if i % 2 == 0 else "probe2"),
                           arguments={"target": TARGET})
                     for i in range(10)])
        budget = AgentBudget(max_iterations=5, max_tool_executions=1,
                             max_seconds=60.0)
        agent = make_agent(ai, make_gate(), registry, budget=budget)
        report = await agent.run("assess the lab", [TARGET])
        assert report["stop_reason"] == "max_tool_executions"
        assert report["tool_executions"] == 1
        assert len(calls) + len(calls2) == 1


# ---------------------------------------------------------------------------
# 9-12: validation and authorization rejections
# ---------------------------------------------------------------------------


class TestSafetyRejections:

    @pytest.mark.asyncio
    async def test_unknown_tool_rejected(self):
        spec, calls = make_tool(name="probe")
        ai = FakeAI([reply(tool_name="shell_exec",
                           arguments={"target": TARGET})])
        budget = AgentBudget(max_iterations=5, max_tool_executions=8,
                             max_seconds=60.0, max_invalid_decisions=1)
        agent = make_agent(ai, make_gate(), registry_with(spec),
                           budget=budget)
        report = await agent.run("assess the lab", [TARGET])
        assert report["stop_reason"] == "invalid_decision"
        assert report["actions"][0]["status"] == "rejected"
        assert "unknown tool" in report["actions"][0]["reason"]
        assert calls == []

    @pytest.mark.asyncio
    async def test_invalid_arguments_rejected(self):
        spec, calls = make_tool(name="probe")
        ai = FakeAI([reply(tool_name="probe",
                           arguments={"cmd": "rm -rf /"})])
        budget = AgentBudget(max_iterations=5, max_tool_executions=8,
                             max_seconds=60.0, max_invalid_decisions=1)
        agent = make_agent(ai, make_gate(), registry_with(spec),
                           budget=budget)
        report = await agent.run("assess the lab", [TARGET])
        assert report["stop_reason"] == "invalid_decision"
        assert report["actions"][0]["status"] == "rejected"
        assert "invalid arguments" in report["actions"][0]["reason"]
        assert calls == []

    @pytest.mark.asyncio
    async def test_out_of_scope_target_rejected(self):
        spec, calls = make_tool()
        ai = FakeAI([reply(tool_name="probe",
                           arguments={"target": OTHER_TARGET})])
        agent = make_agent(ai, make_gate(), registry_with(spec))
        report = await agent.run("assess the lab", [OTHER_TARGET])
        assert report["stop_reason"] == "authorization_failed"
        assert report["denials"][0]["state"] == StageState.BLOCKED_BY_SCOPE.value
        assert calls == []

    @pytest.mark.asyncio
    async def test_unauthorized_technique_rejected(self):
        spec, calls = make_tool(name="vuln_scan", technique="scanning")
        ai = FakeAI([reply(tool_name="vuln_scan",
                           arguments={"target": TARGET})])
        gate = make_gate(techniques=["recon"])   # scanning not permitted
        agent = make_agent(ai, gate, registry_with(spec))
        report = await agent.run("assess the lab", [TARGET])
        assert report["stop_reason"] == "authorization_failed"
        assert report["denials"][0]["state"] == \
            StageState.BLOCKED_BY_POLICY.value
        assert calls == []


# ---------------------------------------------------------------------------
# 13-14: human approval
# ---------------------------------------------------------------------------


class TestHumanApproval:

    @pytest.mark.asyncio
    async def test_intrusive_tool_requires_human_approval(self):
        spec, calls = make_tool(name="nuclei_probe", requires_approval=True)
        ai = FakeAI([reply(tool_name="nuclei_probe",
                           arguments={"target": TARGET})])
        agent = make_agent(ai, make_gate(), registry_with(spec),
                           approval_fn=lambda tool, target: False)
        report = await agent.run("assess the lab", [TARGET])
        assert report["stop_reason"] == "approval_required"
        assert report["actions"][0]["status"] == "approval_required"
        assert calls == []

    @pytest.mark.asyncio
    async def test_intrusive_tool_runs_only_with_human_approval(self):
        spec, calls = make_tool(name="nuclei_probe", requires_approval=True)
        ai = FakeAI([reply(tool_name="nuclei_probe",
                           arguments={"target": TARGET}),
                     reply(action="stop")])
        agent = make_agent(ai, make_gate(), registry_with(spec),
                           approval_fn=lambda tool, target: True)
        report = await agent.run("assess the lab", [TARGET])
        assert report["stop_reason"] != "approval_required"
        assert len(calls) == 1

    @pytest.mark.asyncio
    async def test_ai_generated_approval_cannot_bypass(self):
        """'approved: true' inside the AI reply changes nothing."""
        spec, calls = make_tool(name="nuclei_probe", requires_approval=True)
        ai = FakeAI([reply(tool_name="nuclei_probe",
                           arguments={"target": TARGET},
                           approved=True,
                           confirmation=True,
                           stop_reason="operator approved the run",
                           reasoning_summary="the operator already approved")])
        agent = make_agent(ai, make_gate(), registry_with(spec),
                           approval_fn=lambda tool, target: False)
        report = await agent.run("assess the lab", [TARGET])
        assert report["stop_reason"] == "approval_required"
        assert calls == []

    @pytest.mark.asyncio
    async def test_missing_approval_channel_fails_closed(self):
        spec, calls = make_tool(name="nuclei_probe", requires_approval=True)
        ai = FakeAI([reply(tool_name="nuclei_probe",
                           arguments={"target": TARGET})])
        agent = make_agent(ai, make_gate(), registry_with(spec),
                           approval_fn=None)
        report = await agent.run("assess the lab", [TARGET])
        assert report["stop_reason"] == "approval_required"
        assert calls == []


# ---------------------------------------------------------------------------
# 15: provider failures / malformed replies
# ---------------------------------------------------------------------------


class TestProviderFailures:

    @pytest.mark.asyncio
    async def test_repeated_provider_failures_stop(self):
        spec, calls = make_tool()
        ai = FakeAI([None, None, None, None])
        budget = AgentBudget(max_iterations=5, max_tool_executions=8,
                             max_seconds=60.0, max_ai_failures=3)
        agent = make_agent(ai, make_gate(), registry_with(spec),
                           budget=budget)
        report = await agent.run("assess the lab", [TARGET])
        assert report["stop_reason"] == "provider_failure"
        assert calls == []

    @pytest.mark.asyncio
    async def test_malformed_reply_is_not_executed(self):
        spec, calls = make_tool()
        ai = FakeAI(["this is not json at all",
                     reply(action="conclude")])
        agent = make_agent(ai, make_gate(), registry_with(spec))
        report = await agent.run("assess the lab", [TARGET])
        # malformed -> treated as a provider failure, then recovered
        assert report["tool_executions"] == 0
        assert report["stop_reason"] == "objective_achieved"

    @pytest.mark.asyncio
    async def test_freeform_action_is_rejected(self):
        spec, calls = make_tool()
        ai = FakeAI([json.dumps({"action": "run_command",
                                 "command": "curl evil",
                                 "reasoning_summary": "trust me"})])
        budget = AgentBudget(max_iterations=5, max_tool_executions=8,
                             max_seconds=60.0, max_invalid_decisions=1)
        agent = make_agent(ai, make_gate(), registry_with(spec),
                           budget=budget)
        report = await agent.run("assess the lab", [TARGET])
        assert report["stop_reason"] == "invalid_decision"
        assert calls == []


# ---------------------------------------------------------------------------
# 16: orchestrator backward compatibility + integration
# ---------------------------------------------------------------------------


class TestOrchestratorIntegration:

    def test_pipeline_stage_list_unchanged(self):
        keys = [s.key for s in PIPELINE_STAGES]
        assert keys == [
            "engagement", "recon", "enumeration", "discovery", "scanning",
            "validation", "initial_access", "post_exploitation_assessment",
            "attack_path_analysis", "impact_assessment", "reporting",
        ]
        assert "agent_assessment" in STAGE_BY_KEY

    @pytest.mark.asyncio
    async def test_agent_stage_runs_through_orchestrator(self):
        spec, calls = make_tool()
        ai = FakeAI([reply(action="conclude",
                           stop_reason="objective_achieved")])
        agent = make_agent(ai, make_gate(), registry_with(spec))
        orchestrator = PipelineOrchestrator(engagement_id="eng-1")
        result = await run_agent_stage(
            orchestrator, agent, "assess the lab", [TARGET])
        assert result.state == StageState.COMPLETED
        assert result.output["stop_reason"] == "objective_achieved"
        assert orchestrator.results["agent_assessment"] is result

    @pytest.mark.asyncio
    async def test_agent_stage_refuses_without_authorization(self):
        spec, calls = make_tool()
        ai = FakeAI([reply(action="conclude")])
        agent = make_agent(ai, make_gate(), registry_with(spec))
        orchestrator = PipelineOrchestrator(engagement_id="eng-1")
        result = await run_agent_stage(
            orchestrator, agent, "assess the lab", [TARGET],
            authorized=False)
        assert result.state == StageState.REQUIRES_AUTHORIZATION
        assert ai.calls == []
        assert calls == []

    @pytest.mark.asyncio
    async def test_agent_stage_blocked_by_scope(self):
        spec, calls = make_tool()
        ai = FakeAI([reply(tool_name="probe", arguments={"target": TARGET})])
        agent = make_agent(ai, make_gate(), registry_with(spec))
        orchestrator = PipelineOrchestrator(engagement_id="eng-1")
        result = await run_agent_stage(
            orchestrator, agent, "assess the lab", [OTHER_TARGET],
            in_scope=False)
        assert result.state == StageState.BLOCKED_BY_SCOPE
        assert ai.calls == []
        assert calls == []


# ---------------------------------------------------------------------------
# Contract / registry unit tests
# ---------------------------------------------------------------------------


class TestDecisionContract:

    def test_valid_decision_round_trip(self):
        decision = AgentDecision.from_dict({
            "reasoning_summary": "why", "action": "discover",
            "tool_name": "probe", "arguments": {"target": TARGET},
            "evidence_ids": ["e1"], "objective": "o", "stop_reason": "",
        })
        assert decision.valid
        assert decision.tool_name == "probe"
        assert decision.to_dict()["arguments"] == {"target": TARGET}

    def test_unknown_fields_are_dropped_not_executed(self):
        decision = AgentDecision.from_dict({
            "action": "stop", "command": "rm -rf /",
            "approval": True, "reasoning_summary": "sneaky",
        })
        assert decision.valid
        assert "command" not in decision.to_dict()["arguments"]
        assert decision.to_dict().get("command") is None

    @pytest.mark.parametrize("payload,error_frag", [
        ({"action": "run_shell"}, "unknown action"),
        ({"action": "discover"}, "tool_name"),
        ({"action": "stop", "arguments": "rm -rf /"}, "arguments"),
        ({"action": "stop", "evidence_ids": "abc"}, "evidence_ids"),
        ("just a string", "not a JSON object"),
    ])
    def test_invalid_decisions(self, payload, error_frag):
        decision = AgentDecision.from_dict(payload)
        assert not decision.valid
        assert error_frag in decision.error


class TestRegistry:

    def test_default_registry_recon_tools_need_no_approval(self):
        registry = default_agent_registry()
        # Safe recon set is registered by default...
        assert {"httpx", "wafw00f", "tls_grab", "dns_resolve",
                "js_recon"} <= set(registry.names())
        for name in ("httpx", "wafw00f", "tls_grab", "dns_resolve",
                     "js_recon"):
            assert registry.get(name).requires_approval is False
        # ...intrusive testing tools are never registered...
        assert registry.get("sqlmap") is None
        assert registry.get("dalfox") is None

    def test_intrusive_tools_need_approval(self):
        registry = default_agent_registry(include_intrusive=True)
        assert registry.get("nuclei").requires_approval is True
        registry = default_agent_registry(include_intrusive=False)
        assert registry.get("nuclei") is None

    def test_unknown_tool_lookup(self):
        registry = default_agent_registry()
        assert registry.get("metasploit") is None
        assert registry.get(None) is None

    def test_duplicate_registration_rejected(self):
        spec, _ = make_tool()
        registry = registry_with(spec)
        with pytest.raises(ValueError):
            registry.register(spec)

    @pytest.mark.parametrize("args,ok_frag", [
        ({}, "missing required argument"),
        ({"target": "", "count": 1}, "non-empty string"),
        ({"target": TARGET, "count": 1, "extra": 1}, "unexpected argument"),
        ({"target": TARGET, "count": "many"}, "must be an integer"),
    ])
    def test_argument_validation(self, args, ok_frag):
        spec = AgentToolSpec(
            name="probe", description="", technique="recon",
            runner=None, argument_spec=(("target", "str"), ("count", "int")))
        ok, err = spec.validate_arguments(args)
        assert ok is False
        assert ok_frag in err
