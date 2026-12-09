"""
tests/test_agent_findings.py — Sprint 12.

Agent observation -> existing Finding lifecycle -> final report integration.
All mocked/local: no external scans, no provider calls, no parallel stores.
"""

from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path

import pytest

HERE = Path(__file__).parent.parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

from modules.agent_assessment import (  # noqa: E402
    AgentAssessment, AgentBudget, AgentDecision, AgentToolRegistry,
    AgentToolSpec,
)
from modules.findings import (  # noqa: E402
    EvidenceStore, Finding, FindingRegistry, FindingState, ValidationState,
)
from modules.reporting import ReportGenerator, agent_finding_to_vuln  # noqa: E402
from modules.engagement import ad_hoc_engagement  # noqa: E402
from modules.operation_control import OperationGate  # noqa: E402

TARGET = "https://lab.example.com"


# ---------------------------------------------------------------------------
# Fakes / helpers
# ---------------------------------------------------------------------------

class FakeAI:
    """Replies may be callables receiving the store (dynamic evidence ids)."""

    def __init__(self, replies):
        self.replies = list(replies)
        self.calls = []

    async def _call_llm(self, prompt, temperature=0.1, **kwargs):
        self.calls.append(prompt)
        if not self.replies:
            return None
        item = self.replies.pop(0)
        return item(self) if callable(item) else item


def reply(**kwargs):
    base = {"reasoning_summary": "step", "action": "discover",
            "tool_name": "", "arguments": {}, "evidence_ids": [],
            "objective": "assess the lab", "stop_reason": ""}
    base.update(kwargs)
    return json.dumps(base)


def proposal_reply(store, proposal, **kwargs):
    """Build a conclude reply whose proposal references a real evidence id."""
    if proposal is not None and "evidence_ids" not in proposal:
        proposal = dict(proposal)
        proposal["evidence_ids"] = [store_last_id(store)]
    return reply(action="conclude", finding_proposal=proposal, **kwargs)


def store_last_id(store):
    records = store.list() if hasattr(store, "list") else []
    assert records, "test needs evidence in the store first"
    return records[-1].id


def make_tool(name="probe"):
    calls = []

    async def runner(arguments):
        calls.append(dict(arguments))
        return {"tool": name, "status": "executed", "findings": []}

    return AgentToolSpec(name=name, description="t", technique="recon",
                         runner=runner), calls


def make_gate():
    engagement = ad_hoc_engagement([TARGET], operator="tester",
                                   techniques=["recon", "scanning"])
    return OperationGate(engagement=engagement, operator="tester")


def build(tmp_path, replies, *, gate=None, registry=None,
          finding_registry=None, budget=None):
    store = EvidenceStore(base_dir=str(tmp_path / "ev"))
    spec, calls = make_tool()
    tool_registry = AgentToolRegistry()
    tool_registry.register(spec)
    fr = finding_registry if finding_registry is not None else \
        FindingRegistry(str(tmp_path / "findings.jsonl"))
    agent = AgentAssessment(
        ai=FakeAI(replies),
        gate=gate or make_gate(),
        registry=tool_registry,
        evidence_store=store,
        finding_registry=fr,
        budget=budget or AgentBudget(max_iterations=6,
                                     max_tool_executions=6,
                                     max_seconds=60.0))
    return agent, store, fr, calls


GOOD_PROPOSAL = {
    "title": "Server version banner disclosed",
    "severity": "low",
    "description": "The webserver field discloses AthenaLab/1.0-dev.",
    "impact": "Banner detail aids targeted version-specific attacks.",
    "remediation": "Suppress the Server header version detail.",
    "label": "suspected",
}


# ---------------------------------------------------------------------------
# 1-2. Eligible observation creates a Finding; evidence preserved
# ---------------------------------------------------------------------------


class TestProposalCreatesFinding:

    @pytest.mark.asyncio
    async def test_proposal_creates_finding_with_evidence(self, tmp_path):
        agent, store, fr, _ = build(
            tmp_path,
            [reply(tool_name="probe", arguments={"target": TARGET}),
             lambda ai: proposal_reply(store, dict(GOOD_PROPOSAL))])
        report = await agent.run("assess the lab", [TARGET])

        assert report["stop_reason"] == "objective_achieved"
        findings = fr.list()
        assert len(findings) == 1
        f = findings[0]
        assert f.state == FindingState.DISCOVERED
        assert f.detection_module == "agent_assessment"
        assert f.engagement_id == agent.gate.engagement.id
        assert f.affected_asset == TARGET
        assert f.severity == "low"
        assert f.title == "Server version banner disclosed"
        assert f.impact and f.remediation
        assert f.metadata["assessment_label"] == "suspected"
        assert f.metadata["verification"] == "unverified"
        # Evidence references preserved and resolvable.
        assert len(f.evidence_ids) == 1
        assert store.get(f.evidence_ids[0]) is not None
        # The agent report carries the finding.
        assert len(report["findings"]) == 1
        assert report["findings"][0]["id"] == f.id
        assert report["findings"][0]["evidence_ids"] == f.evidence_ids

    @pytest.mark.asyncio
    async def test_missing_registry_fails_closed(self, tmp_path):
        agent, store, fr, _ = build(
            tmp_path,
            [reply(action="conclude",
                   finding_proposal=dict(GOOD_PROPOSAL,
                                         evidence_ids=["any-id"]))],
            finding_registry=None)
        agent.finding_registry = None
        report = await agent.run("assess the lab", [TARGET])
        assert report["findings"] == []
        assert report["rejected_proposals"]


# ---------------------------------------------------------------------------
# 3. Invalid evidence references rejected (fail closed)
# ---------------------------------------------------------------------------


class TestEvidenceReferences:

    @pytest.mark.asyncio
    async def test_unresolvable_evidence_id_rejects_proposal(self, tmp_path):
        bad = dict(GOOD_PROPOSAL, evidence_ids=["ghost-id-does-not-exist"])
        agent, store, fr, _ = build(
            tmp_path,
            [reply(tool_name="probe", arguments={"target": TARGET}),
             reply(action="conclude", finding_proposal=bad)])
        report = await agent.run("assess the lab", [TARGET])
        assert fr.list() == []
        assert report["findings"] == []
        reasons = [r["reason"] for r in report["rejected_proposals"]]
        assert any("does not resolve" in r for r in reasons)

    @pytest.mark.asyncio
    async def test_foreign_engagement_evidence_rejected(self, tmp_path):
        # Evidence recorded under a *different* engagement cannot support
        # a finding in this one (fail closed).
        from modules.findings import Evidence, EvidenceKind
        other = Evidence(engagement_id="foreign-engagement-id",
                         target=TARGET, module="other_module",
                         kind=EvidenceKind.TOOL_OUTPUT,
                         observation="from another engagement")
        store = EvidenceStore(base_dir=str(tmp_path / "ev2"))
        foreign_id = store.add(other).id
        agent, _, fr, _ = build(
            tmp_path,
            [reply(action="conclude",
                   finding_proposal=dict(GOOD_PROPOSAL,
                                         evidence_ids=[foreign_id]))],
            finding_registry=FindingRegistry(str(tmp_path / "f2.jsonl")))
        # Evidence lives in this store but was recorded by another
        # engagement - the agent's own store even has a matching record.
        store.add(Evidence(engagement_id="some-other-eng",
                           target=TARGET, module="agent_assessment",
                           kind=EvidenceKind.TOOL_OUTPUT,
                           observation="unrelated"))
        agent.store = store
        report = await agent.run("assess the lab", [TARGET])
        assert fr.list() == []
        assert any("different engagement" in r["reason"]
                   for r in report["rejected_proposals"])

    @pytest.mark.asyncio
    async def test_empty_evidence_list_rejected(self, tmp_path):
        bad = dict(GOOD_PROPOSAL, evidence_ids=[])
        agent, store, fr, _ = build(
            tmp_path,
            [reply(action="conclude", finding_proposal=bad)])
        report = await agent.run("assess the lab", [TARGET])
        assert fr.list() == []
        assert any("non-empty" in r["reason"]
                   for r in report["rejected_proposals"])

    @pytest.mark.asyncio
    async def test_malformed_proposal_rejected(self, tmp_path):
        agent, store, fr, _ = build(
            tmp_path,
            [reply(action="conclude", finding_proposal="not-a-dict"),
             reply(action="conclude")])
        report = await agent.run("assess the lab", [TARGET])
        # Parsed as invalid decision - never executed, never registered.
        assert fr.list() == []
        assert report["stop_reason"] in ("invalid_decision",
                                         "objective_achieved")


# ---------------------------------------------------------------------------
# 4-6. Confirmation enforcement and labels
# ---------------------------------------------------------------------------


class TestConfirmationLifecycle:

    @pytest.mark.asyncio
    async def test_ai_cannot_request_confirmed_label(self, tmp_path):
        bad = dict(GOOD_PROPOSAL, label="confirmed")
        agent, store, fr, _ = build(
            tmp_path,
            [reply(tool_name="probe", arguments={"target": TARGET}),
             lambda ai: reply(action="conclude",
                              finding_proposal={
                                  **bad,
                                  "evidence_ids": [store_last_id(store)]})])
        report = await agent.run("assess the lab", [TARGET])
        assert fr.list() == []
        assert any("confirmation requires validated evidence" in r["reason"]
                   for r in report["rejected_proposals"])

    @pytest.mark.asyncio
    async def test_ai_conclusion_text_never_confirms(self, tmp_path):
        agent, store, fr, _ = build(
            tmp_path,
            [reply(tool_name="probe", arguments={"target": TARGET}),
             lambda ai: proposal_reply(
                 store, dict(GOOD_PROPOSAL),
                 reasoning_summary="This is CONFIRMED and critical")])
        await agent.run("assess the lab", [TARGET])
        f = fr.list()[0]
        assert f.state == FindingState.DISCOVERED, \
            "AI prose must never promote a finding"

    @pytest.mark.asyncio
    async def test_confirmation_requires_validated_evidence(self, tmp_path):
        agent, store, fr, _ = build(
            tmp_path,
            [reply(tool_name="probe", arguments={"target": TARGET}),
             lambda ai: proposal_reply(store, dict(GOOD_PROPOSAL))])
        await agent.run("assess the lab", [TARGET])
        f = fr.list()[0]
        ev = store.get(f.evidence_ids[0])
        # Existing mechanism: no validated evidence -> cannot confirm.
        assert f.mark_confirmed([]) is False
        assert f.mark_confirmed([ev]) is False
        assert f.state == FindingState.DISCOVERED
        # Only evidence validated by the existing lifecycle confirms -
        # and even then only through a legal state transition
        # (DISCOVERED may not jump straight to CONFIRMED).
        ev.validation_state = ValidationState.CONFIRMED
        assert f.mark_confirmed([ev]) is False
        assert f.state == FindingState.DISCOVERED
        # The existing triage -> validation path then confirms it.
        assert f.transition(FindingState.TRIAGED) is True
        assert f.transition(FindingState.VALIDATING) is True
        assert f.mark_confirmed([ev]) is True
        assert f.state == FindingState.CONFIRMED

    @pytest.mark.asyncio
    async def test_inconclusive_label_preserved(self, tmp_path):
        agent, store, fr, _ = build(
            tmp_path,
            [reply(tool_name="probe", arguments={"target": TARGET}),
             lambda ai: proposal_reply(
                 store, dict(GOOD_PROPOSAL, label="inconclusive"))])
        await agent.run("assess the lab", [TARGET])
        f = fr.list()[0]
        assert f.state == FindingState.DISCOVERED
        assert f.metadata["assessment_label"] == "inconclusive"
        assert f.metadata["verification"] == "unverified"

    @pytest.mark.asyncio
    async def test_invalid_severity_rejected(self, tmp_path):
        bad = dict(GOOD_PROPOSAL, severity="apocalyptic")
        agent, store, fr, _ = build(
            tmp_path,
            [reply(tool_name="probe", arguments={"target": TARGET}),
             lambda ai: proposal_reply(store, bad)])
        report = await agent.run("assess the lab", [TARGET])
        assert fr.list() == []
        assert any("severity" in r["reason"]
                   for r in report["rejected_proposals"])

    @pytest.mark.asyncio
    async def test_out_of_scope_asset_rejected(self, tmp_path):
        bad = dict(GOOD_PROPOSAL, affected_asset="https://evil.example.com")
        agent, store, fr, _ = build(
            tmp_path,
            [reply(tool_name="probe", arguments={"target": TARGET}),
             lambda ai: proposal_reply(store, bad)])
        report = await agent.run("assess the lab", [TARGET])
        assert fr.list() == []
        assert any("in-scope" in r["reason"]
                   for r in report["rejected_proposals"])


# ---------------------------------------------------------------------------
# 7-8. Duplicates and resume
# ---------------------------------------------------------------------------


class TestDuplicatesAndResume:

    @pytest.mark.asyncio
    async def test_repeated_identical_proposal_deduped(self, tmp_path):
        fr = FindingRegistry(str(tmp_path / "findings.jsonl"))
        for _ in range(2):  # two separate runs, identical proposal
            agent, store, _, _ = build(
                tmp_path,
                [reply(tool_name="probe", arguments={"target": TARGET}),
                 lambda ai: proposal_reply(store, dict(GOOD_PROPOSAL))],
                finding_registry=fr)
            await agent.run("assess the lab", [TARGET])
        assert len(fr.list()) == 1, "identical proposal must dedup"

    @pytest.mark.asyncio
    async def test_resume_does_not_duplicate_findings(self, tmp_path):
        fr = FindingRegistry(str(tmp_path / "findings.jsonl"))
        ckpt = str(tmp_path / "agent.json")
        gate = make_gate()
        # Run 1: collect evidence + propose, budget ends.
        agent1, store1, _, _ = build(
            tmp_path,
            [reply(tool_name="probe", arguments={"target": TARGET}),
             lambda ai: proposal_reply(store1, dict(GOOD_PROPOSAL))],
            gate=gate, finding_registry=fr,
            budget=AgentBudget(max_iterations=6, max_tool_executions=6,
                               max_seconds=60.0))
        await agent1.run("assess the lab", [TARGET], checkpoint_path=ckpt)
        assert len(fr.list()) == 1

        # Run 2: resume and propose the SAME finding again.
        agent2, store2, _, _ = build(
            tmp_path,
            [lambda ai: proposal_reply(store2, dict(GOOD_PROPOSAL))],
            gate=gate, finding_registry=fr)
        report2 = await agent2.run("assess the lab", [TARGET],
                                   checkpoint_path=ckpt)
        assert report2["resumed"] is True
        assert len(fr.list()) == 1, "resume must not duplicate findings"
        # Existing validation history preserved (no replace/overwrite).
        assert fr.list()[0].state == FindingState.DISCOVERED


# ---------------------------------------------------------------------------
# 9-12. Report integration
# ---------------------------------------------------------------------------


class TestReportIntegration:

    @pytest.mark.asyncio
    async def test_agent_finding_reaches_final_report(self, tmp_path):
        agent, store, fr, _ = build(
            tmp_path,
            [reply(tool_name="probe", arguments={"target": TARGET}),
             lambda ai: proposal_reply(store, dict(GOOD_PROPOSAL))])
        await agent.run("assess the lab", [TARGET])
        report = ReportGenerator().generate_comprehensive_report(
            {"vulnerabilities": [],
             "agent_findings": [f.to_dict() for f in fr.list()]})
        blob = json.dumps(report, default=str)
        assert "Server version banner disclosed" in blob
        assert "Agent assessment - unverified: suspected" in blob
        inner = report["athena_security_audit"]
        assert inner["audit_summary"]["total_vulnerabilities"] >= 1
        # Agent findings also land in the findings_registry section.
        assert any(e.get("id") == fr.list()[0].id
                   for e in inner["findings_registry"])

    def test_report_marks_validated_vs_unverified(self):
        unverified = agent_finding_to_vuln(
            {"title": "T1", "severity": "low", "state": "discovered",
             "metadata": {"assessment_label": "inconclusive"}})
        validated = agent_finding_to_vuln(
            {"title": "T2", "severity": "high", "state": "confirmed",
             "metadata": {}})
        assert unverified["verified"] is False
        assert unverified["assessment_label"] == "inconclusive"
        assert unverified["description"].startswith(
            "[Agent assessment - unverified: inconclusive]")
        assert validated["verified"] is True
        assert validated["description"].startswith(
            "[Agent assessment - validated]")
        # No manufactured CVE/score fields.
        assert "cve" not in unverified and "cvss" not in unverified

    @pytest.mark.asyncio
    async def test_empty_assessment_produces_no_fabricated_findings(
            self, tmp_path):
        agent, store, fr, _ = build(
            tmp_path,
            [reply(action="stop", stop_reason="no permitted actions")])
        report = await agent.run("assess the lab", [TARGET])
        assert report["findings"] == []
        assert fr.list() == []
        final = ReportGenerator().generate_comprehensive_report(
            {"vulnerabilities": [], "agent_findings": report["findings"]})
        blob = json.dumps(final, default=str)
        assert "Agent assessment" not in blob
        assert final["athena_security_audit"][
            "no_vulnerabilities_found"] is True

    @pytest.mark.asyncio
    async def test_secrets_redacted_in_findings_and_report(self, tmp_path):
        leaky = dict(GOOD_PROPOSAL,
                     description="Found password=hunter2secretvalue9 on the "
                                 "page source.")
        agent, store, fr, _ = build(
            tmp_path,
            [reply(tool_name="probe", arguments={"target": TARGET}),
             lambda ai: proposal_reply(store, leaky)])
        await agent.run("assess the lab", [TARGET])
        f = fr.list()[0]
        assert "hunter2secretvalue9" not in f.description
        final = ReportGenerator().generate_comprehensive_report(
            {"vulnerabilities": [], "agent_findings": [f.to_dict()]})
        assert "hunter2secretvalue9" not in json.dumps(final, default=str)

    def test_report_without_agent_findings_is_unchanged(self):
        """Backward compatibility: no agent key -> identical pipeline."""
        results = {"vulnerabilities": [
            {"type": "XSS", "severity": "HIGH", "url": "https://t/x",
             "description": "reflected"}]}
        report = ReportGenerator().generate_comprehensive_report(
            dict(results))
        assert "agent_findings" not in results  # input not mutated
        inner = report["athena_security_audit"]
        assert inner["audit_summary"]["total_vulnerabilities"] == 1
        blob = json.dumps(report, default=str)
        assert "Agent assessment" not in blob


# ---------------------------------------------------------------------------
# CLI report entry point: agent findings reach the real final report
# ---------------------------------------------------------------------------


class TestGenerateReportIntegration:

    @staticmethod
    def _agent_finding(registry, tmp_path, engagement_id, asset, title):
        f = Finding(engagement_id=engagement_id, title=title,
                    severity="low", affected_asset=asset,
                    description="observed", evidence_ids=["ev-1"],
                    detection_module="agent_assessment")
        registry.add(f)
        return f

    def test_generate_report_includes_scoped_agent_findings(
            self, tmp_path, monkeypatch):
        import athena
        import modules.findings as findings_mod
        reg = FindingRegistry(str(tmp_path / "findings.jsonl"))
        self._agent_finding(reg, tmp_path, "eng-1",
                            "https://lab.example.com", "Banner disclosed")
        self._agent_finding(reg, tmp_path, "eng-OTHER",
                            "https://elsewhere.example.com",
                            "Foreign engagement finding")
        monkeypatch.setattr(findings_mod, "FindingRegistry",
                            lambda *a, **k: reg)
        out = athena.generate_report(
            "https://lab.example.com", {}, [], output_format="json",
            output_path=str(tmp_path / "rpt"), engagement_id="eng-1")
        blob = (tmp_path / "rpt.json").read_text(encoding="utf-8")
        assert "Banner disclosed" in blob
        assert "Foreign engagement finding" not in blob, \
            "findings from other engagements must never leak into a report"
        assert out

    def test_generate_report_without_engagement_scopes_by_target(
            self, tmp_path, monkeypatch):
        import athena
        import modules.findings as findings_mod
        reg = FindingRegistry(str(tmp_path / "findings.jsonl"))
        self._agent_finding(reg, tmp_path, "eng-1",
                            "https://lab.example.com", "In-scope finding")
        self._agent_finding(reg, tmp_path, "eng-2",
                            "https://other.example.com", "Out-of-scope finding")
        monkeypatch.setattr(findings_mod, "FindingRegistry",
                            lambda *a, **k: reg)
        athena.generate_report(
            "https://lab.example.com", {}, [], output_format="json",
            output_path=str(tmp_path / "rpt2"))
        blob = (tmp_path / "rpt2.json").read_text(encoding="utf-8")
        assert "In-scope finding" in blob
        assert "Out-of-scope finding" not in blob

    def test_generate_report_without_agent_findings_is_clean(
            self, tmp_path, monkeypatch):
        import athena
        import modules.findings as findings_mod
        reg = FindingRegistry(str(tmp_path / "empty.jsonl"))
        monkeypatch.setattr(findings_mod, "FindingRegistry",
                            lambda *a, **k: reg)
        athena.generate_report(
            "https://lab.example.com", {}, [], output_format="json",
            output_path=str(tmp_path / "rpt3"), engagement_id="eng-1")
        blob = (tmp_path / "rpt3.json").read_text(encoding="utf-8")
        assert "Agent assessment" not in blob
        assert "agent_assessment" not in blob


# ---------------------------------------------------------------------------
# Decision-contract parsing (structure validated up front)
# ---------------------------------------------------------------------------


class TestProposalContract:

    def test_proposal_dict_parses(self):
        d = AgentDecision.from_dict({
            "action": "conclude",
            "finding_proposal": {"title": "x", "severity": "low"}})
        assert d.valid
        assert d.finding_proposal == {"title": "x", "severity": "low"}

    def test_non_dict_proposal_is_invalid(self):
        d = AgentDecision.from_dict({
            "action": "conclude", "finding_proposal": "confirm everything"})
        assert not d.valid
        assert "finding_proposal" in d.error

    def test_absent_proposal_defaults_none(self):
        d = AgentDecision.from_dict({"action": "conclude"})
        assert d.valid
        assert d.finding_proposal is None
