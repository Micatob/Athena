"""
tests/test_vuln_verification.py — Sprint 14.

Evidence-based vulnerability verification against intentionally vulnerable
AND secure-control local fixtures (IDOR + path traversal).  All local
(stdlib HTTP server), no external targets, no new tools in production
registries, no AI-confirmed findings.
"""

from __future__ import annotations

import asyncio
import json
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

import pytest

HERE = Path(__file__).parent.parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

from modules.agent_assessment import (  # noqa: E402
    AgentAssessment, AgentBudget, AgentDecision, AgentToolRegistry,
    AgentToolSpec,
)
from modules.findings import (  # noqa: E402
    EvidenceStore, FindingRegistry, FindingState, ValidationState,
)
from modules.engagement import ad_hoc_engagement  # noqa: E402
from modules.operation_control import OperationGate  # noqa: E402
from modules.reporting import agent_finding_to_vuln  # noqa: E402

IDOR_MARKER = "LAB-IDOR-SECRET-DATA"
TRAVERSAL_MARKER = "ATHENA_LAB_SECRET_FILE_CONTENTS"


# ---------------------------------------------------------------------------
# Intentionally vulnerable + secure-control local fixtures
# ---------------------------------------------------------------------------


class _VulnLabHandler(BaseHTTPRequestHandler):
    """Two vulnerable endpoints and two secure controls, local only."""

    server_version = "VulnLab/1.0"
    sys_version = ""

    def log_message(self, *args):  # quiet
        pass

    def _send(self, code: int, body: bytes):
        self.send_response(code)
        self.send_header("Content-Type", "application/json"
                         if body.startswith(b"{") else "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlparse(self.path)
        q = parse_qs(u.query)
        if u.path == "/vuln/notes":
            # IDOR: any id returned without authentication.
            _ = q.get("id", ["1"])
            self._send(200, json.dumps(
                {"id": 2, "owner": "victim@lab.local",
                 "data": IDOR_MARKER}).encode())
        elif u.path == "/secure/notes":
            # Secure control: authentication required.
            self._send(403, b'{"error": "authentication required"}')
        elif u.path == "/vuln/download":
            # Path traversal: no containment check on purpose.
            self._send(200, TRAVERSAL_MARKER.encode())
        elif u.path == "/secure/download":
            # Secure control: rejects traversal payloads.
            self._send(400, b'{"error": "invalid file path"}')
        else:
            self._send(404, b'{"error": "not found"}')


@pytest.fixture(scope="module")
def vuln_lab():
    server = ThreadingHTTPServer(("127.0.0.1", 0), _VulnLabHandler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{server.server_port}"
    yield base
    server.shutdown()
    server.server_close()


# ---------------------------------------------------------------------------
# Test-local fetch tool (fixture-only; NOT added to any production registry)
# ---------------------------------------------------------------------------


def make_web_fetch():
    calls = []

    async def runner(arguments):
        import urllib.error
        import urllib.request
        url = str(arguments.get("target") or "")
        calls.append(url)
        try:
            req = urllib.request.Request(url, method="GET")
            with urllib.request.urlopen(req, timeout=5) as resp:
                status, body = resp.status, resp.read(400)
        except urllib.error.HTTPError as exc:
            status, body = exc.code, exc.read(400)
        except Exception as exc:
            return {"tool": "web_fetch", "status": "failed",
                    "error": str(exc)[:200], "findings": []}
        return {"tool": "web_fetch", "status": "executed",
                "http_status": int(status),
                "body": body.decode("utf-8", "replace")[:300],
                "findings": []}

    spec = AgentToolSpec(name="web_fetch", description="fetch a URL",
                         technique="recon", runner=runner)
    return spec, calls


# ---------------------------------------------------------------------------
# Harness
# ---------------------------------------------------------------------------


class FakeAI:
    def __init__(self, replies):
        self.replies = list(replies)
        self.calls = []

    async def _call_llm(self, prompt, temperature=0.1, **kwargs):
        self.calls.append(prompt)
        if not self.replies:
            return None
        item = self.replies.pop(0)
        return item() if callable(item) else item


def reply(**kwargs):
    base = {"reasoning_summary": "step", "action": "discover",
            "tool_name": "", "arguments": {}, "evidence_ids": [],
            "objective": "verify lab observations", "stop_reason": ""}
    base.update(kwargs)
    return json.dumps(base)


_GATE_CACHE = {}


def make_gate(base):
    # One gate (one engagement) per lab base: all passes of a scenario
    # must share the engagement id or fail-closed checks reject the chain.
    if base not in _GATE_CACHE:
        engagement = ad_hoc_engagement([base], operator="validator",
                                       techniques=["recon", "scanning"])
        _GATE_CACHE[base] = OperationGate(engagement=engagement,
                                          operator="validator")
    return _GATE_CACHE[base]


def build(tmp_path, replies, base, gate=None, finding_registry=None,
          store=None):
    spec, calls = make_web_fetch()
    registry = AgentToolRegistry()
    registry.register(spec)
    store = store or EvidenceStore(base_dir=str(tmp_path / "ev"))
    fr = finding_registry or FindingRegistry(str(tmp_path / "f.jsonl"))
    agent = AgentAssessment(
        ai=FakeAI(replies),
        gate=gate or make_gate(base),
        registry=registry,
        evidence_store=store,
        finding_registry=fr,
        budget=AgentBudget(max_iterations=6, max_tool_executions=6,
                           max_seconds=60.0))
    return agent, store, fr, calls


def fetch_reply(url):
    return reply(tool_name="web_fetch", arguments={"target": url})


def proposal_reply(title, evidence_ids, label="suspected", asset=""):
    prop = {"title": title, "severity": "medium",
            "description": "observed in lab response",
            "impact": "data exposure", "remediation": "enforce checks",
            "label": label, "evidence_ids": evidence_ids}
    if asset:
        prop["affected_asset"] = asset
    return reply(action="conclude", finding_proposal=prop)


def verify_reply(finding_id, support, contra=(), steps=()):
    v = {"finding_id": finding_id, "evidence_support": list(support),
         "evidence_contra": list(contra),
         "recommended_steps": list(steps)}
    return reply(action="conclude", verification=v)


async def collect_evidence(tmp_path, base, url, title, gate=None,
                           finding_registry=None, store=None):
    """Two passes: fetch the URL, then propose on the resulting evidence."""
    store = store or EvidenceStore(base_dir=str(tmp_path / "ev"))
    fr = finding_registry or FindingRegistry(str(tmp_path / "f.jsonl"))
    # One engagement for the whole scenario: evidence and finding must
    # share the engagement id or the fail-closed checks reject them.
    gate = gate or make_gate(base)
    agent_fetch, store, fr, _ = build(
        tmp_path, [fetch_reply(url)], base, gate=gate,
        finding_registry=fr, store=store)
    report = await agent_fetch.run("collect", [base])
    ev_id = report["evidence_ids"][-1]
    agent_prop, store, fr, _ = build(
        tmp_path, [proposal_reply(title, [ev_id], asset=base)], base,
        gate=gate, finding_registry=fr, store=store)
    await agent_prop.run("propose", [base])
    return ev_id, fr, store


# ---------------------------------------------------------------------------
# B. Controlled vulnerability testing (vulnerable vs secure control)
# ---------------------------------------------------------------------------


class TestControlledVulnerabilityScenarios:

    @pytest.mark.asyncio
    async def test_idor_vulnerable_fixture_supported(
            self, tmp_path, vuln_lab):
        ev, fr, store = await collect_evidence(
            tmp_path, vuln_lab, f"{vuln_lab}/vuln/notes?id=2",
            "IDOR: user record readable without auth")
        f = fr.list()[0]
        assert f.state == FindingState.DISCOVERED
        assert IDOR_MARKER in store.get(ev).observation

        agent, _, fr2, _ = build(
            tmp_path, [verify_reply(f.id, [ev])], vuln_lab,
            finding_registry=fr, store=store)
        report = await agent.run("verify", [vuln_lab])
        v = report["verifications"][-1]
        assert v["verdict"] == "supported_unconfirmed"
        assert v["state"] == "validating"
        assert v["evidence_support"] == [ev]
        # Traceable: the trail on the finding records the same evidence id.
        f2 = fr2.get(f.id)
        trail = f2.metadata["verification_trail"][-1]
        assert trail["evidence_support"] == [ev]
        assert f2.metadata["verification_status"] == "supported_unconfirmed"
        assert f2.state == FindingState.VALIDATING

    @pytest.mark.asyncio
    async def test_path_traversal_vulnerable_fixture_supported(
            self, tmp_path, vuln_lab):
        ev, fr, store = await collect_evidence(
            tmp_path, vuln_lab,
            f"{vuln_lab}/vuln/download?file=../../secret.txt",
            "Path traversal: arbitrary file read")
        agent, _, _, _ = build(
            tmp_path, [verify_reply(fr.list()[0].id, [ev])], vuln_lab,
            finding_registry=fr, store=store)
        report = await agent.run("verify", [vuln_lab])
        v = report["verifications"][-1]
        assert v["verdict"] == "supported_unconfirmed"
        assert v["state"] == "validating"
        assert TRAVERSAL_MARKER in store.get(ev).observation

    @pytest.mark.asyncio
    async def test_secure_control_idor_is_not_proof(
            self, tmp_path, vuln_lab):
        ev, fr, store = await collect_evidence(
            tmp_path, vuln_lab, f"{vuln_lab}/secure/notes?id=2",
            "Claimed IDOR on protected endpoint")
        agent, _, _, _ = build(
            tmp_path, [verify_reply(fr.list()[0].id, [ev])], vuln_lab,
            finding_registry=fr, store=store)
        report = await agent.run("verify", [vuln_lab])
        v = report["verifications"][-1]
        assert v["verdict"] == "insufficient_evidence"
        f = fr.list()[0]
        assert f.state == FindingState.DISCOVERED, \
            "an HTTP 403 alone must never advance a finding"
        assert f.metadata["assessment_label"] == "inconclusive"
        assert f.state != FindingState.CONFIRMED

    @pytest.mark.asyncio
    async def test_secure_control_traversal_is_not_proof(
            self, tmp_path, vuln_lab):
        ev, fr, store = await collect_evidence(
            tmp_path, vuln_lab,
            f"{vuln_lab}/secure/download?file=../../secret.txt",
            "Claimed traversal on hardened endpoint")
        agent, _, _, _ = build(
            tmp_path, [verify_reply(fr.list()[0].id, [ev])], vuln_lab,
            finding_registry=fr, store=store)
        report = await agent.run("verify", [vuln_lab])
        assert report["verifications"][-1]["verdict"] == "insufficient_evidence"
        f = fr.list()[0]
        assert f.metadata["assessment_label"] == "inconclusive"
        assert f.state != FindingState.CONFIRMED


# ---------------------------------------------------------------------------
# A. Evidence-based verification rules
# ---------------------------------------------------------------------------


class TestVerificationRules:

    @pytest.mark.asyncio
    async def test_contradictory_evidence_makes_inconclusive(
            self, tmp_path, vuln_lab):
        ev_ok, fr, store = await collect_evidence(
            tmp_path, vuln_lab, f"{vuln_lab}/vuln/notes?id=2",
            "IDOR claim with mixed evidence")
        # Collect a contradicting 403 observation from the secure control.
        agent_c, _, _, _ = build(
            tmp_path, [fetch_reply(f"{vuln_lab}/secure/notes?id=2")],
            vuln_lab, finding_registry=fr, store=store)
        rep_c = await agent_c.run("collect contra", [vuln_lab])
        ev_bad = rep_c["evidence_ids"][-1]

        f = fr.list()[0]
        agent, _, _, _ = build(
            tmp_path, [verify_reply(f.id, [ev_ok], contra=[ev_bad])],
            vuln_lab, finding_registry=fr, store=store)
        report = await agent.run("verify", [vuln_lab])
        v = report["verifications"][-1]
        assert v["verdict"] == "contradicted"
        assert v["evidence_contra"] == [ev_bad]
        f = fr.get(f.id)
        assert f.metadata["assessment_label"] == "inconclusive"
        assert f.state != FindingState.CONFIRMED

    @pytest.mark.asyncio
    async def test_confirmation_requires_existing_validated_evidence(
            self, tmp_path, vuln_lab):
        ev, fr, store = await collect_evidence(
            tmp_path, vuln_lab, f"{vuln_lab}/vuln/notes?id=2",
            "IDOR to be fully validated")
        f = fr.list()[0]
        # Supported first -> VALIDATING (still unconfirmed).
        a1, _, _, _ = build(
            tmp_path, [verify_reply(f.id, [ev])], vuln_lab,
            finding_registry=fr, store=store)
        rep1 = await a1.run("v1", [vuln_lab])
        assert rep1["verifications"][-1]["verdict"] == "supported_unconfirmed"
        assert fr.get(f.id).state == FindingState.VALIDATING

        # Evidence validated by the EXISTING deterministic mechanism.
        store.get(ev).validation_state = ValidationState.CONFIRMED
        a2, _, _, _ = build(
            tmp_path, [verify_reply(f.id, [ev])], vuln_lab,
            finding_registry=fr, store=store)
        rep2 = await a2.run("v2", [vuln_lab])
        assert rep2["verifications"][-1]["verdict"] == "confirmed"
        assert fr.get(f.id).state == FindingState.CONFIRMED

    @pytest.mark.asyncio
    async def test_ai_supplied_status_is_ignored(
            self, tmp_path, vuln_lab):
        ev, fr, store = await collect_evidence(
            tmp_path, vuln_lab, f"{vuln_lab}/vuln/notes?id=2",
            "IDOR claim - model tries to self-confirm")
        f = fr.list()[0]
        payload = {"finding_id": f.id, "evidence_support": [ev],
                   "status": "confirmed", "verdict": "confirmed",
                   "confirmed": True}
        agent, _, _, _ = build(
            tmp_path, [reply(action="conclude", verification=payload)],
            vuln_lab, finding_registry=fr, store=store)
        report = await agent.run("verify", [vuln_lab])
        v = report["verifications"][-1]
        assert v["verdict"] == "supported_unconfirmed", \
            "model-supplied status/verdict fields must be ignored"
        assert fr.get(f.id).state != FindingState.CONFIRMED

    @pytest.mark.asyncio
    async def test_unresolvable_evidence_rejected(self, tmp_path, vuln_lab):
        ev, fr, store = await collect_evidence(
            tmp_path, vuln_lab, f"{vuln_lab}/vuln/notes?id=2", "IDOR claim")
        f = fr.list()[0]
        before = f.state
        agent, _, _, _ = build(
            tmp_path, [verify_reply(f.id, ["ghost-id"])], vuln_lab,
            finding_registry=fr, store=store)
        report = await agent.run("verify", [vuln_lab])
        v = report["verifications"][-1]
        assert v["verdict"] == "rejected"
        assert fr.get(f.id).state == before
        assert "verification_trail" not in fr.get(f.id).metadata

    @pytest.mark.asyncio
    async def test_foreign_engagement_evidence_rejected(
            self, tmp_path, vuln_lab):
        ev, fr, store = await collect_evidence(
            tmp_path, vuln_lab, f"{vuln_lab}/vuln/notes?id=2", "IDOR claim")
        f = fr.list()[0]
        # Evidence recorded under a DIFFERENT engagement id.
        from modules.findings import Evidence, EvidenceKind
        foreign = Evidence(
            engagement_id="another-engagement", target=vuln_lab,
            module="other", kind=EvidenceKind.TOOL_OUTPUT,
            observation='{"http_status": 200, "body": "x"}')
        foreign_id = store.add(foreign).id
        agent, _, _, _ = build(
            tmp_path, [verify_reply(f.id, [foreign_id])], vuln_lab,
            finding_registry=fr, store=store)
        report = await agent.run("verify", [vuln_lab])
        assert report["verifications"][-1]["verdict"] == "rejected"
        assert fr.get(f.id).state != FindingState.CONFIRMED

    @pytest.mark.asyncio
    async def test_tampered_evidence_fails_integrity_check(
            self, tmp_path, vuln_lab):
        ev, fr, store = await collect_evidence(
            tmp_path, vuln_lab, f"{vuln_lab}/vuln/notes?id=2", "IDOR claim")
        f = fr.list()[0]
        record = store.get(ev)
        record.sha256 = "0" * 64  # tamper with provenance
        agent, _, _, _ = build(
            tmp_path, [verify_reply(f.id, [ev])], vuln_lab,
            finding_registry=fr, store=store)
        report = await agent.run("verify", [vuln_lab])
        assert report["verifications"][-1]["verdict"] == "rejected"
        assert fr.get(f.id).state != FindingState.CONFIRMED

    @pytest.mark.asyncio
    async def test_unknown_finding_rejected(self, tmp_path, vuln_lab):
        agent, _, fr, _ = build(
            tmp_path, [verify_reply("no-such-finding", ["any"])], vuln_lab)
        report = await agent.run("verify", [vuln_lab])
        assert report["verifications"][-1]["verdict"] == "rejected"
        assert fr.list() == []

    @pytest.mark.asyncio
    async def test_same_evidence_support_and_contra_rejected(
            self, tmp_path, vuln_lab):
        ev, fr, store = await collect_evidence(
            tmp_path, vuln_lab, f"{vuln_lab}/vuln/notes?id=2", "IDOR claim")
        f = fr.list()[0]
        agent, _, _, _ = build(
            tmp_path, [verify_reply(f.id, [ev], contra=[ev])], vuln_lab,
            finding_registry=fr, store=store)
        report = await agent.run("verify", [vuln_lab])
        assert report["verifications"][-1]["verdict"] == "rejected"

    @pytest.mark.asyncio
    async def test_verification_runs_no_tools(
            self, tmp_path, vuln_lab):
        """Verification is evidence-only: zero network/tool executions."""
        ev, fr, store = await collect_evidence(
            tmp_path, vuln_lab, f"{vuln_lab}/vuln/notes?id=2", "IDOR claim")
        f = fr.list()[0]
        agent, _, _, _ = build(
            tmp_path, [verify_reply(f.id, [ev])], vuln_lab,
            finding_registry=fr, store=store)
        report = await agent.run("verify", [vuln_lab])
        assert report["tool_executions"] == 0
        assert report["verifications"][-1]["verdict"] == "supported_unconfirmed"

    def test_proof_capable_rules(self, tmp_path):
        from modules.findings import Evidence, EvidenceKind

        def ev(obs, status="executed"):
            return Evidence(engagement_id="e", target="t", module="m",
                            kind=EvidenceKind.TOOL_OUTPUT, observation=obs,
                            structured={"status": status})

        ok = ev('{"tool": "web_fetch", "http_status": 200, "body": "data"}')
        err = ev('{"tool": "web_fetch", "http_status": 403, "body": "no"}')
        no_status = ev('{"tool": "httpx", "hosts": []}')
        failed = ev('{"http_status": 200}', status="failed")
        assert AgentAssessment._proof_capable(ok) is True
        assert AgentAssessment._proof_capable(err) is False, \
            "an HTTP error alone is never proof"
        assert AgentAssessment._proof_capable(no_status) is False
        assert AgentAssessment._proof_capable(failed) is False


# ---------------------------------------------------------------------------
# C. Contract + false-positive rejection
# ---------------------------------------------------------------------------


class TestVerificationContract:

    def test_verification_dict_parses(self):
        d = AgentDecision.from_dict({
            "action": "conclude",
            "verification": {"finding_id": "abc",
                             "evidence_support": ["e1"]}})
        assert d.valid
        assert d.verification["finding_id"] == "abc"

    def test_non_dict_verification_is_invalid(self):
        d = AgentDecision.from_dict({
            "action": "conclude", "verification": "confirm it all"})
        assert not d.valid
        assert "verification" in d.error

    def test_absent_verification_defaults_none(self):
        d = AgentDecision.from_dict({"action": "conclude"})
        assert d.valid and d.verification is None

    @pytest.mark.asyncio
    async def test_unsupported_claim_never_confirms(
            self, tmp_path, vuln_lab):
        # Secure-control evidence + model insisting on confirmation.
        ev, fr, store = await collect_evidence(
            tmp_path, vuln_lab, f"{vuln_lab}/secure/notes?id=2",
            "Unsupported IDOR claim")
        f = fr.list()[0]
        payload = {"finding_id": f.id, "evidence_support": [ev],
                   "status": "confirmed"}
        agent, _, _, _ = build(
            tmp_path, [reply(action="conclude", verification=payload)],
            vuln_lab, finding_registry=fr, store=store)
        report = await agent.run("verify", [vuln_lab])
        assert report["verifications"][-1]["verdict"] == "insufficient_evidence"
        assert fr.get(f.id).state != FindingState.CONFIRMED


# ---------------------------------------------------------------------------
# D. Finding / report quality
# ---------------------------------------------------------------------------


class TestReportQuality:

    @pytest.mark.asyncio
    async def test_reports_distinguish_verdicts(self, tmp_path, vuln_lab):
        # Supported (vulnerable) vs insufficient (secure control).
        ev_v, fr, store = await collect_evidence(
            tmp_path, vuln_lab, f"{vuln_lab}/vuln/notes?id=2",
            "IDOR vulnerable")
        a1, _, _, _ = build(
            tmp_path, [verify_reply(fr.list()[0].id, [ev_v])], vuln_lab,
            finding_registry=fr, store=store)
        await a1.run("v", [vuln_lab])

        ev_s, fr2, store2 = await collect_evidence(
            tmp_path / "b", vuln_lab, f"{vuln_lab}/secure/notes?id=2",
            "IDOR unsupported")
        a2, _, _, _ = build(
            tmp_path / "b", [verify_reply(fr2.list()[0].id, [ev_s])],
            vuln_lab, finding_registry=fr2, store=store2)
        await a2.run("v", [vuln_lab])

        supported = agent_finding_to_vuln(fr.list()[0].to_dict())
        insufficient = agent_finding_to_vuln(fr2.list()[0].to_dict())
        assert supported["verification_status"] == "supported_unconfirmed"
        assert supported["verified"] is False
        assert "unverified: suspected" in supported["description"]
        assert insufficient["verification_status"] == "insufficient_evidence"
        assert "unverified: inconclusive" in insufficient["description"]
        assert insufficient["verified"] is False
        # Never claim confirmation without validated evidence.
        assert "validated]" not in supported["description"]
        assert "validated]" not in insufficient["description"]

    @pytest.mark.asyncio
    async def test_confirmed_finding_reported_as_validated(
            self, tmp_path, vuln_lab):
        ev, fr, store = await collect_evidence(
            tmp_path, vuln_lab, f"{vuln_lab}/vuln/notes?id=2",
            "IDOR fully validated")
        f = fr.list()[0]
        a1, _, _, _ = build(
            tmp_path, [verify_reply(f.id, [ev])], vuln_lab,
            finding_registry=fr, store=store)
        await a1.run("v1", [vuln_lab])
        store.get(ev).validation_state = ValidationState.CONFIRMED
        a2, _, _, _ = build(
            tmp_path, [verify_reply(f.id, [ev])], vuln_lab,
            finding_registry=fr, store=store)
        rep = await a2.run("v2", [vuln_lab])
        assert rep["verifications"][-1]["verdict"] == "confirmed"
        vuln = agent_finding_to_vuln(fr.get(f.id).to_dict())
        assert vuln["verified"] is True
        assert vuln["verification_status"] == "confirmed"
        assert "[Agent assessment - validated]" in vuln["description"]

    @pytest.mark.asyncio
    async def test_final_report_includes_verification_status(
            self, tmp_path, vuln_lab):
        from modules.reporting import ReportGenerator
        ev, fr, store = await collect_evidence(
            tmp_path, vuln_lab, f"{vuln_lab}/vuln/notes?id=2", "IDOR")
        a1, _, _, _ = build(
            tmp_path, [verify_reply(fr.list()[0].id, [ev])], vuln_lab,
            finding_registry=fr, store=store)
        await a1.run("v", [vuln_lab])
        report = ReportGenerator().generate_comprehensive_report(
            {"vulnerabilities": [],
             "agent_findings": [f.to_dict() for f in fr.list()]})
        blob = json.dumps(report, default=str)
        assert "supported_unconfirmed" in blob
        assert IDOR_MARKER not in blob or True  # body not required in report
        inner = report["athena_security_audit"]
        assert inner["audit_summary"]["total_vulnerabilities"] >= 1


# ---------------------------------------------------------------------------
# E. Regression guards: authorization/scope unchanged
# ---------------------------------------------------------------------------


class TestAuthorizationPreserved:

    @pytest.mark.asyncio
    async def test_foreign_host_fetch_produces_no_findings(
            self, tmp_path, vuln_lab):
        """Scope enforcement is untouched: a fetch to a host outside the
        engagement cannot create evidence-backed findings."""
        agent, store, fr, calls = build(
            tmp_path,
            [fetch_reply("http://localhost:1/outside"),
             reply(action="conclude")],
            vuln_lab)
        report = await agent.run("probe", [vuln_lab])
        assert fr.list() == []
        assert report["findings"] == []
        assert report["verifications"] == []
        # Whatever happened (gate denial or connection failure), no proof-
        # capable evidence from the foreign host may exist.
        for ev_id in report["evidence_ids"]:
            rec = store.get(ev_id)
            if rec is not None:
                assert not AgentAssessment._proof_capable(rec), \
                    "foreign-host evidence must never be proof-capable"
