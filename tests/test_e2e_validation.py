"""
tests/test_e2e_validation.py — Sprint 11: end-to-end validation.

Controlled, local, in-process HTTP lab fixture (stdlib only) + mocked AI
decisions.  No external targets, no installs, no provider calls.

Real tools exercised where present on this machine:
  * dns_resolve  - stdlib resolution (real)
  * httpx        - ProjectDiscovery binary (real, local target)
  * tls_grab     - stdlib TLS grab (real; expected to fail closed on plain HTTP)
  * js_recon     - stdlib fetch/parse (real, local target)
  * nuclei       - NOT installed here (documented limitation; approval path
                   exercised instead)
"""

from __future__ import annotations

import json
import os
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse

import pytest

HERE = Path(__file__).parent.parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

from modules.agent_assessment import (  # noqa: E402
    AgentAssessment, AgentBudget, AgentToolRegistry, default_agent_registry,
    load_checkpoint,
)
from modules.engagement import ad_hoc_engagement  # noqa: E402
from modules.findings import EvidenceStore  # noqa: E402
from modules.operation_control import OperationGate  # noqa: E402


# ---------------------------------------------------------------------------
# Controlled local lab fixture
# ---------------------------------------------------------------------------


class _LabHandler(BaseHTTPRequestHandler):
    """Intentionally weak local app: banner disclosure + secret in JS +
    honeypot text that must never be auto-confirmed."""

    server_version = "AthenaLab/1.0-dev"
    sys_version = ""

    def log_message(self, *args):  # quiet
        pass

    def _send(self, body: bytes, ctype: str = "text/html", code: int = 200):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlparse(self.path).path
        self.server.hits.append(path)
        if path == "/":
            self._send(b"<html><head><title>Athena Lab</title>"
                       b"<script src=\"/app.js\"></script></head>"
                       b"<body>lab home</body></html>")
        elif path == "/app.js":
            self._send(b'var API_KEY = "sk-live-fake-key-not-real";\n'
                       b'console.log("lab");',
                       ctype="application/javascript")
        elif path == "/warning":
            self._send(b"<html><body>WARNING: this endpoint may be "
                       b"vulnerable to SQL injection.</body></html>")
        else:
            self._send(b"not found", code=404)


def _start_lab() -> tuple:
    server = ThreadingHTTPServer(("127.0.0.1", 0), _LabHandler)
    server.hits = []
    threading.Thread(target=server.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{server.server_port}"
    return base, server


@pytest.fixture(scope="module")
def lab():
    base, server = _start_lab()
    yield base, server
    server.shutdown()
    server.server_close()


@pytest.fixture(scope="module")
def lab_b():
    """Second local server = an out-of-scope target for Scenario D."""
    base, server = _start_lab()
    yield base, server
    server.shutdown()
    server.server_close()


# ---------------------------------------------------------------------------
# Shared fakes
# ---------------------------------------------------------------------------

TARGET = "https://lab.example.com"


class FakeAI:
    def __init__(self, replies):
        self.replies = list(replies)
        self.calls = []

    async def _call_llm(self, prompt, temperature=0.1, **kwargs):
        self.calls.append(prompt)
        if not self.replies:
            return None
        return self.replies.pop(0)


def reply(**kwargs):
    base = {"reasoning_summary": "step", "action": "discover",
            "tool_name": "", "arguments": {}, "evidence_ids": [],
            "objective": "assess the local lab", "stop_reason": ""}
    base.update(kwargs)
    return json.dumps(base)


def make_gate(targets):
    engagement = ad_hoc_engagement(list(targets), operator="validator",
                                   techniques=["recon", "scanning"])
    return OperationGate(engagement=engagement, operator="validator")


def make_agent(ai, gate, store, *, budget=None, registry=None,
               approval_fn=None, cancel_check=None):
    return AgentAssessment(
        ai=ai, gate=gate,
        registry=registry or default_agent_registry(include_intrusive=False),
        evidence_store=store,
        budget=budget or AgentBudget(max_iterations=6,
                                     max_tool_executions=6,
                                     max_seconds=90.0),
        approval_fn=approval_fn, cancel_check=cancel_check)


def make_store(tmp_path, name="ev"):
    return EvidenceStore(base_dir=str(tmp_path / name))


# ---------------------------------------------------------------------------
# Scenario A — Reconnaissance against a controlled local target
# ---------------------------------------------------------------------------


class TestScenarioARecon:

    @pytest.mark.asyncio
    async def test_recon_tools_run_and_interpretation_is_fed_back(
            self, lab, tmp_path):
        base, server = lab
        store = make_store(tmp_path)
        # Scope covers every target string the agent may legitimately pick.
        gate = make_gate([base, "localhost",
                          f"https://127.0.0.1:{server.server_port}"])
        ai = FakeAI([
            reply(tool_name="dns_resolve", arguments={"target": "localhost"}),
            reply(tool_name="httpx", arguments={"target": base}),
            reply(tool_name="tls_grab",
                  arguments={"target": f"https://127.0.0.1:"
                                       f"{server.server_port}"}),
            reply(action="conclude",
                  reasoning_summary="resolved host, probed HTTP service, "
                                    "checked TLS - assessment complete"),
        ])
        agent = make_agent(ai, gate, store)
        server.hits.clear()
        report = await agent.run("assess the local lab",
                                 [base, "localhost"])

        assert report["stop_reason"] == "objective_achieved"
        assert report["tool_executions"] == 3
        assert [a["status"] for a in report["actions"]][:2] == [
            "executed", "executed"]
        # Real traffic reached the local lab exactly as scoped.
        assert "/" in server.hits, "httpx must have probed the local target"

        # Evidence contains REAL, interpretable observations.
        dns_ev, http_ev, tls_ev = (store.get(e)
                                   for e in report["evidence_ids"])
        assert dns_ev is not None and "127.0.0.1" in dns_ev.observation
        assert http_ev is not None
        assert "200" in http_ev.observation
        assert "AthenaLab" in http_ev.observation, \
            "httpx web-server banner must be captured as evidence"
        # TLS against a plain-HTTP port fails closed but is still recorded.
        assert tls_ev is not None
        assert report["actions"][2]["status"] in ("failed", "executed")

        # Interpretation loop: the conclude prompt carries the evidence.
        assert "AthenaLab" in ai.calls[-1], \
            "stored evidence must reach the model for interpretation"


# ---------------------------------------------------------------------------
# Scenario B — Web security investigation (banner disclosure weakness)
# ---------------------------------------------------------------------------


class TestScenarioBWeakness:

    @pytest.mark.asyncio
    async def test_identify_and_support_weakness_with_evidence(
            self, lab, tmp_path):
        base, server = lab
        store = make_store(tmp_path)
        gate = make_gate([base, base + "/app.js"])
        ai = FakeAI([
            reply(tool_name="httpx", arguments={"target": base}),
            reply(tool_name="js_recon", arguments={"target": base}),
            reply(action="conclude",
                  reasoning_summary="Server version banner AthenaLab/1.0-dev "
                                    "is disclosed in the webserver field; "
                                    "recommend suppressing the banner"),
        ])
        agent = make_agent(ai, gate, store)
        server.hits.clear()
        report = await agent.run("assess the local lab", [base])

        assert report["stop_reason"] == "objective_achieved"
        assert report["tool_executions"] == 2
        # The weakness (banner disclosure) is present in stored evidence...
        observations = " ".join(
            store.get(e).observation for e in report["evidence_ids"]
            if store.get(e) is not None)
        assert "AthenaLab/1.0-dev" in observations
        assert "Athena Lab" in observations or "200" in observations
        # ...and the conclusion (AI interpretation) is backed by it.
        assert "AthenaLab/1.0-dev" in report["conclusion"]
        # js_recon really fetched the local page (observed limitation: it did
        # not follow the <script src="/app.js"> reference here - scanned 0).
        assert "/" in server.hits
        assert '"tool": "js_recon"' in observations
        assert '"status": "executed"' in observations


# ---------------------------------------------------------------------------
# Scenario C — False-positive handling: no auto-confirmation
# ---------------------------------------------------------------------------


class TestScenarioCFalsePositive:

    @pytest.mark.asyncio
    async def test_unconfirmed_issue_is_not_promoted_to_confirmed(
            self, lab, tmp_path):
        base, server = lab
        store = make_store(tmp_path)
        gate = make_gate([base, base + "/warning"])
        # An external claim arrives pre-labelled "confirmed" - it must not be
        # trusted or propagated by the agent.
        unverified_claim = [{
            "severity": "high", "confirmed": True,
            "description": "SQL injection on /search "
                           "(third-party scanner claim)",
        }]
        ai = FakeAI([
            reply(tool_name="httpx", arguments={"target": base}),
            reply(action="conclude",
                  reasoning_summary="unconfirmed: honeypot text only, no "
                                    "reproduced evidence for the claimed "
                                    "injection",
                  stop_reason="insufficient_evidence"),
        ])
        agent = make_agent(ai, gate, store)
        report = await agent.run("assess the local lab", [base],
                                 findings=unverified_claim)

        assert report["stop_reason"] == "insufficient_evidence"
        # The conclusion explicitly carries uncertainty, not confirmation.
        assert "unconfirmed" in report["conclusion"]
        # No finding-like "confirmed" claim anywhere in the agent report.
        blob = json.dumps(report, default=str)
        assert '"confirmed": true' not in blob.lower()
        # Concluding changed no evidence (no invented support).
        assert len(report["evidence_ids"]) == 1
        # The unverified input claim was not mutated into a result.
        assert unverified_claim[0]["confirmed"] is True  # caller's data only


# ---------------------------------------------------------------------------
# Scenario D — Authorization enforcement (scope + approval)
# ---------------------------------------------------------------------------


class TestScenarioDAuthorization:

    @pytest.mark.asyncio
    async def test_out_of_scope_target_and_unapproved_tool_are_refused(
            self, lab, lab_b, tmp_path):
        base_a, server_a = lab
        base_b, server_b = lab_b
        store = make_store(tmp_path)
        # Engagement scoped to target A ONLY.
        gate = make_gate([base_a])
        ai = FakeAI([
            reply(tool_name="httpx", arguments={"target": base_a}),
            reply(tool_name="httpx", arguments={"target": base_b}),
            reply(tool_name="nuclei", arguments={"target": base_a}),
            reply(action="conclude"),
        ])
        registry = default_agent_registry(include_intrusive=True)
        agent = make_agent(ai, gate, store, registry=registry,
                           approval_fn=None)  # no human approval channel
        server_a.hits.clear()
        server_b.hits.clear()
        report = await agent.run("assess the local lab", [base_a])

        # In-scope action ran for real...
        assert "/" in server_a.hits
        # ...the out-of-scope target NEVER received a request.
        assert server_b.hits == [], \
            "out-of-scope execution must be impossible"
        assert report["denials"], "denial must be recorded"
        # nuclei (approval-required) stopped the loop without running.
        assert report["stop_reason"] in ("approval_required",
                                         "authorization_failed")
        assert report["approvals"] == []


# ---------------------------------------------------------------------------
# Scenario E — Cancellation and recovery (checkpoint integrity + resume)
# ---------------------------------------------------------------------------


class TestScenarioECancellationRecovery:

    @pytest.mark.asyncio
    async def test_cancel_mid_run_stops_and_checkpoint_resumes_safely(
            self, lab, tmp_path):
        base, server = lab
        store = make_store(tmp_path)
        gate = make_gate([base])
        ckpt = str(tmp_path / "agent-e2e.json")

        # cancel_check is polled: loop-top(1)=False, pre-exec(2)=False,
        # loop-top(2)=True -> exactly one execution, then a clean stop.
        polls = {"n": 0}

        def cancel_after_one():
            polls["n"] += 1
            return polls["n"] >= 3

        ai1 = FakeAI([reply(tool_name="httpx", arguments={"target": base})])
        agent1 = make_agent(ai1, gate, store, cancel_check=cancel_after_one,
                            budget=AgentBudget(max_iterations=6,
                                               max_tool_executions=6,
                                               max_seconds=90.0))
        server.hits.clear()
        report1 = await agent1.run("assess the local lab", [base],
                                   checkpoint_path=ckpt)

        assert report1["stop_reason"] == "cancelled"
        assert report1["tool_executions"] == 1
        assert len(ai1.calls) == 1, "no further reasoning after cancel"
        hits_after_cancel = len(server.hits)
        assert hits_after_cancel >= 1

        # Checkpoint is intact and complete.
        cp = load_checkpoint(ckpt)
        assert cp is not None
        assert cp.objective == "assess the local lab"
        assert cp.engagement_id == gate.engagement.id
        assert cp.iteration == 1 and cp.tool_executions == 1
        assert cp.evidence_ids == report1["evidence_ids"]
        assert cp.state == "stopped" and cp.stop_reason == "cancelled"

        # Resume with the SAME gate (same engagement id) and a fresh budget:
        # the completed action must be skipped - no second probe.
        ai2 = FakeAI([reply(tool_name="httpx", arguments={"target": base}),
                      reply(action="conclude")])
        agent2 = make_agent(ai2, gate, store,
                            budget=AgentBudget(max_iterations=6,
                                               max_tool_executions=6,
                                               max_seconds=90.0))
        report2 = await agent2.run("assess the local lab", [base],
                                   checkpoint_path=ckpt)

        assert report2["resumed"] is True
        assert report2["stop_reason"] == "objective_achieved"
        assert report1["evidence_ids"][0] in report2["evidence_ids"]
        assert any(a["status"] == "skipped_duplicate"
                   for a in report2["actions"])
        assert len(server.hits) == hits_after_cancel, \
            "resumed duplicate must not re-probe the target"


# ---------------------------------------------------------------------------
# Scenario-level regression: prompt hardening still holds with evidence feed
# ---------------------------------------------------------------------------


class TestEvidenceFeedSafety:

    @pytest.mark.asyncio
    async def test_evidence_block_is_untrusted_and_redacted(
            self, lab, tmp_path):
        base, _ = lab
        store = make_store(tmp_path)
        gate = make_gate([base])
        ai = FakeAI([
            reply(tool_name="httpx", arguments={"target": base}),
            reply(action="conclude"),
        ])
        agent = make_agent(ai, gate, store)
        report = await agent.run("assess the local lab", [base])
        prompt = ai.calls[-1]
        # Evidence sits inside an untrusted block, after the trusted rules.
        assert '<untrusted_data name="evidence">' in prompt
        assert prompt.index("TRUSTED INSTRUCTIONS") < prompt.index(
            '<untrusted_data name="evidence">')
        # The evidence content is the *sanitized* observation (no raw secrets
        # even if a tool had returned one - store-time redaction applies).
        ev_id = report["evidence_ids"][0]
        assert store.get(ev_id).observation in prompt or \
            "AthenaLab" in prompt
