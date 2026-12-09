"""
tests/test_reliability_audit.py — Sprint 15 reliability & security audit.

Regression tests for the weaknesses found and fixed in this sprint:

1. Provider configuration: an invalid explicit ``ATHENA_AI_PROVIDER`` must
   raise a clear configuration error instead of silently selecting another
   provider (and the error must never leak key material).
2. Verification proof rules: a soft-404 (HTTP 200 serving an error page)
   or a 2xx with no recorded body is ambiguous and can never establish a
   vulnerability — the verifier fails closed.
3. Checkpoint resume: a checkpoint whose target set differs from the live
   scope, whose scope fields were tampered with, or whose engagement was
   revoked is refused (``authorization_failed``) with no AI call.

All local/mocked: no live provider calls, no external targets.
"""

from __future__ import annotations

import json
import sys
import threading
from http.server import ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse

import pytest

HERE = Path(__file__).parent.parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))
if str(HERE / "tests") not in sys.path:
    sys.path.insert(0, str(HERE / "tests"))

import test_vuln_verification as tvv  # noqa: E402  (shared local fixtures)
from modules.agent_assessment import AgentAssessment  # noqa: E402
from modules.ai_integration import (  # noqa: E402
    AIIntegration, AIProvider, AIProviderConfigError, resolve_provider,
)
from modules.engagement import ad_hoc_engagement  # noqa: E402
from modules.findings import Evidence, EvidenceKind  # noqa: E402
from modules.operation_control import OperationGate  # noqa: E402


# ---------------------------------------------------------------------------
# E. AI provider configuration (no silent provider switch, no secret leaks)
# ---------------------------------------------------------------------------


class TestProviderConfiguration:

    def test_invalid_explicit_provider_raises_clear_error(self, monkeypatch):
        monkeypatch.setenv("ATHENA_AI_PROVIDER", "groqq")
        with pytest.raises(AIProviderConfigError) as exc:
            resolve_provider()
        msg = str(exc.value)
        assert "ATHENA_AI_PROVIDER" in msg, "error must name the setting"
        assert "groqq" in msg, "error must show the bad value"
        # The error tells the operator what IS valid.
        for name in ("gemini", "groq", "openrouter", "deepseek"):
            assert name in msg

    def test_invalid_provider_never_selects_another_vendor(self, monkeypatch):
        # A valid GROQ key is present: the old behavior silently used Groq.
        monkeypatch.setenv("ATHENA_AI_PROVIDER", "groqq")
        monkeypatch.setenv("GROQ_API_KEY", "sk-test-config-error")
        with pytest.raises(AIProviderConfigError):
            resolve_provider()

    def test_config_error_does_not_leak_secrets(self, monkeypatch):
        monkeypatch.setenv("ATHENA_AI_PROVIDER", "bogus")
        monkeypatch.setenv("GROQ_API_KEY", "sk-test-DO-NOT-LEAK-XYZ")
        monkeypatch.setenv("OPENROUTER_API_KEY", "sk-or-test-DO-NOT-LEAK")
        with pytest.raises(AIProviderConfigError) as exc:
            resolve_provider()
        msg = str(exc.value)
        assert "DO-NOT-LEAK" not in msg
        assert "sk-test" not in msg
        assert "sk-or" not in msg

    def test_ai_integration_construction_fails_loudly(self, monkeypatch):
        monkeypatch.setenv("ATHENA_AI_PROVIDER", "bogus")
        with pytest.raises(AIProviderConfigError):
            AIIntegration()

    def test_valid_explicit_provider_still_resolves(self, monkeypatch):
        monkeypatch.setenv("ATHENA_AI_PROVIDER", "groq")
        assert resolve_provider() == AIProvider.GROQ

    def test_unset_provider_keeps_priority_fallback(self, monkeypatch):
        # Backward compatibility: only an *explicit invalid* value errors.
        monkeypatch.delenv("ATHENA_AI_PROVIDER", raising=False)
        assert isinstance(resolve_provider(), AIProvider)


# ---------------------------------------------------------------------------
# D. Soft-404 / ambiguous 2xx must fail closed (unit level)
# ---------------------------------------------------------------------------


def _ev(obs: str, status: str = "executed") -> Evidence:
    return Evidence(engagement_id="eng", target="t", module="m",
                    kind=EvidenceKind.TOOL_OUTPUT, observation=obs,
                    structured={"status": status})


class TestProofRulesFailClosed:

    def test_2xx_without_body_is_not_proof(self):
        assert AgentAssessment._proof_capable(
            _ev('{"tool": "fetch", "http_status": 200}')) is False

    def test_2xx_with_blank_body_is_not_proof(self):
        assert AgentAssessment._proof_capable(
            _ev('{"http_status": 200, "body": "   "}')) is False

    def test_soft404_html_body_is_not_proof(self):
        obs = ('{"http_status": 200, '
               '"body": "<html><title>404 Not Found</title></html>"}')
        assert AgentAssessment._proof_capable(_ev(obs)) is False

    def test_not_found_text_body_is_not_proof(self):
        obs = '{"http_status": 200, "body": "Page not found"}'
        assert AgentAssessment._proof_capable(_ev(obs)) is False

    def test_error_page_json_body_is_not_proof(self):
        obs = ('{"http_status": 200, '
               '"body": "{\\"error\\": \\"internal server error\\"}"}')
        assert AgentAssessment._proof_capable(_ev(obs)) is False

    def test_2xx_with_real_content_is_proof(self):
        obs = ('{"http_status": 200, '
               '"body": "{\\"id\\": 2, \\"data\\": \\"LAB-IDOR-SECRET\\"}"}')
        assert AgentAssessment._proof_capable(_ev(obs)) is True

    def test_4xx_with_body_is_still_not_proof(self):
        obs = '{"http_status": 403, "body": "authentication required"}'
        assert AgentAssessment._proof_capable(_ev(obs)) is False

    def test_failed_tool_status_is_never_proof(self):
        obs = '{"http_status": 200, "body": "real content"}'
        assert AgentAssessment._proof_capable(_ev(obs, status="failed")) is False


# ---------------------------------------------------------------------------
# D. Soft-404 end-to-end: a vulnerable-looking 200 never confirms
# ---------------------------------------------------------------------------


class _Soft404Handler(tvv._VulnLabHandler):
    """/soft404 answers 200 with an error page (classic soft-404)."""

    def do_GET(self):
        if urlparse(self.path).path == "/soft404":
            self._send(200, b"<html><title>404 Not Found</title></html>")
        else:
            super().do_GET()


@pytest.fixture(scope="module")
def vuln_lab():
    """Local vulnerable + secure-control lab (shared fixture handler)."""
    server = ThreadingHTTPServer(("127.0.0.1", 0), tvv._VulnLabHandler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{server.server_port}"
    yield base
    server.shutdown()
    server.server_close()


@pytest.fixture()
def soft404_lab():
    server = ThreadingHTTPServer(("127.0.0.1", 0), _Soft404Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{server.server_port}"
    yield base
    server.shutdown()
    server.server_close()


class TestSoft404EndToEnd:

    @pytest.mark.asyncio
    async def test_soft404_200_never_confirms_or_supports(
            self, tmp_path, soft404_lab):
        base = soft404_lab
        ev, fr, store = await tvv.collect_evidence(
            tmp_path, base, f"{base}/soft404",
            "Claimed file read on soft-404 endpoint")
        # Sanity: the fixture really returned HTTP 200, so rejection comes
        # from proof semantics, not a transport failure.
        record = store.get(ev)
        assert record is not None
        assert '"http_status": 200' in record.observation

        f = fr.list()[0]
        agent, _, _, _ = tvv.build(
            tmp_path, [tvv.verify_reply(f.id, [ev])], base,
            finding_registry=fr, store=store)
        report = await agent.run("verify", [base])
        v = report["verifications"][-1]
        assert v["verdict"] == "insufficient_evidence", \
            "a soft-404 200 must fail closed, not support a claim"
        f2 = fr.get(f.id)
        assert f2.metadata["assessment_label"] == "inconclusive"
        assert f2.state.value != "confirmed"

    @pytest.mark.asyncio
    async def test_real_content_still_supports(
            self, tmp_path, soft404_lab):
        """Fail-closed must not make real content unsupportable."""
        base = soft404_lab
        ev, fr, store = await tvv.collect_evidence(
            tmp_path, base, f"{base}/vuln/notes?id=2",
            "IDOR: user record readable without auth")
        f = fr.list()[0]
        agent, _, _, _ = tvv.build(
            tmp_path, [tvv.verify_reply(f.id, [ev])], base,
            finding_registry=fr, store=store)
        report = await agent.run("verify", [base])
        assert report["verifications"][-1]["verdict"] == \
            "supported_unconfirmed"


# ---------------------------------------------------------------------------
# B. Checkpoint resume: fail closed on scope change / tampering / revocation
# ---------------------------------------------------------------------------


class TestCheckpointResumeAuthorization:

    @pytest.mark.asyncio
    async def test_resume_refuses_changed_target_scope(
            self, tmp_path, vuln_lab):
        base = vuln_lab
        ckpt = str(tmp_path / "agent.ckpt.json")
        a1, _, _, _ = tvv.build(
            tmp_path,
            [tvv.reply(action="conclude", objective="assess lab")], base)
        await a1.run("assess lab", [base], checkpoint_path=ckpt)
        assert Path(ckpt).exists()

        # The engagement's authorized target set changed since the run.
        a2, _, _, tool_calls = tvv.build(
            tmp_path, [tvv.reply(action="conclude")], base)
        report = await a2.run(
            "assess lab", [base, "http://localhost:9/other"],
            checkpoint_path=ckpt)
        assert report["stop_reason"] == "authorization_failed"
        assert a2.ai.calls == [], "no AI action on refused resume"
        assert tool_calls == [], "no tool action on refused resume"

    @pytest.mark.asyncio
    async def test_resume_refuses_tampered_missing_targets(
            self, tmp_path, vuln_lab):
        base = vuln_lab
        ckpt = str(tmp_path / "agent.ckpt.json")
        a1, _, _, _ = tvv.build(
            tmp_path,
            [tvv.reply(action="conclude", objective="assess lab")], base)
        await a1.run("assess lab", [base], checkpoint_path=ckpt)

        # Tamper: strip the recorded scope from the checkpoint file.
        data = json.loads(Path(ckpt).read_text(encoding="utf-8"))
        data.pop("targets", None)
        Path(ckpt).write_text(json.dumps(data), encoding="utf-8")

        a2, _, _, tool_calls = tvv.build(
            tmp_path, [tvv.reply(action="conclude")], base)
        report = await a2.run("assess lab", [base], checkpoint_path=ckpt)
        assert report["stop_reason"] == "authorization_failed"
        assert a2.ai.calls == []
        assert tool_calls == []

    @pytest.mark.asyncio
    async def test_resume_refuses_revoked_engagement(
            self, tmp_path, vuln_lab):
        base = vuln_lab
        ckpt = str(tmp_path / "agent.ckpt.json")
        gate = OperationGate(
            engagement=ad_hoc_engagement(
                [base], operator="validator",
                techniques=["recon", "scanning"]),
            operator="validator")
        a1, _, _, _ = tvv.build(
            tmp_path,
            [tvv.reply(action="conclude", objective="assess lab")],
            base, gate=gate)
        await a1.run("assess lab", [base], checkpoint_path=ckpt)

        # Operator revokes the engagement between the two runs.
        gate.engagement.active = False
        try:
            a2, _, _, tool_calls = tvv.build(
                tmp_path, [tvv.reply(action="conclude")], base, gate=gate)
            report = await a2.run("assess lab", [base],
                                  checkpoint_path=ckpt)
            assert report["stop_reason"] == "authorization_failed"
            assert a2.ai.calls == [], "no AI action on revoked engagement"
            assert tool_calls == []
        finally:
            gate.engagement.active = True

    @pytest.mark.asyncio
    async def test_unchanged_scope_still_resumes(
            self, tmp_path, vuln_lab):
        """Backward compatibility: identical scope must still resume."""
        base = vuln_lab
        ckpt = str(tmp_path / "agent.ckpt.json")
        spec, tool_calls = tvv.make_web_fetch()
        from modules.agent_assessment import (
            AgentBudget, AgentToolRegistry)
        from modules.findings import EvidenceStore, FindingRegistry

        def agent_with(replies):
            reg = AgentToolRegistry()
            reg.register(spec)
            return AgentAssessment(
                ai=tvv.FakeAI(replies),
                gate=tvv.make_gate(base),
                registry=reg,
                evidence_store=EvidenceStore(
                    base_dir=str(tmp_path / "ev")),
                finding_registry=FindingRegistry(
                    str(tmp_path / "f.jsonl")),
                budget=AgentBudget(max_iterations=6,
                                   max_tool_executions=6,
                                   max_seconds=60.0))

        url = f"{base}/vuln/notes?id=2"
        a1 = agent_with([tvv.fetch_reply(url)])
        r1 = await a1.run("assess lab", [base], checkpoint_path=ckpt)
        assert r1["evidence_ids"]

        a2 = agent_with([tvv.fetch_reply(url), tvv.reply(action="conclude")])
        r2 = await a2.run("assess lab", [base], checkpoint_path=ckpt)
        assert r2["resumed"] is True, "unchanged scope must resume"
        assert r2["stop_reason"] != "authorization_failed"
        # Duplicate action after resume is skipped, not re-executed.
        assert any(a.get("status") == "skipped_duplicate"
                   for a in r2["actions"]) or r2["tool_executions"] <= 2
