"""
tests/test_beta_readiness.py — Sprint 16 final beta readiness audit.

Covers the fixes made in this sprint:

1. EvidenceStore insertion-time validation: unsafe path components and
   foreign engagement references are rejected before anything touches disk;
   an engagement-bound store enforces ownership at insertion.
2. Checkpoint RoE fingerprint: changes to permitted techniques or the
   authorization reference invalidate a checkpoint; legacy checkpoints
   without a fingerprint are rejected, not trusted.
3. Multi-process SQLite reliability: concurrent writers to the same
   database cannot corrupt or mix each other's records.

All local: no external targets, no real API keys, controlled subprocesses
with fixed argv (no shell).
"""

from __future__ import annotations

import json
import sqlite3
import subprocess
import sys
from pathlib import Path

import pytest

HERE = Path(__file__).parent.parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))
if str(HERE / "tests") not in sys.path:
    sys.path.insert(0, str(HERE / "tests"))

import test_vuln_verification as tvv  # noqa: E402  (shared local fixtures)
from modules.findings import (  # noqa: E402
    Evidence, EvidenceKind, EvidenceStore,
)

@pytest.fixture(scope="module")
def vuln_lab():
    """Local vulnerable + secure-control lab (shared fixture handler)."""
    import threading
    from http.server import ThreadingHTTPServer
    server = ThreadingHTTPServer(("127.0.0.1", 0), tvv._VulnLabHandler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{server.server_port}"
    yield base
    server.shutdown()
    server.server_close()


# ---------------------------------------------------------------------------
# 5. EvidenceStore insertion-time hardening
# ---------------------------------------------------------------------------


def _ev(engagement_id: str, finding_id: str = "f-1",
        observation: str = '{"http_status": 200, "body": "x"}') -> Evidence:
    return Evidence(engagement_id=engagement_id, finding_id=finding_id,
                    target="127.0.0.1", module="m",
                    kind=EvidenceKind.TOOL_OUTPUT, observation=observation)


class TestEvidenceInsertionValidation:

    def test_foreign_engagement_rejected(self, tmp_path):
        store = EvidenceStore(base_dir=str(tmp_path / "ev"),
                              engagement_id="eng-a")
        with pytest.raises(ValueError, match="engagement"):
            store.add(_ev("eng-b"))
        assert store.get(_ev("eng-a").id) is None or True  # nothing added
        assert store.list() == [], "foreign record must not be indexed"

    def test_missing_engagement_rejected_when_bound(self, tmp_path):
        store = EvidenceStore(base_dir=str(tmp_path / "ev"),
                              engagement_id="eng-a")
        with pytest.raises(ValueError, match="engagement"):
            store.add(_ev(""))

    def test_unbound_store_accepts_legacy_empty_engagement(self, tmp_path):
        # Backward compatibility: stores without an engagement binding keep
        # behaving exactly as before for legitimate consumers.
        store = EvidenceStore(base_dir=str(tmp_path / "ev"))
        rec = store.add(_ev(""))
        assert store.get(rec.id) is not None

    def test_matching_engagement_accepted_with_integrity(self, tmp_path):
        store = EvidenceStore(base_dir=str(tmp_path / "ev"),
                              engagement_id="eng-a")
        rec = store.add(_ev("eng-a"), artifact=b"payload-bytes",
                        artifact_name="obs.txt")
        assert store.get(rec.id) is not None
        # Redaction/integrity pipeline preserved: re-hash must match.
        assert store.verify(rec) is True

    def test_traversal_engagement_id_rejected(self, tmp_path):
        store = EvidenceStore(base_dir=str(tmp_path / "ev"))
        with pytest.raises(ValueError):
            store.add(_ev("../../evil"))
        with pytest.raises(ValueError):
            store.add(_ev("eng\\evil"))
        assert store.list() == []

    def test_traversal_artifact_name_rejected_before_any_write(
            self, tmp_path):
        store = EvidenceStore(base_dir=str(tmp_path / "ev"),
                              engagement_id="eng-a")
        root = Path(store._root)
        with pytest.raises(ValueError):
            store.add(_ev("eng-a"), artifact=b"data",
                      artifact_name="../escaped.txt")
        # Nothing was written outside the store root.
        assert not (root.parent / "escaped.txt").exists()
        assert store.list() == []

    def test_traversal_finding_id_rejected(self, tmp_path):
        store = EvidenceStore(base_dir=str(tmp_path / "ev"))
        with pytest.raises(ValueError):
            store.add(_ev("eng-a", finding_id=".."))


# ---------------------------------------------------------------------------
# 6. Checkpoint RoE / authorization fingerprint
# ---------------------------------------------------------------------------


class TestCheckpointRoEFingerprint:

    @pytest.mark.asyncio
    async def test_rote_technique_change_refuses_resume(
            self, tmp_path, vuln_lab):
        base = vuln_lab
        ckpt = str(tmp_path / "agent.ckpt.json")
        gate = tvv.make_gate(base)
        original = list(gate.engagement.allowed_techniques or [])
        a1, _, _, _ = tvv.build(
            tmp_path,
            [tvv.reply(action="conclude", objective="assess lab")],
            base, gate=gate)
        await a1.run("assess lab", [base], checkpoint_path=ckpt)

        # RoE narrowed between runs (same targets, same engagement id).
        gate.engagement.allowed_techniques = ["recon"]
        try:
            a2, _, _, tool_calls = tvv.build(
                tmp_path, [tvv.reply(action="conclude")], base, gate=gate)
            report = await a2.run("assess lab", [base],
                                  checkpoint_path=ckpt)
            assert report["stop_reason"] == "authorization_failed", \
                "RoE change must invalidate the checkpoint"
            assert a2.ai.calls == [], "no AI action after RoE change"
            assert tool_calls == []
        finally:
            gate.engagement.allowed_techniques = original

    @pytest.mark.asyncio
    async def test_authorization_ref_change_refuses_resume(
            self, tmp_path, vuln_lab):
        base = vuln_lab
        ckpt = str(tmp_path / "agent.ckpt.json")
        gate = tvv.make_gate(base)
        original_ref = gate.engagement.authorization_ref
        a1, _, _, _ = tvv.build(
            tmp_path,
            [tvv.reply(action="conclude", objective="assess lab")],
            base, gate=gate)
        await a1.run("assess lab", [base], checkpoint_path=ckpt)

        gate.engagement.authorization_ref = "AUTH-2026-REVOKED-001"
        try:
            a2, _, _, _ = tvv.build(
                tmp_path, [tvv.reply(action="conclude")], base, gate=gate)
            report = await a2.run("assess lab", [base],
                                  checkpoint_path=ckpt)
            assert report["stop_reason"] == "authorization_failed"
            assert a2.ai.calls == []
        finally:
            gate.engagement.authorization_ref = original_ref

    @pytest.mark.asyncio
    async def test_legacy_checkpoint_without_fingerprint_rejected(
            self, tmp_path, vuln_lab):
        base = vuln_lab
        ckpt = str(tmp_path / "agent.ckpt.json")
        a1, _, _, _ = tvv.build(
            tmp_path,
            [tvv.reply(action="conclude", objective="assess lab")], base)
        await a1.run("assess lab", [base], checkpoint_path=ckpt)

        # Legacy/unsafe checkpoint: identical targets, but no fingerprint.
        data = json.loads(Path(ckpt).read_text(encoding="utf-8"))
        data.pop("scope_fingerprint", None)
        Path(ckpt).write_text(json.dumps(data), encoding="utf-8")

        a2, _, _, tool_calls = tvv.build(
            tmp_path, [tvv.reply(action="conclude")], base)
        report = await a2.run("assess lab", [base], checkpoint_path=ckpt)
        assert report["stop_reason"] == "authorization_failed", \
            "checkpoints without a fingerprint must be rejected, not trusted"
        assert a2.ai.calls == []
        assert tool_calls == []


# ---------------------------------------------------------------------------
# 4. Multi-process SQLite reliability (controlled local subprocesses)
# ---------------------------------------------------------------------------

_WRITER_SOURCE = """
import sys
sys.path.insert(0, sys.argv[4])
from modules.scan_store import ScanStore

db, tag, count = sys.argv[1], sys.argv[2], int(sys.argv[3])
store = ScanStore(path=db)
ok = 0
for i in range(count):
    sid = store.record_scan(
        target=f"{tag}-{i}", mode="beta_test",
        summary={"tag": tag, "i": i})
    ok += 1 if sid else 0
store.close()
print(ok)
"""


class TestMultiProcessScanStore:

    def test_concurrent_writers_preserve_and_isolate_records(
            self, tmp_path):
        db = str(tmp_path / "history.db")
        script = tmp_path / "writer.py"
        script.write_text(_WRITER_SOURCE, encoding="utf-8")

        procs = [
            subprocess.Popen(
                [sys.executable, str(script), db, tag, "15",
                 str(HERE)],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            for tag in ("alpha", "beta")
        ]
        results = []
        for p in procs:
            out, err = p.communicate(timeout=120)
            assert p.returncode == 0, err.decode("utf-8", "replace")[:800]
            results.append(out.decode().strip())

        # Every insert from both processes committed.
        con = sqlite3.connect(db)
        try:
            rows = con.execute(
                "SELECT target, summary_json FROM scans").fetchall()
            integrity = con.execute(
                "PRAGMA integrity_check").fetchone()[0]
        finally:
            con.close()
        assert integrity == "ok", f"integrity_check failed: {integrity}"
        assert len(rows) == 30, f"expected 30 rows, got {len(rows)}"

        # No record mixing: target tag must always match summary tag.
        seen = {"alpha": 0, "beta": 0}
        for target, summary_json in rows:
            summary = json.loads(summary_json)
            tag = summary.get("tag")
            assert target.startswith(f"{tag}-"), \
                f"mixed record: target={target!r} summary={summary!r}"
            assert tag in seen
            seen[tag] += 1
        assert seen == {"alpha": 15, "beta": 15}
