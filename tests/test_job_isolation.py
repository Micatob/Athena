"""
tests/test_job_isolation.py — Sprint 10.

Operational hardening: per-job cancellation isolation (thread-local
registration), cleanup after completion/failure/cancel, subprocess timeout /
termination / output bounds / cancellation, agent action outcome recording,
and durable per-job progress persistence.  All mocked or local fixtures; no
external targets, no provider calls.
"""

from __future__ import annotations

import asyncio
import json
import os
import sys
import threading
from pathlib import Path

import pytest

HERE = Path(__file__).parent.parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import athena  # noqa: E402
from modules import tool_bridge as tb  # noqa: E402

# --- local fakes (kept self-contained; tests/ is not a package) -------------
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
            "objective": "assess the lab", "stop_reason": ""}
    base.update(kwargs)
    return json.dumps(base)


def make_gate():
    from modules.engagement import ad_hoc_engagement
    from modules.operation_control import OperationGate
    engagement = ad_hoc_engagement([TARGET], operator="tester",
                                   techniques=["recon", "scanning"])
    return OperationGate(engagement=engagement, operator="tester")


@pytest.fixture(autouse=True)
def _isolated(monkeypatch, tmp_path):
    """Throwaway job store; guaranteed clean cancellation state after each test."""
    monkeypatch.setenv('ATHENA_DB_PATH', str(tmp_path / 'jobs.db'))
    yield
    with athena._JOBS_LOCK:
        athena._CANCELLED.clear()
    athena._register_current_job(None)


def _mk_job(jid, status='QUEUED'):
    with athena._JOBS_LOCK:
        athena.JOBS[jid] = {'id': jid, 'status': status,
                            'targets': ['lab.example.com']}
    return jid


def _drop_job(jid):
    with athena._JOBS_LOCK:
        athena.JOBS.pop(jid, None)


# ---------------------------------------------------------------------------
# Task 1 — per-job cancellation isolation
# ---------------------------------------------------------------------------


class TestCancellationIsolation:

    def test_threads_have_independent_job_registration(self):
        seen = {}

        def worker(jid):
            athena._register_current_job(jid)
            seen[jid] = athena._current_job_id()
            athena.check_cancelled()  # uncancelled own job: no raise

        threads = [threading.Thread(target=worker, args=(j,))
                   for j in ('job-a', 'job-b')]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        assert seen == {'job-a': 'job-a', 'job-b': 'job-b'}
        # Main thread never inherited either registration.
        assert athena._current_job_id() is None
        athena.check_cancelled()  # no raise outside any job

    def test_cancelling_job_a_does_not_affect_job_b(self):
        _mk_job('job-a')
        _mk_job('job-b')
        b_state = {}

        def worker_b():
            athena._register_current_job('job-b')
            try:
                athena.check_cancelled()  # before: nothing raised
                b_state['before'] = 'clear'
                # wait until A is cancelled, then re-check *our* job
                while 'a_cancelled' not in b_state and not stop.wait(2.0):
                    pass
                athena.check_cancelled()
                b_state['after'] = 'clear'
            finally:
                athena._register_current_job(None)

        stop = threading.Event()
        t = threading.Thread(target=worker_b)
        t.start()
        try:
            athena._register_current_job('job-a')
            assert athena.cancel_job('job-a') is True
            b_state['a_cancelled'] = True
            with pytest.raises(athena.ScanCancelled):
                athena.check_cancelled()  # A observes its own flag
        finally:
            athena._register_current_job(None)
            stop.set()
            t.join()
        _drop_job('job-a')
        _drop_job('job-b')
        assert b_state['before'] == 'clear'
        assert b_state['after'] == 'clear', \
            "job B must be unaffected by job A's cancellation"
        assert athena.is_cancelled('job-a') is True
        assert athena.is_cancelled('job-b') is False

    def test_finishing_job_does_not_clobber_other_registration(self):
        """Regression: the old global slot was cleared to None by any job's
        exit, silently hiding another job's cancellation."""
        _mk_job('job-a', status='RUNNING')
        athena._register_current_job('job-a')

        def other_job_lifecycle():
            athena._register_current_job('job-b')
            athena._register_current_job(None)  # job B finishes

        t = threading.Thread(target=other_job_lifecycle)
        t.start()
        t.join()
        try:
            # Job A's registration survived B's completion...
            assert athena._current_job_id() == 'job-a'
            # ...so its cancellation is still observed (fail-closed).
            assert athena.cancel_job('job-a') is True
            with pytest.raises(athena.ScanCancelled):
                athena.check_cancelled()
        finally:
            athena._register_current_job(None)
            _drop_job('job-a')

    def test_unknown_job_id_cannot_cancel_anything(self):
        assert athena.cancel_job('no-such-job') is False
        assert athena.is_cancelled('no-such-job') is False
        with athena._JOBS_LOCK:
            assert 'no-such-job' not in athena._CANCELLED

    def test_finished_job_cannot_be_cancelled(self):
        jid = _mk_job('done-job', status='COMPLETE')
        assert athena.cancel_job(jid) is False
        with athena._JOBS_LOCK:
            assert athena.JOBS[jid]['status'] == 'COMPLETE'
            assert jid not in athena._CANCELLED
        _drop_job(jid)

    def test_cancel_is_idempotent_for_live_jobs(self):
        jid = _mk_job('live-job', status='QUEUED')
        assert athena.cancel_job(jid) is True
        with athena._JOBS_LOCK:
            assert athena.JOBS[jid]['status'] == 'CANCELLED'
        assert athena.cancel_job(jid) is True  # idempotent re-cancel
        _drop_job(jid)

    def test_check_cancelled_outside_a_job_never_raises(self):
        with athena._JOBS_LOCK:
            athena._CANCELLED.add('some-other-job')
        athena.check_cancelled()  # no registration -> no raise

    @pytest.mark.asyncio
    async def test_agent_runner_cleans_up_after_success(self, monkeypatch):
        import modules.agent_assessment as mod

        class _StubAgent:
            def __init__(self, **kw):
                pass

            async def run(self, objective, targets, checkpoint_path=None):
                assert athena._current_job_id() == 'agent-clean-job'
                return {'stop_reason': 'objective_achieved', 'iterations': 1,
                        'tool_executions': 0, 'evidence_ids': [],
                        'actions': []}

        jid = _mk_job('agent-clean-job')
        with athena._JOBS_LOCK:
            athena._CANCELLED.add(jid)  # stale flag must not outlive the job
        monkeypatch.setattr(athena, '_build_agent_gate',
                            lambda *a, **k: object())
        monkeypatch.setattr(mod, 'AgentAssessment', _StubAgent)
        await athena._run_background_agent(jid, 'assess', ['lab.example.com'])
        with athena._JOBS_LOCK:
            job = athena.JOBS.pop(jid, None)
            assert jid not in athena._CANCELLED, "cancel flag leaked past job"
        assert job['status'] == 'COMPLETE'
        assert athena._current_job_id() is None, "registration leaked"

    @pytest.mark.asyncio
    async def test_agent_runner_cleans_up_after_failure(self, monkeypatch):
        jid = _mk_job('agent-fail-job')
        with athena._JOBS_LOCK:
            athena._CANCELLED.add(jid)
        monkeypatch.setenv('ATHENA_ENGAGEMENT_ID', 'missing-eng')
        monkeypatch.setattr(athena, '_build_agent_gate',
                            lambda *a, **k: None)  # fail closed
        await athena._run_background_agent(jid, 'assess', ['lab.example.com'])
        with athena._JOBS_LOCK:
            job = athena.JOBS.pop(jid, None)
            assert jid not in athena._CANCELLED, "cancel flag leaked past job"
        assert job['status'] == 'FAILED'
        assert job['error']
        assert athena._current_job_id() is None

    @pytest.mark.asyncio
    async def test_agent_runner_cleans_up_after_cancellation(self, monkeypatch):
        import modules.agent_assessment as mod

        class _CancelAgent:
            def __init__(self, **kw):
                pass

            async def run(self, objective, targets, checkpoint_path=None):
                athena.check_cancelled()  # cooperative cancellation observed
                return {}

        jid = _mk_job('agent-cancel-job', status='RUNNING')
        assert athena.cancel_job(jid) is True  # flag set while RUNNING
        monkeypatch.setattr(athena, '_build_agent_gate',
                            lambda *a, **k: object())
        monkeypatch.setattr(mod, 'AgentAssessment', _CancelAgent)
        await athena._run_background_agent(jid, 'assess', ['lab.example.com'])
        with athena._JOBS_LOCK:
            job = athena.JOBS.pop(jid, None)
            assert jid not in athena._CANCELLED, "cancel flag leaked past job"
        assert job['status'] == 'CANCELLED'
        assert athena._current_job_id() is None

    @pytest.mark.asyncio
    async def test_scan_runner_cleans_up_after_cancellation(self, monkeypatch):
        """Existing scan mechanism still works and cleans up its state."""
        jid = _mk_job('scan-cancel-job', status='RUNNING')
        monkeypatch.setattr(
            athena, '_authorize_scan_targets',
            lambda *a, **k: {'lab.example.com': {
                'allowed': True, 'state': 'running', 'reason': 'authorized'}})

        async def fake_session(targets, args):
            assert athena._current_job_id() == jid
            athena.check_cancelled()  # raises ScanCancelled when flagged

        monkeypatch.setattr(athena, 'run_scan_session', fake_session)
        assert athena.cancel_job(jid) is True  # flag set before session runs
        await athena._run_background_scan(jid, ['lab.example.com'], '1')
        with athena._JOBS_LOCK:
            job = athena.JOBS.pop(jid, None)
            assert jid not in athena._CANCELLED, "cancel flag leaked past job"
        assert job['status'] == 'CANCELLED'
        assert athena._current_job_id() is None


# ---------------------------------------------------------------------------
# Task 2 — subprocess lifecycle
# ---------------------------------------------------------------------------


class _FakeStream:
    async def read(self, n):
        await asyncio.sleep(0.02)
        return b''


class _FakeProc:
    """Child that ignores terminate() (forces kill escalation)."""

    def __init__(self):
        self.returncode = None
        self.stdout = _FakeStream()
        self.stderr = _FakeStream()
        self.terminated = False
        self.killed = False

    def terminate(self):
        self.terminated = True  # deliberately ignored: must escalate

    def kill(self):
        self.killed = True
        self.returncode = -9

    async def wait(self):
        while self.returncode is None:
            await asyncio.sleep(0.02)
        return self.returncode


@pytest.fixture()
def fake_proc(monkeypatch):
    proc = _FakeProc()

    async def fake_exec(*argv, **kwargs):
        return proc

    monkeypatch.setattr(asyncio, 'create_subprocess_exec', fake_exec)
    monkeypatch.setattr(tb, '_TERMINATE_GRACE_S', 0.2)
    return proc


class TestSubprocessLifecycle:

    @pytest.mark.asyncio
    async def test_timeout_records_outcome(self, tmp_path):
        script = tmp_path / 'slow.py'
        script.write_text('import time; time.sleep(10)\n', encoding='utf-8')
        result = await tb._run_process(
            [sys.executable, str(script)], 0.4)
        assert result['ok'] is False
        assert result.get('timeout') is True
        assert result['stderr'] == 'timeout'

    @pytest.mark.asyncio
    async def test_timeout_escalates_terminate_to_kill(self, fake_proc):
        """terminate() is ignored by the child -> kill must be used, reaped."""
        result = await tb._run_process(['fake-binary'], 0.15)
        assert result.get('timeout') is True
        assert fake_proc.terminated is True, "escalation must start with SIGTERM"
        assert fake_proc.killed is True, "child refusing to die must be killed"
        assert fake_proc.returncode is not None, "child must be reaped"

    @pytest.mark.asyncio
    async def test_cancellation_during_execution_stops_child(self,
                                                             fake_proc):
        """Owner cancelled mid-run: child stopped, cancellation propagates."""
        task = asyncio.ensure_future(tb._run_process(['fake-binary'], 30))
        await asyncio.sleep(0.1)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        assert fake_proc.terminated is True
        assert fake_proc.killed is True
        assert task.cancelled() is True, "cancellation must never be swallowed"

    @pytest.mark.asyncio
    async def test_output_size_is_bounded(self, tmp_path):
        script = tmp_path / 'chatty.py'
        script.write_text('print("x" * 200000)\n', encoding='utf-8')
        result = await tb._run_process(
            [sys.executable, str(script)], 20, max_output_bytes=10_000)
        assert result['ok'] is True
        assert len(result['stdout']) <= 10_000, "capture must be capped"
        assert result['output_truncated'] is True

    @pytest.mark.asyncio
    async def test_small_output_not_truncated(self, tmp_path):
        script = tmp_path / 'small.py'
        script.write_text('print("hello")\n', encoding='utf-8')
        result = await tb._run_process([sys.executable, str(script)], 20)
        assert result['ok'] is True
        assert 'hello' in result['stdout']
        assert result['output_truncated'] is False

    @pytest.mark.asyncio
    async def test_failed_to_start_recorded(self, tmp_path):
        missing = str(tmp_path / 'definitely-missing-athena-bin')
        result = await tb._run_process([missing], 5)
        assert result['failed_to_start'] is True
        assert result['ok'] is False


# ---------------------------------------------------------------------------
# Task 2 — agent action outcome recording
# ---------------------------------------------------------------------------


class TestActionOutcomes:

    @pytest.mark.asyncio
    async def test_cancel_during_tool_execution_records_and_stops(self):
        from modules.agent_assessment import (
            AgentAssessment, AgentBudget, AgentToolRegistry, AgentToolSpec)

        calls = []

        async def cancelling_runner(arguments):
            calls.append(dict(arguments))
            raise asyncio.CancelledError()  # owner cancelled mid-execution

        registry = AgentToolRegistry()
        registry.register(AgentToolSpec(
            name='probe', description='t', technique='recon',
            runner=cancelling_runner))
        ai = FakeAI([reply(tool_name='probe', arguments={'target': TARGET}),
                     reply(action='conclude')])
        agent = AgentAssessment(
            ai=ai, gate=make_gate(), registry=registry,
            budget=AgentBudget(max_iterations=5, max_tool_executions=8,
                               max_seconds=60.0))
        report = await agent.run('assess the lab', [TARGET])
        assert report['stop_reason'] == 'cancelled'
        assert report['actions'][-1]['status'] == 'cancelled'
        assert report['actions'][-1]['tool'] == 'probe'
        assert len(ai.calls) == 1, "no further reasoning after cancellation"

    @pytest.mark.asyncio
    async def test_timeout_outcome_recorded_not_fatal(self):
        from modules.agent_assessment import (
            AgentAssessment, AgentBudget, AgentToolRegistry, AgentToolSpec)

        async def timing_out_runner(arguments):
            return {'tool': 'slowscan', 'status': 'failed',
                    'reason': 'timed out after 1.0s', 'timeout': True,
                    'findings': []}

        registry = AgentToolRegistry()
        registry.register(AgentToolSpec(
            name='slowscan', description='t', technique='recon',
            runner=timing_out_runner))
        ai = FakeAI([reply(tool_name='slowscan', arguments={'target': TARGET}),
                     reply(action='conclude')])
        agent = AgentAssessment(
            ai=ai, gate=make_gate(), registry=registry,
            budget=AgentBudget(max_iterations=5, max_tool_executions=8,
                               max_seconds=60.0))
        report = await agent.run('assess the lab', [TARGET])
        assert report['actions'][0]['status'] == 'failed'
        assert report['stop_reason'] == 'objective_achieved'


# ---------------------------------------------------------------------------
# Task 3 — durable progress persistence
# ---------------------------------------------------------------------------


class TestProgressPersistence:

    @pytest.fixture()
    def store(self, tmp_path, monkeypatch):
        monkeypatch.setenv('ATHENA_DB_PATH', str(tmp_path / 'prog.db'))
        from modules.scan_store import ScanStore
        s = ScanStore()
        yield s
        s.close()

    def test_record_and_read_back(self, store):
        assert store.record_progress('job-1', {'state': 'running',
                                               'iteration': 1}) == 1
        assert store.record_progress('job-1', {'state': 'running',
                                               'iteration': 2}) == 2
        history = store.progress_for('job-1')
        assert [p['iteration'] for p in history] == [1, 2]  # oldest first
        assert history[0]['seq'] == 1
        assert history[0]['recorded_at']

    def test_concurrent_jobs_cannot_overwrite_each_other(self, store):
        # Interleaved writes, as two jobs progressing simultaneously would.
        store.record_progress('job-a', {'iteration': 1})
        store.record_progress('job-b', {'iteration': 1})
        store.record_progress('job-a', {'iteration': 2})
        store.record_progress('job-b', {'iteration': 2})
        store.record_progress('job-b', {'iteration': 3})
        a = store.progress_for('job-a')
        b = store.progress_for('job-b')
        assert [p['iteration'] for p in a] == [1, 2]   # untouched by B
        assert [p['iteration'] for p in b] == [1, 2, 3]
        assert [p['seq'] for p in b] == [1, 2, 3]      # own counter
        assert store.progress_for('job-c') == []

    def test_history_is_capped_per_job(self, store):
        total = store.MAX_PROGRESS_PER_JOB + 10
        for i in range(total):
            store.record_progress('big-job', {'iteration': i})
        history = store.progress_for('big-job', limit=10_000)
        assert len(history) == store.MAX_PROGRESS_PER_JOB
        assert history[-1]['iteration'] == total - 1  # newest kept

    def test_rejects_junk(self, store):
        assert store.record_progress('', {'state': 'x'}) == 0
        assert store.record_progress('job', 'not-a-dict') == 0
        assert store.progress_for('') == []

    def test_update_agent_progress_persists_sanitized_history(
            self, monkeypatch, tmp_path):
        monkeypatch.setenv('ATHENA_DB_PATH', str(tmp_path / 'api.db'))
        _mk_job('prog-job-1')
        _mk_job('prog-job-2')
        try:
            q = athena._subscribe_progress('prog-job-1')
            for i in (1, 2):
                athena.update_agent_progress('prog-job-1', {
                    'state': 'running', 'iteration': i,
                    'tool_executions': i, 'completed_actions': i,
                    'evidence_collected': i, 'current_action': 'discover:probe',
                    'stop_reason': '',
                    # hostile/sensitive fields must never be persisted:
                    'reasoning_summary': 'internal chain of thought',
                    'api_key': 'sk-live-secret',
                    'tool_output': 'password=hunter2',
                })
            athena.update_agent_progress('prog-job-2', {'state': 'running',
                                                       'iteration': 7})

            from modules.scan_store import open_store
            store = open_store()
            try:
                h1 = store.progress_for('prog-job-1')
                h2 = store.progress_for('prog-job-2')
            finally:
                store.close()

            # History survives the in-memory snapshot, per job, in order.
            assert [p['iteration'] for p in h1] == [1, 2]
            assert [p['seq'] for p in h1] == [1, 2]
            assert [p['iteration'] for p in h2] == [7]
            blob = json.dumps(h1) + json.dumps(h2)
            assert 'hunter2' not in blob
            assert 'sk-live-secret' not in blob
            assert 'internal chain of thought' not in blob

            # Existing SSE format untouched: {job_id, status, detail}.
            payload = json.loads(q.get_nowait())
            assert payload['job_id'] == 'prog-job-1'
            assert payload['status'] == 'AGENT'
            assert json.loads(payload['detail'])['iteration'] == 1

            # In-memory last snapshot still present (compat).
            with athena._JOBS_LOCK:
                assert athena.JOBS['prog-job-1']['agent_progress'][
                    'iteration'] == 2
        finally:
            _drop_job('prog-job-1')
            _drop_job('prog-job-2')

    def test_unknown_job_persists_nothing(self, monkeypatch, tmp_path):
        monkeypatch.setenv('ATHENA_DB_PATH', str(tmp_path / 'api2.db'))
        athena.update_agent_progress('never-existed', {'state': 'running'})
        from modules.scan_store import open_store
        store = open_store()
        try:
            assert store.progress_for('never-existed') == []
        finally:
            store.close()
