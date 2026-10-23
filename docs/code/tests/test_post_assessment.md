<!-- GENERATED FILE - DO NOT EDIT BY HAND.
     Regenerate: python scripts/gen_module_docs.py
     Verify:     python scripts/gen_module_docs.py --check -->

# `tests/test_post_assessment.py`

> tests/test_post_assessment.py – Post-exploitation assessment integration Covers: * engagement-bound session creation + unauthorized target rejection * session termination * structured host / privilege / network ...

| Stat | Value |
|---|---|
| Source | `tests/test_post_assessment.py` |
| Lines | 533 (424 non-blank) |
| SHA-256 | `a0482f8ec25e6781ba1bf9cca4a91b7bf9a825747c7b1b790fe0d21da0d53596` |
| Classes | 9 |
| Module functions | 3 |
| Public methods | 23 |

## Athena-internal imports

- `modules.engagement`
- `modules.findings`
- `modules.post_exploitation`
- `modules.post_exploitation.assessment`
- `modules.post_exploitation.cleanup`
- `modules.post_exploitation.orchestrator`
- `modules.post_exploitation.session`

## Classes

### `FakeTarget` (line 35)

Simulates a compromised Linux host with canned command output.

| Method | Signature | Summary |
|---|---|---|
| `exec` | `async def exec(self, command: str, timeout: int=30) -> str` |  |

### `_FakeTransport` (line 116)

Minimal transport adapter so PostSession.exec() reaches FakeTarget.

| Method | Signature | Summary |
|---|---|---|
| `execute` | `async def execute(self, command, timeout=30)` |  |
| `upload` | `async def upload(self, local_path, remote_path)` |  |
| `download` | `async def download(self, remote_path, local_path)` |  |
| `close` | `async def close(self)` |  |

### `TestSessionLifecycle` (line 159)

| Method | Signature | Summary |
|---|---|---|
| `test_create_for_engagement` | `def test_create_for_engagement(self, fake_target, engagement)` |  |
| `test_unauthorized_target_rejected` | `def test_unauthorized_target_rejected(self, fake_target, engagement)` |  |
| `test_no_engagement_rejected` | `def test_no_engagement_rejected(self, fake_target)` |  |
| `test_termination_sets_dead` | `def test_termination_sets_dead(self, fake_target, engagement)` |  |

### `TestHostAssessment` (line 199)

| Method | Signature | Summary |
|---|---|---|
| `test_host_assessment_structured` | `async def test_host_assessment_structured(self, fake_target, engagement, tmp_path)` |  |
| `test_assessment_denied_without_engagement` | `async def test_assessment_denied_without_engagement(self, fake_target)` |  |

### `TestPrivilegeAssessment` (line 241)

| Method | Signature | Summary |
|---|---|---|
| `test_privilege_detection_only` | `async def test_privilege_detection_only(self, fake_target, engagement, tmp_path)` |  |

### `TestNetworkAssessment` (line 266)

| Method | Signature | Summary |
|---|---|---|
| `test_network_relationships` | `async def test_network_relationships(self, fake_target, engagement, tmp_path)` |  |

### `TestFullAssessmentFlow` (line 294)

| Method | Signature | Summary |
|---|---|---|
| `test_assess_session_all_modules` | `async def test_assess_session_all_modules(self, fake_target, engagement, tmp_path)` |  |
| `test_failed_module_recovery` | `async def test_failed_module_recovery(self, fake_target, engagement, tmp_path)` | One broken module must not destroy the engagement assessment. |
| `test_assess_session_denied_out_of_scope` | `async def test_assess_session_denied_out_of_scope(self, fake_target, tmp_path)` |  |

### `TestOrchestrator` (line 363)

| Method | Signature | Summary |
|---|---|---|
| `test_phase_timeout` | `async def test_phase_timeout(self, fake_target, engagement, tmp_path)` |  |
| `test_failed_phase_returns_structured_error` | `async def test_failed_phase_returns_structured_error(self, fake_target, engagement, tmp_path)` |  |
| `test_phase_log_redacts_secrets` | `async def test_phase_log_redacts_secrets(self, fake_target, engagement, tmp_path)` |  |
| `test_auto_assess_attaches_results` | `async def test_auto_assess_attaches_results(self, fake_target, engagement, tmp_path)` |  |

### `TestCleanupVerification` (line 477)

| Method | Signature | Summary |
|---|---|---|
| `test_cleanup_verified_when_removed` | `async def test_cleanup_verified_when_removed(self, fake_target, tmp_path)` |  |
| `test_cleanup_not_verified_when_artifact_remains` | `async def test_cleanup_not_verified_when_artifact_remains(self, tmp_path)` |  |
| `test_cleanup_requires_confirmation_when_configured` | `async def test_cleanup_requires_confirmation_when_configured(self, fake_target)` |  |

## Module functions

| Function | Signature | Summary |
|---|---|---|
| `attach_target` | `def attach_target(session, target) -> None` |  |
| `engagement` | `def engagement() -> Engagement` |  |
| `fake_target` | `def fake_target() -> FakeTarget` |  |
