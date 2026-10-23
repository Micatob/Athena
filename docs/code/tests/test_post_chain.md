<!-- GENERATED FILE - DO NOT EDIT BY HAND.
     Regenerate: python scripts/gen_module_docs.py
     Verify:     python scripts/gen_module_docs.py --check -->

# `tests/test_post_chain.py`

> Chain-hardening tests (autonomy gaps 3-6) 3. Real lateral movement with fail-closed pivoted-session registration 4. EDR detection that actually changes module behaviour (not just logs) 5. The post-exploitation analyzer ...

| Stat | Value |
|---|---|
| Source | `tests/test_post_chain.py` |
| Lines | 643 (503 non-blank) |
| SHA-256 | `37a633605bbc17f3a7653b00777a6c23246faf49fc545ec02420449223c9c34f` |
| Classes | 10 |
| Module functions | 1 |
| Public methods | 44 |

## Athena-internal imports

- `modules.engagement`
- `modules.post_exploitation`
- `modules.post_exploitation.data_collection`
- `modules.post_exploitation.lateral`
- `modules.post_exploitation.orchestrator`
- `modules.post_exploitation.payloads`
- `modules.post_exploitation.persistence`
- `modules.post_exploitation.privesc`
- `modules.post_exploitation.session`
- `modules.post_exploitation_analyzer`

## Classes

### `ExecTransport` (line 72)

Transport adapter that forwards to a command-response stub

| Method | Signature | Summary |
|---|---|---|
| `execute` | `async def execute(self, command, timeout=30)` |  |
| `upload` | `async def upload(self, local_path, remote_path)` |  |
| `download` | `async def download(self, remote_path, local_path)` |  |
| `reconnect` | `async def reconnect(self)` |  |
| `close` | `async def close(self)` |  |

### `FailingTransport` (line 94)

**Bases:** `ExecTransport`

| Method | Signature | Summary |
|---|---|---|
| `execute` | `async def execute(self, command, timeout=30)` |  |

### `HostTarget` (line 99)

Stub host: canned answers for every phase Athena can run

| Method | Signature | Summary |
|---|---|---|
| `exec` | `async def exec(self, command, timeout=30)` |  |
| `respond` | `def respond(self, cmd: str) -> str` |  |

### `TestPivotTransports` (line 158)

| Method | Signature | Summary |
|---|---|---|
| `test_ssh_password_uses_sshpass_env_not_argv` | `def test_ssh_password_uses_sshpass_env_not_argv(self)` |  |
| `test_ssh_without_password_forces_batchmode` | `def test_ssh_without_password_forces_batchmode(self)` |  |
| `test_ssh_key_file_adds_identity` | `def test_ssh_key_file_adds_identity(self)` |  |
| `test_winrs_argv_targets_remote_host` | `def test_winrs_argv_targets_remote_host(self)` |  |

### `TestSessionRegistration` (line 205)

| Method | Signature | Summary |
|---|---|---|
| `test_register_links_parent_and_scope` | `def test_register_links_parent_and_scope(self, engagement)` |  |
| `test_register_out_of_scope_denied` | `def test_register_out_of_scope_denied(self, engagement)` |  |
| `test_register_without_engagement_is_explicit` | `def test_register_without_engagement_is_explicit(self)` |  |
| `test_wait_for_session_timeout_then_delivery` | `async def test_wait_for_session_timeout_then_delivery(self, engagement)` |  |
| `test_summary_exposes_parent_without_secrets` | `def test_summary_exposes_parent_without_secrets(self, engagement)` |  |

### `TestLateralPivots` (line 255)

| Method | Signature | Summary |
|---|---|---|
| `test_ssh_pivot_registers_tracked_session` | `async def test_ssh_pivot_registers_tracked_session(self, engagement)` |  |
| `test_out_of_scope_pivot_denied_not_registered` | `async def test_out_of_scope_pivot_denied_not_registered(self, engagement)` |  |
| `test_never_pivots_back_into_current_host` | `async def test_never_pivots_back_into_current_host(self, engagement)` |  |
| `test_windows_probe_registers_winrs_session` | `async def test_windows_probe_registers_winrs_session(self, engagement)` |  |
| `test_pass_the_hash_reports_missing_tooling` | `async def test_pass_the_hash_reports_missing_tooling(self, engagement)` |  |

### `TestEDRBehaviour` (line 348)

| Method | Signature | Summary |
|---|---|---|
| `test_linux_chain_suppresses_noisy_actions` | `async def test_linux_chain_suppresses_noisy_actions(self, engagement)` |  |
| `test_windows_privesc_suppresses_kernel_and_cred_theft` | `async def test_windows_privesc_suppresses_kernel_and_cred_theft(self)` |  |
| `test_windows_persistence_suppresses_wmi` | `async def test_windows_persistence_suppresses_wmi(self)` |  |
| `test_lateral_edr_tightens_hosts_and_blocks_proxy` | `async def test_lateral_edr_tightens_hosts_and_blocks_proxy(self, engagement)` |  |
| `test_no_edr_keeps_proxy_available` | `async def test_no_edr_keeps_proxy_available(self, engagement)` |  |
| `test_exfil_stages_locally_under_edr` | `async def test_exfil_stages_locally_under_edr(self)` |  |
| `test_exfil_posts_when_no_edr` | `async def test_exfil_posts_when_no_edr(self)` |  |
| `test_edr_policy_shape` | `def test_edr_policy_shape(self)` |  |

### `TestRoadmap` (line 492)

| Method | Signature | Summary |
|---|---|---|
| `test_actions_are_classified_and_phases_mapped` | `def test_actions_are_classified_and_phases_mapped(self)` |  |
| `test_empty_scan_results_still_annotate` | `def test_empty_scan_results_still_annotate(self)` |  |
| `test_unverified_scan_gates_exploit_phases` | `def test_unverified_scan_gates_exploit_phases(self)` |  |
| `test_roadmap_and_sessions_reach_report` | `async def test_roadmap_and_sessions_reach_report(self, engagement)` |  |

### `TestC2SessionLayer` (line 556)

| Method | Signature | Summary |
|---|---|---|
| `test_route_command_across_sessions` | `async def test_route_command_across_sessions(self, engagement)` |  |
| `test_reconnect_session_state_transitions` | `async def test_reconnect_session_state_transitions(self, engagement)` |  |
| `test_orchestrator_wait_uses_configured_timeout` | `async def test_orchestrator_wait_uses_configured_timeout(self, engagement)` |  |

### `TestPayloads` (line 601)

| Method | Signature | Summary |
|---|---|---|
| `test_bash_payload_retries_with_backoff` | `def test_bash_payload_retries_with_backoff(self)` |  |
| `test_python_payload_reconnects` | `def test_python_payload_reconnects(self)` |  |
| `test_powershell_payload_reconnects` | `def test_powershell_payload_reconnects(self)` |  |
| `test_retries_are_clamped_not_unbounded` | `def test_retries_are_clamped_not_unbounded(self)` |  |
| `test_unreachable_bind_addresses_rejected` | `def test_unreachable_bind_addresses_rejected(self)` |  |
| `test_unknown_shell_rejected` | `def test_unknown_shell_rejected(self)` |  |
| `test_manifest_covers_every_shell` | `def test_manifest_covers_every_shell(self)` |  |

## Module functions

| Function | Signature | Summary |
|---|---|---|
| `engagement` | `def engagement() -> Engagement` |  |
