<!-- GENERATED FILE - DO NOT EDIT BY HAND.
     Regenerate: python scripts/gen_module_docs.py
     Verify:     python scripts/gen_module_docs.py --check -->

# `tests/test_verification_edge.py`

> Verification edge: evidence re-verification (L1/L2) + reachability fixes Covers: * recipe classification: observation vs HTTP recipes vs no-recipe * marker / header / exposure re-reads confirm - and de-confirm - live * ...

| Stat | Value |
|---|---|
| Source | `tests/test_verification_edge.py` |
| Lines | 895 (676 non-blank) |
| SHA-256 | `30a5e32b629a4e936e30c4304fb18ab802df75559e4c3b7e9e5aa974e8f62975` |
| Classes | 12 |
| Module functions | 2 |
| Public methods | 48 |

## Athena-internal imports

- `athena`
- `modules.engagement`
- `modules.exploitation_runner`
- `modules.reporting`
- `modules.verification.reverify`

## Classes

### `TestRecipeSelection` (line 77)

| Method | Signature | Summary |
|---|---|---|
| `test_recipe_for` | `def test_recipe_for(self, finding, expected)` |  |
| `test_false_variant_flips_the_condition` | `def test_false_variant_flips_the_condition(self)` |  |
| `test_safe_eval_only_allows_arithmetic` | `def test_safe_eval_only_allows_arithmetic(self)` |  |
| `test_recorded_payload_prefers_the_payload_field` | `def test_recorded_payload_prefers_the_payload_field(self)` |  |

### `TestHeaderAbsence` (line 138)

| Method | Signature | Summary |
|---|---|---|
| `test_confirms_when_headers_still_missing` | `async def test_confirms_when_headers_still_missing(self)` |  |
| `test_deconfirms_when_header_appeared` | `async def test_deconfirms_when_header_appeared(self)` |  |
| `test_version_disclosure_proves_the_banner` | `async def test_version_disclosure_proves_the_banner(self)` |  |
| `test_unnamed_header_stays_an_honest_lead` | `async def test_unnamed_header_stays_an_honest_lead(self)` |  |

### `TestMarkerPresent` (line 191)

| Method | Signature | Summary |
|---|---|---|
| `test_comment_marker_survives_retest` | `async def test_comment_marker_survives_retest(self)` |  |
| `test_marker_gone_deconfirms` | `async def test_marker_gone_deconfirms(self)` |  |
| `test_error_status_is_not_proof` | `async def test_error_status_is_not_proof(self)` |  |

### `TestExposedContent` (line 232)

| Method | Signature | Summary |
|---|---|---|
| `test_file_content_marker_confirms` | `async def test_file_content_marker_confirms(self)` |  |
| `test_missing_file_deconfirms` | `async def test_missing_file_deconfirms(self)` |  |
| `test_spa_catch_all_is_not_file_content` | `async def test_spa_catch_all_is_not_file_content(self)` |  |

### `TestExpressionEvaluation` (line 279)

| Method | Signature | Summary |
|---|---|---|
| `test_computed_result_with_control_confirms` | `async def test_computed_result_with_control_confirms(self)` |  |
| `test_literal_echo_is_not_evaluation` | `async def test_literal_echo_is_not_evaluation(self)` |  |

### `TestBooleanDifferential` (line 313)

| Method | Signature | Summary |
|---|---|---|
| `test_size_delta_over_noise_confirms` | `async def test_size_delta_over_noise_confirms(self)` |  |
| `test_no_control_no_proof` | `async def test_no_control_no_proof(self)` |  |

### `TestVhostCorsMethodsRedirect` (line 344)

| Method | Signature | Summary |
|---|---|---|
| `test_vhost_differs_from_control_hosts` | `async def test_vhost_differs_from_control_hosts(self, monkeypatch)` |  |
| `test_vhost_matching_controls_is_wildcard` | `async def test_vhost_matching_controls_is_wildcard(self, monkeypatch)` |  |
| `test_cors_reflected_origin_confirms` | `async def test_cors_reflected_origin_confirms(self)` |  |
| `test_cors_wildcard_is_not_reflection` | `async def test_cors_wildcard_is_not_reflection(self)` |  |
| `test_trace_allowed_confirms` | `async def test_trace_allowed_confirms(self)` |  |
| `test_safe_methods_only_stay_inconclusive` | `async def test_safe_methods_only_stay_inconclusive(self)` |  |
| `test_open_redirect_leaving_the_site_confirms` | `async def test_open_redirect_leaving_the_site_confirms(self)` |  |
| `test_on_site_redirect_is_not_proof` | `async def test_on_site_redirect_is_not_proof(self)` |  |

### `TestObservationAndNetwork` (line 465)

| Method | Signature | Summary |
|---|---|---|
| `test_observation_confirms_without_a_probe` | `async def test_observation_confirms_without_a_probe(self)` |  |
| `test_network_errors_flag_the_result` | `async def test_network_errors_flag_the_result(self, monkeypatch)` |  |
| `test_circuit_breaker_stops_a_dark_host` | `async def test_circuit_breaker_stops_a_dark_host(self, monkeypatch)` |  |
| `test_no_recipe_is_reported_honestly` | `async def test_no_recipe_is_reported_honestly(self)` |  |

### `TestRunnerWiring` (line 539)

| Method | Signature | Summary |
|---|---|---|
| `test_unsupported_type_is_verified_from_evidence` | `async def test_unsupported_type_is_verified_from_evidence(self)` |  |
| `test_handler_inconclusive_falls_back_to_differential` | `async def test_handler_inconclusive_falls_back_to_differential(self)` |  |
| `test_all_url_bearers_become_candidates` | `async def test_all_url_bearers_become_candidates(self)` |  |
| `test_reverify_disabled_keeps_handler_and_static_paths` | `async def test_reverify_disabled_keeps_handler_and_static_paths(self)` |  |

### `TestCliAndGate` (line 635)

| Method | Signature | Summary |
|---|---|---|
| `test_no_verify_alias_disables_the_stage` | `def test_no_verify_alias_disables_the_stage(self, monkeypatch)` |  |
| `test_quick_reachable_retries_both_schemes` | `async def test_quick_reachable_retries_both_schemes(self, monkeypatch)` |  |
| `test_known_reachable_skips_the_probe` | `async def test_known_reachable_skips_the_probe(self, monkeypatch)` |  |
| `test_probe_failure_still_denies_without_hint` | `async def test_probe_failure_still_denies_without_hint(self, monkeypatch)` |  |

### `TestReportProofRendering` (line 716)

| Method | Signature | Summary |
|---|---|---|
| `test_proof_line_names_recipe_engine_and_evidence` | `def test_proof_line_names_recipe_engine_and_evidence(self)` |  |
| `test_observed_proof_label_for_dns_style_findings` | `def test_observed_proof_label_for_dns_style_findings(self)` |  |
| `test_attempt_table_renders_observed_proofs` | `def test_attempt_table_renders_observed_proofs(self)` |  |
| `test_detailed_analysis_carries_proof_fields` | `def test_detailed_analysis_carries_proof_fields(self)` |  |

### `TestCatchAllGuard` (line 804)

A response byte-identical to the site root is the catch-all/soft-404 page - markers and header state belong to the root, never to the probed path (live report 2026-10-22: four URLs all answered with the identical ...

| Method | Signature | Summary |
|---|---|---|
| `test_marker_on_catchall_page_is_refuted` | `async def test_marker_on_catchall_page_is_refuted(self)` |  |
| `test_marker_on_a_distinct_page_still_confirms` | `async def test_marker_on_a_distinct_page_still_confirms(self)` |  |
| `test_missing_headers_on_catchall_are_refuted` | `async def test_missing_headers_on_catchall_are_refuted(self)` |  |
| `test_root_urls_are_never_checked_against_themselves` | `async def test_root_urls_are_never_checked_against_themselves(self)` |  |
| `test_exposed_file_identical_to_root_is_refuted` | `async def test_exposed_file_identical_to_root_is_refuted(self)` |  |
| `test_unreachable_root_never_refutes_a_finding` | `async def test_unreachable_root_never_refutes_a_finding(self)` |  |

## Module functions

| Function | Signature | Summary |
|---|---|---|
| `make_runner` | `def make_runner(**kwargs) -> ExploitationRunner` |  |
| `verify` | `async def verify(finding, **kwargs)` | One-shot ReVerifier run with the session released afterwards |
