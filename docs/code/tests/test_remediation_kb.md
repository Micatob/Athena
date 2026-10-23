<!-- GENERATED FILE - DO NOT EDIT BY HAND.
     Regenerate: python scripts/gen_module_docs.py
     Verify:     python scripts/gen_module_docs.py --check -->

# `tests/test_remediation_kb.py`

> Consolidated remediation + readable compliance (2026-10-22 session) From the live report review of report_nacosogitech.com.ng.html:

| Stat | Value |
|---|---|
| Source | `tests/test_remediation_kb.py` |
| Lines | 370 (305 non-blank) |
| SHA-256 | `93d9a2aa6ca8ca865a27915d603979141f70bfa42e36a5665f6f9c16c0bc608e` |
| Classes | 8 |
| Module functions | 0 |
| Public methods | 30 |

## Athena-internal imports

- `athena`
- `modules.reporting`

## Classes

### `TestEveryFindingGetsARealFix` (line 58)

| Method | Signature | Summary |
|---|---|---|
| `test_no_vendor_guidance_placeholder` | `def test_no_vendor_guidance_placeholder(self, vtype)` |  |
| `test_report_has_no_placeholder_anywhere` | `def test_report_has_no_placeholder_anywhere(self)` |  |
| `test_fix_is_class_specific` | `def test_fix_is_class_specific(self, vtype, needle)` |  |

### `TestConsolidation` (line 92)

| Method | Signature | Summary |
|---|---|---|
| `test_directory_listing_variants_collapse_to_one_entry` | `def test_directory_listing_variants_collapse_to_one_entry(self)` |  |
| `test_sensitive_comment_variants_collapse_to_one_entry` | `def test_sensitive_comment_variants_collapse_to_one_entry(self)` |  |
| `test_ldap_variants_collapse_to_one_entry` | `def test_ldap_variants_collapse_to_one_entry(self)` |  |
| `test_full_report_is_consolidated` | `def test_full_report_is_consolidated(self)` |  |
| `test_sorted_highest_severity_first` | `def test_sorted_highest_severity_first(self)` |  |

### `TestSeverityComesFromTheFinding` (line 129)

| Method | Signature | Summary |
|---|---|---|
| `test_table_severity_is_not_used` | `def test_table_severity_is_not_used(self)` |  |
| `test_missing_severity_defaults_to_medium` | `def test_missing_severity_defaults_to_medium(self)` |  |

### `TestComplianceIsReadable` (line 140)

| Method | Signature | Summary |
|---|---|---|
| `test_each_framework_explains_itself` | `def test_each_framework_explains_itself(self)` |  |
| `test_gdpr_entry_names_the_clause_the_url_and_the_fix` | `def test_gdpr_entry_names_the_clause_the_url_and_the_fix(self)` |  |
| `test_html_block_is_rendered_not_dumped` | `def test_html_block_is_rendered_not_dumped(self)` |  |
| `test_status_semantics_unchanged` | `def test_status_semantics_unchanged(self)` |  |

### `TestStepsAreFollowable` (line 187)

| Method | Signature | Summary |
|---|---|---|
| `test_fix_splits_into_ordered_steps` | `def test_fix_splits_into_ordered_steps(self)` |  |
| `test_every_kb_entry_splits_without_stubs` | `def test_every_kb_entry_splits_without_stubs(self)` |  |
| `test_abbreviations_and_clauses_never_split` | `def test_abbreviations_and_clauses_never_split(self)` |  |
| `test_report_carries_the_proof_line_separately` | `def test_report_carries_the_proof_line_separately(self)` |  |
| `test_html_renders_a_numbered_checklist_and_the_proof` | `def test_html_renders_a_numbered_checklist_and_the_proof(self)` |  |

### `TestNoOperatorLeakInReports` (line 237)

| Method | Signature | Summary |
|---|---|---|
| `test_html_has_no_home_directory` | `def test_html_has_no_home_directory(self)` |  |
| `test_json_and_csv_exports_are_masked` | `def test_json_and_csv_exports_are_masked(self, tmp_path)` |  |

### `TestBrandingIsAthena` (line 267)

| Method | Signature | Summary |
|---|---|---|
| `test_recon_pack_flags_prefer_athena_names` | `def test_recon_pack_flags_prefer_athena_names(self, monkeypatch, capsys)` |  |
| `test_both_flag_spellings_work` | `def test_both_flag_spellings_work(self, monkeypatch, flag, attr, value)` |  |
| `test_no_omega_wording_in_html_report` | `def test_no_omega_wording_in_html_report(self)` |  |

### `TestReconClassGetsARealFix` (line 307)

2026-10-23 report review: recon/CDN/TLS classes fell through to the GENERIC_FIX input-hardening text ("constrain this input..." under an MX record or a Varnish purge), and the Firebase rows got the login/MFA fix.  Every ...

| Method | Signature | Summary |
|---|---|---|
| `test_not_the_generic_fallback` | `def test_not_the_generic_fallback(self, vtype, needle)` |  |
| `test_firebase_beats_the_broad_authentication_entry` | `def test_firebase_beats_the_broad_authentication_entry(self)` |  |
| `test_observations_get_an_honest_advisory` | `def test_observations_get_an_honest_advisory(self, vtype)` |  |
| `test_observation_advisory_is_a_followable_checklist` | `def test_observation_advisory_is_a_followable_checklist(self)` |  |
| `test_unknown_classes_still_get_the_actionable_fallback` | `def test_unknown_classes_still_get_the_actionable_fallback(self)` |  |
| `test_inconclusive_note_never_denies_what_the_page_shows` | `def test_inconclusive_note_never_denies_what_the_page_shows(self)` |  |
