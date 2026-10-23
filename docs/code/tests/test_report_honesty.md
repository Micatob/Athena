<!-- GENERATED FILE - DO NOT EDIT BY HAND.
     Regenerate: python scripts/gen_module_docs.py
     Verify:     python scripts/gen_module_docs.py --check -->

# `tests/test_report_honesty.py`

> tests/test_report_honesty.py – Phase A report honesty fixes From the first live report review:

| Stat | Value |
|---|---|
| Source | `tests/test_report_honesty.py` |
| Lines | 197 (161 non-blank) |
| SHA-256 | `a96e58e2678225c9937a8982874603cd3cd021e06bffd6df3ec469732041ea39` |
| Classes | 6 |
| Module functions | 0 |
| Public methods | 17 |

## Athena-internal imports

- `athena`
- `modules.reporting`

## Classes

### `TestDiscoveryCoverage` (line 39)

| Method | Signature | Summary |
|---|---|---|
| `test_discovery_flagged_when_never_ran` | `def test_discovery_flagged_when_never_ran(self)` |  |
| `test_discovery_flagged_when_it_ran` | `def test_discovery_flagged_when_it_ran(self)` |  |
| `test_unscanned_reads_as_not_scanned_in_html` | `def test_unscanned_reads_as_not_scanned_in_html(self)` |  |
| `test_scanned_but_empty_still_reads_none_detected` | `def test_scanned_but_empty_still_reads_none_detected(self)` |  |
| `test_discovered_assets_are_listed_when_present` | `def test_discovered_assets_are_listed_when_present(self)` |  |

### `TestObservationsNotConfirmed` (line 68)

| Method | Signature | Summary |
|---|---|---|
| `test_unverified_rows_read_as_observations` | `def test_unverified_rows_read_as_observations(self)` |  |
| `test_verified_rows_are_marked_confirmed` | `def test_verified_rows_are_marked_confirmed(self)` |  |
| `test_rows_carry_verification_state` | `def test_rows_carry_verification_state(self)` |  |

### `TestRiskRating` (line 104)

| Method | Signature | Summary |
|---|---|---|
| `test_mediums_raise_the_rating` | `def test_mediums_raise_the_rating(self, sevs, expected)` |  |
| `test_calculate_takes_medium_argument` | `def test_calculate_takes_medium_argument(self)` |  |

### `TestPerFindingRemediation` (line 125)

| Method | Signature | Summary |
|---|---|---|
| `test_specific_findings_get_specific_fixes` | `def test_specific_findings_get_specific_fixes(self)` |  |
| `test_unmapped_types_still_get_an_entry` | `def test_unmapped_types_still_get_an_entry(self)` |  |
| `test_generic_line_only_when_no_findings` | `def test_generic_line_only_when_no_findings(self)` |  |
| `test_no_duplicate_entries_for_repeated_types` | `def test_no_duplicate_entries_for_repeated_types(self)` |  |

### `TestComplianceNeverOverclaims` (line 162)

| Method | Signature | Summary |
|---|---|---|
| `test_clean_scan_is_not_a_pass` | `def test_clean_scan_is_not_a_pass(self)` |  |
| `test_real_violations_still_fail` | `def test_real_violations_still_fail(self)` |  |

### `TestAiNoteWording` (line 179)

| Method | Signature | Summary |
|---|---|---|
| `test_note_explains_exclusion_instead_of_denying_it` | `def test_note_explains_exclusion_instead_of_denying_it(self)` |  |
