<!-- GENERATED FILE - DO NOT EDIT BY HAND.
     Regenerate: python scripts/gen_module_docs.py
     Verify:     python scripts/gen_module_docs.py --check -->

# `tests/test_module_docs.py`

> Generated code-map documentation (docs/code/) must always match the source These tests are the local twin of the CI ``--check`` gate: if someone edits a ``.py`` file (or deletes one) without running ...

| Stat | Value |
|---|---|
| Source | `tests/test_module_docs.py` |
| Lines | 104 (72 non-blank) |
| SHA-256 | `faa65fba249465dbe18a4eb58c5ef013f5bb9e9a22d64b273332d2b8d86cb072` |
| Classes | 0 |
| Module functions | 10 |
| Public methods | 0 |

## Athena-internal imports

- `scripts.gen_module_docs`

## Module functions

| Function | Signature | Summary |
|---|---|---|
| `test_source_discovery_finds_the_real_tree` | `def test_source_discovery_finds_the_real_tree()` |  |
| `test_every_source_file_has_a_generated_doc` | `def test_every_source_file_has_a_generated_doc()` |  |
| `test_generated_docs_match_the_source_exactly` | `def test_generated_docs_match_the_source_exactly()` | The drift gate: committed markdown == freshly rendered markdown |
| `test_no_orphaned_docs` | `def test_no_orphaned_docs()` | A deleted source file must not leave a ghost document behind |
| `test_index_links_every_source_file` | `def test_index_links_every_source_file()` |  |
| `test_check_mode_reports_clean` | `def test_check_mode_reports_clean()` |  |
| `test_signature_places_return_annotation_outside_the_parens` | `def test_signature_places_return_annotation_outside_the_parens()` |  |
| `test_signature_handles_async_posonly_and_varargs` | `def test_signature_handles_async_posonly_and_varargs()` |  |
| `test_summary_strips_rst_underlines` | `def test_summary_strips_rst_underlines()` |  |
| `test_rendered_doc_embeds_source_identity` | `def test_rendered_doc_embeds_source_identity()` |  |
