<!-- GENERATED FILE - DO NOT EDIT BY HAND.
     Regenerate: python scripts/gen_module_docs.py
     Verify:     python scripts/gen_module_docs.py --check -->

# `tests/test_headless_crawl.py`

> Prompt B: headless-crawl + coverage-stage units The browser is always injected (fake page source) or absent (missing Playwright simulated) - no real Chromium, no network

| Stat | Value |
|---|---|
| Source | `tests/test_headless_crawl.py` |
| Lines | 227 (180 non-blank) |
| SHA-256 | `be4317da419cb8453947c523a1a993951ba5c4fd42b9f75c877a6ccf5be2d480` |
| Classes | 3 |
| Module functions | 0 |
| Public methods | 12 |

## Athena-internal imports

- `athena`
- `modules.auth_session`
- `modules.headless_crawl`

## Classes

### `TestScopeHelpers` (line 49)

| Method | Signature | Summary |
|---|---|---|
| `test_scope_roots` | `def test_scope_roots(self)` |  |
| `test_subdomains_are_in_scope` | `def test_subdomains_are_in_scope(self)` |  |
| `test_clean_url_drops_fragments_and_non_http` | `def test_clean_url_drops_fragments_and_non_http(self)` |  |

### `TestHeadlessCrawl` (line 69)

| Method | Signature | Summary |
|---|---|---|
| `test_injected_crawl_collects_urls_and_forms` | `async def test_injected_crawl_collects_urls_and_forms(self)` |  |
| `test_max_pages_bounds_visits` | `async def test_max_pages_bounds_visits(self)` |  |
| `test_no_seeds_skips` | `async def test_no_seeds_skips(self)` |  |
| `test_page_errors_do_not_abort` | `async def test_page_errors_do_not_abort(self)` |  |
| `test_missing_playwright_skips_cleanly` | `async def test_missing_playwright_skips_cleanly(self, monkeypatch)` |  |
| `test_summary_shape` | `async def test_summary_shape(self)` |  |

### `TestCoverageStage` (line 140)

| Method | Signature | Summary |
|---|---|---|
| `test_anonymous_skip_paths_store_summaries` | `async def test_anonymous_skip_paths_store_summaries(self)` |  |
| `test_form_derived_login_and_merge` | `async def test_form_derived_login_and_merge(self, monkeypatch)` |  |
| `test_resume_keeps_checkpointed_crawl` | `async def test_resume_keeps_checkpointed_crawl(self, monkeypatch)` |  |
