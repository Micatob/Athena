<!-- GENERATED FILE - DO NOT EDIT BY HAND.
     Regenerate: python scripts/gen_module_docs.py
     Verify:     python scripts/gen_module_docs.py --check -->

# `modules/headless_crawl.py`

> Headless-browser coverage crawl (Prompt B - Coverage) Static HTTP crawling misses everything rendered by JavaScript: SPA routes, lazy-loaded links, forms mounted at runtime.  This module drives a real Chromium via ...

| Stat | Value |
|---|---|
| Source | `modules/headless_crawl.py` |
| Lines | 283 (242 non-blank) |
| SHA-256 | `30de61403f1240823cc22f4251bb62170a16347dd81d0e98e1f261f9e9d71509` |
| Classes | 2 |
| Module functions | 1 |
| Public methods | 1 |

## Classes

### `HeadlessConfig` (line 38)

### `HeadlessResult` (line 46)

| Method | Signature | Summary |
|---|---|---|
| `summary` | `def summary(self) -> Dict[str, Any]` |  |

## Module functions

| Function | Signature | Summary |
|---|---|---|
| `headless_crawl` | `async def headless_crawl(seeds: List[str], config: HeadlessConfig=None, auth: Any=None, page_source: PageSource=None) -> HeadlessResult` | Crawl seeds in a headless browser. Never raises ``page_source`` overrides the browser (tests). Otherwise Playwright Chromium is launched headless; any problem (not installed, no browsers, launch failure) yields ... |
