<!-- GENERATED FILE - DO NOT EDIT BY HAND.
     Regenerate: python scripts/gen_module_docs.py
     Verify:     python scripts/gen_module_docs.py --check -->

# `scripts/gen_module_docs.py`

> Deterministic per-file code documentation generator for Athena Produces one markdown file per Python source file under ``docs/code/``, mirroring the source tree::

| Stat | Value |
|---|---|
| Source | `scripts/gen_module_docs.py` |
| Lines | 472 (350 non-blank) |
| SHA-256 | `c363b8ec924e6a42add33a197b1a9f1168f2c0244733c852eb0fb06132cc0127` |
| Classes | 0 |
| Module functions | 9 |
| Public methods | 0 |

## Module functions

| Function | Signature | Summary |
|---|---|---|
| `source_files` | `def source_files() -> List[Path]` | Return every source file to document, relative to the repo root |
| `doc_path_for` | `def doc_path_for(src_rel: Path) -> Path` | Map ``modules/reporting.py`` to ``docs/code/modules/reporting.md`` |
| `render` | `def render(src_rel: Path, info: Dict[str, Any]) -> str` | Render one source file's markdown document (deterministic) |
| `render_index` | `def render_index(entries: Sequence[Tuple[Path, Dict[str, Any]]]) -> str` | Render the ``docs/code/README.md`` index table |
| `build_all` | `def build_all() -> Dict[Path, str]` | Return {absolute md path: content} for every doc, index included |
| `orphaned_docs` | `def orphaned_docs(expected: Dict[Path, str]) -> List[Path]` | Docs on disk that no longer correspond to a source file |
| `write_docs` | `def write_docs(docs: Dict[Path, str]) -> Tuple[int, int]` |  |
| `check_docs` | `def check_docs(docs: Dict[Path, str], verbose: bool) -> int` | Exit code 0 when committed docs match the code exactly |
| `main` | `def main(argv: Optional[Sequence[str]]=None) -> int` |  |
