"""
Generated code-map documentation (docs/code/) must always match the source.

These tests are the local twin of the CI ``--check`` gate: if someone edits a
``.py`` file (or deletes one) without running ``scripts/gen_module_docs.py``,
this suite fails before CI even gets involved.

The generator is deliberately importable without touching Athena's runtime:
it parses source with ``ast`` and never imports scanned modules, so docs can
be produced (and verified) even when a module's imports are broken.
"""

from __future__ import annotations

import ast

import scripts.gen_module_docs as gen


def test_source_discovery_finds_the_real_tree():
    files = gen.source_files()
    paths = {p.as_posix() for p in files}

    assert "athena.py" in paths, "CLI entry point must be documented"
    assert "modules/reporting.py" in paths
    assert "modules/verification/reverify.py" in paths
    assert "tests/test_module_docs.py" in paths, "the generator covers tests/ too"
    assert not any("__pycache__" in p for p in paths)
    # deterministic ordering - the index must never shuffle between runs
    assert files == sorted(files, key=lambda p: p.as_posix())


def test_every_source_file_has_a_generated_doc():
    missing = [
        rel.as_posix()
        for rel in gen.source_files()
        if not gen.doc_path_for(rel).exists()
    ]
    assert not missing, (
        "missing generated docs for: "
        f"{missing[:10]} - run: python scripts/gen_module_docs.py"
    )


def test_generated_docs_match_the_source_exactly():
    """The drift gate: committed markdown == freshly rendered markdown."""
    docs = gen.build_all()
    stale = [
        path.relative_to(gen.REPO_ROOT).as_posix()
        for path, content in sorted(docs.items(), key=lambda kv: kv[0].as_posix())
        if not path.exists() or path.read_text(encoding="utf-8") != content
    ]
    assert not stale, (
        f"{len(stale)} stale/missing doc(s): {stale[:10]} - "
        "run: python scripts/gen_module_docs.py"
    )


def test_no_orphaned_docs():
    """A deleted source file must not leave a ghost document behind."""
    orphans = [p.relative_to(gen.REPO_ROOT).as_posix() for p in gen.orphaned_docs(gen.build_all())]
    assert not orphans, (
        f"orphaned docs with no source: {orphans} - "
        "run: python scripts/gen_module_docs.py"
    )


def test_index_links_every_source_file():
    index = (gen.DOC_ROOT / "README.md").read_text(encoding="utf-8")
    for rel in gen.source_files():
        assert rel.as_posix() in index, f"index does not mention {rel}"
        # links in the index are relative to docs/code/, never absolute
        assert f"](docs/code/{rel}" not in index


def test_check_mode_reports_clean():
    assert gen.check_docs(gen.build_all(), verbose=False) == 0


def test_signature_places_return_annotation_outside_the_parens():
    tree = ast.parse("def check(self, a: str, b='') -> int:\n    return 0\n")
    fn = tree.body[0]
    assert gen._signature(fn) == "def check(self, a: str, b='') -> int"


def test_signature_handles_async_posonly_and_varargs():
    source = "async def probe(*, timeout: float = 1.0, **opts) -> None:\n    pass\n"
    fn = ast.parse(source).body[0]
    assert gen._signature(fn) == "async def probe(*, timeout: float=1.0, **opts) -> None"


def test_summary_strips_rst_underlines():
    doc = "Rate Limiter =====================\n\nDoes things.\n"
    assert gen._summary(doc) == "Rate Limiter Does things."
    assert gen._summary(None) == ""


def test_rendered_doc_embeds_source_identity():
    docs = gen.build_all()
    sample = next(p for p in docs if p.as_posix().endswith("modules/reporting.md"))
    content = sample.read_text(encoding="utf-8")
    source = gen.REPO_ROOT / "modules/reporting.py"
    assert gen.hashlib.sha256(source.read_bytes()).hexdigest() in content
    assert "GENERATED FILE - DO NOT EDIT BY HAND" in content
