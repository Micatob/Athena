#!/usr/bin/env python3
"""Deterministic per-file code documentation generator for Athena.

Produces one markdown file per Python source file under ``docs/code/``,
mirroring the source tree::

    athena.py                       -> docs/code/athena.md
    modules/reporting.py            -> docs/code/modules/reporting.md
    modules/verification/reverify.py -> docs/code/modules/verification/reverify.md
    tests/test_scanner.py           -> docs/code/tests/test_scanner.md

Design rules (why this is a script and not an LLM one-shot):

* DETERMINISTIC - the same source always produces byte-identical markdown,
  so regenerated docs can be diffed against the committed ones.
* DRIFT-PROOF - every generated file embeds the SHA-256 and line count of
  its source; ``--check`` re-renders in memory and fails (exit 1) when the
  committed docs no longer match the code. CI runs this, so documentation
  can never silently rot.
* AST-ONLY - module docstrings, class/function signatures, annotations,
  decorators and first-sentence summaries are extracted with ``ast``; no
  import of Athena code (docs must generate even when imports are broken).

Usage::

    python scripts/gen_module_docs.py            # (re)write all docs
    python scripts/gen_module_docs.py --check    # verify, write nothing
    python scripts/gen_module_docs.py --check -v # verify and list drift

The prose-heavy documents (ARCHITECTURE.md, AGENT_PIPELINE.md, DECISIONS.md)
are deliberately NOT generated here - they encode judgement, not extraction.
"""

from __future__ import annotations

import argparse
import ast
import hashlib
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

REPO_ROOT = Path(__file__).resolve().parents[1]

#: Source trees that get a generated doc (files or directories).
SOURCE_ROOTS: Tuple[str, ...] = ("athena.py", "modules", "plugins", "scripts", "tests")

#: Directory the generated markdown lives in (mirrors the source tree).
DOC_ROOT: Path = REPO_ROOT / "docs" / "code"

#: Never descend into these.
EXCLUDE_DIRS = {"__pycache__", ".git", ".venv", "venv", "node_modules", ".pytest_cache"}

GENERATED_BANNER = (
    "<!-- GENERATED FILE - DO NOT EDIT BY HAND.\n"
    "     Regenerate: python scripts/gen_module_docs.py\n"
    "     Verify:     python scripts/gen_module_docs.py --check -->"
)

MAX_SUMMARY_CHARS = 220


# ---------------------------------------------------------------------------
# source discovery
# ---------------------------------------------------------------------------

def source_files() -> List[Path]:
    """Return every source file to document, relative to the repo root."""
    found: List[Path] = []
    for root in SOURCE_ROOTS:
        base = REPO_ROOT / root
        if base.is_file():
            found.append(base.relative_to(REPO_ROOT))
        elif base.is_dir():
            for path in sorted(base.rglob("*.py")):
                if any(part in EXCLUDE_DIRS for part in path.parts):
                    continue
                found.append(path.relative_to(REPO_ROOT))
    return sorted(found, key=lambda p: p.as_posix())


def doc_path_for(src_rel: Path) -> Path:
    """Map ``modules/reporting.py`` to ``docs/code/modules/reporting.md``."""
    return DOC_ROOT / Path(*src_rel.with_suffix("").parts).with_suffix(".md")


# ---------------------------------------------------------------------------
# extraction
# ---------------------------------------------------------------------------

def _collapse(text: str) -> str:
    return " ".join(text.split())


def _strip_underline(line: str) -> str:
    """Remove an RST-style underline run (''Rate Limiter ===='' -> ''Rate Limiter'')."""
    stripped = line.strip()
    if stripped and not set(stripped) - {"=", "-", "~", ".", "*"}:
        return ""                      # pure underline row, e.g. '--------'
    return stripped.rstrip("=-~ ")    # title line with an inline underline (''Title ==='')


def _summary(doc: Optional[str]) -> str:
    """First meaningful paragraph of a docstring, truncated at a word boundary.

    Athena docstrings are frequently RST-flavoured::

        Rate Limiter =====================

        Does rate limiting per engagement.

    The underline rows are dropped, and a short heading-only first paragraph
    is merged with the paragraph that follows it, so the summary is a
    sentence rather than a bare title.
    """
    if not doc:
        return ""
    paragraphs: List[str] = []
    for para in doc.strip().split("\n\n"):
        lines = [text for text in (_strip_underline(line) for line in para.splitlines()) if text]
        if lines:
            paragraphs.append(" ".join(lines))
    if not paragraphs:
        return ""

    head = paragraphs[0]
    if len(paragraphs) > 1 and len(head) <= 80 and not head.endswith((".", "!", "?", ":")):
        body = head + " " + paragraphs[1]
    else:
        body = head

    if len(body) <= MAX_SUMMARY_CHARS:
        return body
    cut = body[:MAX_SUMMARY_CHARS].rsplit(" ", 1)[0]
    return cut + " ..."


def _cell(text: str) -> str:
    """Escape a value for use inside a markdown table cell."""
    return _collapse(text).replace("|", "\\|")


def _fmt_arg(arg: ast.arg, default: Optional[ast.expr] = None) -> str:
    out = arg.arg
    if arg.annotation is not None:
        out += ": " + _collapse(ast.unparse(arg.annotation))
    if default is not None:
        out += "=" + _collapse(ast.unparse(default))
    return out


def _signature(fn: ast.AST) -> str:
    """Render ``name(args) -> ret`` for a FunctionDef/AsyncFunctionDef."""
    assert isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef))
    args = fn.args
    parts: List[str] = []

    positional = list(args.posonlyargs) + list(args.args)
    defaults: List[Optional[ast.expr]] = [None] * (len(positional) - len(args.defaults))
    defaults.extend(args.defaults)

    for index, (arg, default) in enumerate(zip(positional, defaults)):
        parts.append(_fmt_arg(arg, default))
        if args.posonlyargs and index + 1 == len(args.posonlyargs):
            parts.append("/")

    if args.vararg is not None:
        parts.append("*" + _fmt_arg(args.vararg))
    elif args.kwonlyargs:
        parts.append("*")

    for arg, default in zip(args.kwonlyargs, args.kw_defaults):
        parts.append(_fmt_arg(arg, default))

    if args.kwarg is not None:
        parts.append("**" + _fmt_arg(args.kwarg))

    rendered = ", ".join(parts)
    prefix = "async def " if isinstance(fn, ast.AsyncFunctionDef) else "def "
    sig = f"{prefix}{fn.name}({rendered})"
    if fn.returns is not None:
        sig += " -> " + _collapse(ast.unparse(fn.returns))
    return sig


def _decorators(fn: ast.AST) -> List[str]:
    return [_collapse(ast.unparse(d)) for d in getattr(fn, "decorator_list", [])]


def _is_public(name: str) -> bool:
    return not name.startswith("_")


def _analyze(path: Path) -> Dict[str, Any]:
    """Extract structure from one source file (never imports it)."""
    raw = path.read_bytes()
    # utf-8-sig: assessment.py carries a BOM; ast.parse rejects a leading
    # U+FEFF in the decoded string, while CPython itself accepts the BOM.
    # Hash stays on the raw bytes so a BOM change still counts as drift.
    text = raw.decode("utf-8-sig", errors="replace")
    tree = ast.parse(text, filename=str(path))

    classes: List[Dict[str, Any]] = []
    functions: List[Dict[str, Any]] = []
    inner = 0

    for node in tree.body:
        if isinstance(node, ast.ClassDef):
            methods = [n for n in node.body if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))]
            properties = [n for n in methods if "property" in _decorators(n)]
            inner += sum(
                1 for n in node.body
                if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) and not _is_public(n.name)
            )
            classes.append({
                "name": node.name,
                "bases": [_collapse(ast.unparse(b)) for b in node.bases],
                "summary": _summary(ast.get_docstring(node)),
                "line": node.lineno,
                "methods": [
                    {
                        "name": m.name,
                        "signature": _signature(m),
                        "summary": _summary(ast.get_docstring(m)),
                        "decorators": _decorators(m),
                        "is_property": "property" in _decorators(m),
                        "is_public": _is_public(m.name) or "property" in _decorators(m),
                    }
                    for m in methods
                ],
                "properties": len(properties),
            })
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            functions.append({
                "name": node.name,
                "signature": _signature(node),
                "summary": _summary(ast.get_docstring(node)),
                "line": node.lineno,
                "decorators": _decorators(node),
                "is_public": _is_public(node.name),
            })

    imports: List[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imports.extend(a.name for a in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imports.append(node.module)

    internal = sorted({
        name for name in imports
        if name.split(".")[0] in {"modules", "plugins", "athena", "scripts"}
        or name == "modules"
    })

    lines = text.splitlines()
    code_lines = sum(
        1 for line in lines
        if line.strip() and not line.strip().startswith(("#", '"""', "'''"))
    )

    return {
        "docstring": _collapse(ast.get_docstring(tree) or ""),
        "summary": _summary(ast.get_docstring(tree)),
        "classes": classes,
        "functions": functions,
        "imports": internal,
        "line_count": len(lines),
        "code_lines": code_lines,
        "sha256": hashlib.sha256(raw).hexdigest(),
        "parse_error": None,
    }


# ---------------------------------------------------------------------------
# rendering
# ---------------------------------------------------------------------------

def render(src_rel: Path, info: Dict[str, Any]) -> str:
    """Render one source file's markdown document (deterministic)."""
    out: List[str] = [GENERATED_BANNER, ""]
    out.append(f"# `{src_rel.as_posix()}`")
    out.append("")
    if info["summary"]:
        out.append(f"> {info['summary']}")
    else:
        out.append("> _(no module docstring - consider adding one)_")
    out.append("")

    public_classes = [c for c in info["classes"]]
    public_functions = [f for f in info["functions"] if f["is_public"]]
    method_count = sum(len([m for m in c["methods"] if m["is_public"]]) for c in info["classes"])

    out += [
        "| Stat | Value |",
        "|---|---|",
        f"| Source | `{src_rel.as_posix()}` |",
        f"| Lines | {info['line_count']} ({info['code_lines']} non-blank) |",
        f"| SHA-256 | `{info['sha256']}` |",
        f"| Classes | {len(public_classes)} |",
        f"| Module functions | {len(public_functions)} |",
        f"| Public methods | {method_count} |",
        "",
    ]

    if info["imports"]:
        out.append("## Athena-internal imports")
        out.append("")
        out.extend(f"- `{name}`" for name in info["imports"])
        out.append("")

    if info["classes"]:
        out.append("## Classes")
        out.append("")
        for cls in info["classes"]:
            out.append(f"### `{cls['name']}` (line {cls['line']})")
            out.append("")
            if cls["bases"]:
                out.append("**Bases:** " + ", ".join(f"`{b}`" for b in cls["bases"]))
                out.append("")
            if cls["summary"]:
                out.append(cls["summary"])
                out.append("")
            if cls["methods"]:
                out.append("| Method | Signature | Summary |")
                out.append("|---|---|---|")
                for method in cls["methods"]:
                    if not method["is_public"] and not method["is_property"]:
                        continue
                    mark = " *(property)*" if method["is_property"] else ""
                    out.append(
                        f"| `{method['name']}`{mark} | `{method['signature']}` "
                        f"| {_cell(method['summary'])} |"
                    )
                out.append("")

    if public_functions:
        out.append("## Module functions")
        out.append("")
        out.append("| Function | Signature | Summary |")
        out.append("|---|---|---|")
        for fn in public_functions:
            out.append(f"| `{fn['name']}` | `{fn['signature']}` | {_cell(fn['summary'])} |")
        out.append("")

    if not info["classes"] and not public_functions:
        out.append("_No public classes or module functions - see the source for details._")
        out.append("")

    return "\n".join(out).rstrip("\n") + "\n"


def render_index(entries: Sequence[Tuple[Path, Dict[str, Any]]]) -> str:
    """Render the ``docs/code/README.md`` index table."""
    out = [GENERATED_BANNER, "", "# Code map (generated)", ""]
    out.append(
        "One generated document per source file, mirroring the source tree. "
        "Each embeds its source's SHA-256, so `python scripts/gen_module_docs.py "
        "--check` (run in CI) fails whenever code changes without regenerated docs."
    )
    out.append("")
    out.append("| Source | Summary | Lines | Classes |")
    out.append("|---|---|---|---|")
    for src_rel, info in entries:
        # links are relative to this README (docs/code/README.md)
        doc_rel = doc_path_for(src_rel).relative_to(DOC_ROOT).as_posix()
        summary = info["summary"] or "_(no module docstring)_"
        out.append(
            f"| [`{src_rel.as_posix()}`]({doc_rel}) | {_cell(summary)} "
            f"| {info['line_count']} | {len(info['classes'])} |"
        )
    out.append("")
    return "\n".join(out)


# ---------------------------------------------------------------------------
# drivers
# ---------------------------------------------------------------------------

def build_all() -> Dict[Path, str]:
    """Return {absolute md path: content} for every doc, index included."""
    entries: List[Tuple[Path, Dict[str, Any]]] = []
    for rel in source_files():
        info = _analyze(REPO_ROOT / rel)
        entries.append((rel, info))

    docs: Dict[Path, str] = {}
    for rel, info in entries:
        docs[doc_path_for(rel)] = render(rel, info)
    docs[DOC_ROOT / "README.md"] = render_index(entries)
    return docs


def orphaned_docs(expected: Dict[Path, str]) -> List[Path]:
    """Docs on disk that no longer correspond to a source file."""
    if not DOC_ROOT.exists():
        return []
    return sorted(
        p for p in DOC_ROOT.rglob("*.md") if p not in expected
    )


def write_docs(docs: Dict[Path, str]) -> Tuple[int, int]:
    written = 0
    unchanged = 0
    for path, content in sorted(docs.items(), key=lambda kv: kv[0].as_posix()):
        path.parent.mkdir(parents=True, exist_ok=True)
        if path.exists() and path.read_text(encoding="utf-8") == content:
            unchanged += 1
            continue
        path.write_text(content, encoding="utf-8", newline="\n")
        written += 1
    for stale in orphaned_docs(docs):
        stale.unlink()
        written += 1
    return written, unchanged


def check_docs(docs: Dict[Path, str], verbose: bool) -> int:
    """Exit code 0 when committed docs match the code exactly."""
    problems: List[str] = []
    for path, content in sorted(docs.items(), key=lambda kv: kv[0].as_posix()):
        rel = path.relative_to(REPO_ROOT).as_posix() if path.is_relative_to(REPO_ROOT) else str(path)
        if not path.exists():
            problems.append(f"MISSING   {rel}")
        elif path.read_text(encoding="utf-8") != content:
            problems.append(f"STALE     {rel}")
    for stale in orphaned_docs(docs):
        problems.append(f"ORPHANED  {stale.relative_to(REPO_ROOT).as_posix()}")

    if problems:
        print(f"{len(problems)} documentation problem(s) found:", file=sys.stderr)
        for problem in problems:
            print(f"  {problem}", file=sys.stderr)
        print(
            "\nRegenerate with: python scripts/gen_module_docs.py",
            file=sys.stderr,
        )
        return 1
    if verbose:
        print(f"OK: {len(docs)} generated documents match the source.")
    return 0


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument(
        "--check",
        action="store_true",
        help="verify committed docs match the code; write nothing; exit 1 on drift",
    )
    parser.add_argument("-v", "--verbose", action="store_true", help="report success details")
    args = parser.parse_args(argv)

    try:
        docs = build_all()
    except SyntaxError as exc:
        print(f"cannot generate docs, source does not parse: {exc}", file=sys.stderr)
        return 2

    if args.check:
        return check_docs(docs, args.verbose)

    written, unchanged = write_docs(docs)
    if args.verbose or written:
        print(f"docs: {written} written, {unchanged} unchanged, "
              f"{len(docs)} total under {DOC_ROOT.relative_to(REPO_ROOT).as_posix()}/")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
