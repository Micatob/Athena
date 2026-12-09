"""Source-aware route and sink harvesting (optional white-box assist).

Athena is proof-first: this module never reports a vulnerability.  It reads
a local source tree only to find *candidate* HTTP routes and risky sink
locations, then hands same-origin route candidates to the existing live
scan/verification pipeline.  Nothing is promoted to a finding without the
normal over-the-wire evidence.

Design boundaries:

* Local files only; no network access and no repository cloning.
* Bounded (file count, per-file size, total bytes, routes, sinks) and
  deterministic (sorted walk, sorted output).
* Ignores VCS/dependency/build directories, symlinks, binary files and
  unsupported extensions.
* Same-origin candidates only: a route extracted from source is expanded
  against the supplied target origin(s); external absolute URLs are dropped.
* Sink records carry location and class, never source text, so secrets in
  code cannot leak into checkpoints or reports.
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple
from urllib.parse import urlparse

#: Extensions that commonly contain routes, client calls or server sinks.
SOURCE_EXTENSIONS = {
    ".py", ".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".vue", ".svelte",
    ".java", ".kt", ".kts", ".scala", ".go", ".rb", ".php", ".cs", ".rs",
    ".swift", ".m", ".mm", ".lua", ".pl", ".ex", ".exs", ".erl", ".hrl",
}

#: Directories never worth walking (dependencies, VCS, build output).
SKIP_DIRS = {
    ".git", ".hg", ".svn", "node_modules", "bower_components", "vendor",
    "vendors", "dist", "build", "out", "target", "bin", "obj", ".venv",
    "venv", "env", "__pycache__", ".mypy_cache", ".pytest_cache",
    ".next", ".nuxt", ".svelte-kit", "coverage", ".tox",
}

#: Static assets are not application routes worth active testing.
STATIC_EXTENSIONS = {
    ".css", ".scss", ".sass", ".less", ".map", ".png", ".jpg", ".jpeg",
    ".gif", ".svg", ".webp", ".ico", ".woff", ".woff2", ".ttf", ".eot",
    ".mp3", ".mp4", ".webm", ".pdf", ".zip", ".gz", ".tar", ".tgz",
}

#: (kind, pattern) - line-oriented so every route keeps a file:line source.
ROUTE_PATTERNS: Tuple[Tuple[str, re.Pattern], ...] = (
    ("decorator", re.compile(
        r"""@\w+(?:\.\w+)*\.(?:route|get|post|put|patch|delete|api_route)"""
        r"""\(\s*[rubf]{0,2}["']([^"']+)["']""")),
    ("express", re.compile(
        r"""\b(?:app|router|server|route)\.(?:get|post|put|patch|delete|all|use)"""
        r"""\(\s*[`"']([^`"']+)[`"']""")),
    ("spring", re.compile(
        r"""@(?:RequestMapping|GetMapping|PostMapping|PutMapping|PatchMapping|"""
        r"""DeleteMapping)\(\s*(?:value\s*=\s*|path\s*=\s*)?"([^"]+)\"""")),
    ("client", re.compile(
        r"""\b(?:fetch|axios\.(?:get|post|put|patch|delete)|request|"""
        r"""client\.(?:get|post|put|patch|delete))\(\s*[`"']([^`"']+)[`"']""")),
    ("config", re.compile(
        r"""\b(?:url|endpoint|api_path|route_path)\s*[:=]\s*["'](/[^"']+)["']""")),
    ("django", re.compile(r"""\b(?:path|re_path)\(\s*r?["']([^"']+)["']""")),
    # Broad literal fallback for route tables/constants.  Restricted to
    # application-looking prefixes to avoid every random string.
    ("literal", re.compile(
        r"""["'`]((?:/api|/v[0-9]+|/admin|/auth|/oauth|/user|/account|"""
        r"""/graphql|/internal|/upload|/download|/search|/login|/register|"""
        r"""/reset|/checkout|/payment|/webhook|/settings|/profile)[^"'`\s]*)"""
        r"""["'`]""")),
)

#: Risky sink locations.  Advisory only; never converted into findings.
SINK_PATTERNS: Tuple[Tuple[str, re.Pattern], ...] = (
    ("code_execution", re.compile(
        r"""(?<![\w.])(?:eval|exec)\s*\(""")),
    ("command_execution", re.compile(
        r"""\b(?:os\.system|os\.popen|subprocess\.(?:run|Popen|call|"""
        r"""check_output|check_call)|child_process\.(?:exec|spawn|execSync)|"""
        r"""Runtime\.getRuntime\(\)\.exec)\s*\(""")),
    ("xss_sink", re.compile(
        r"""(?:\binnerHTML\s*=|\bdangerouslySetInnerHTML\b|"""
        r"""\bdocument\.write\s*\(|\bv-html\s*=)""")),
    ("sql_query", re.compile(
        r"""\b(?:execute|executemany|query|raw)\s*\(\s*(?:f?["'][^"']*"""
        r"""(?:SELECT|INSERT|UPDATE|DELETE|DROP)\b|[^)]*\+\s*[A-Za-z_])""",
        re.IGNORECASE)),
    ("ssrf", re.compile(
        r"""\b(?:requests\.(?:get|post|put|delete)|urllib\.request\.urlopen|"""
        r"""axios\.(?:get|post|put|delete)|fetch)\s*\(\s*(?!["'`])""")),
    ("deserialization", re.compile(
        r"""\b(?:pickle\.loads|yaml\.load\s*\(|ObjectInputStream|unserialize)\b""")),
    ("path_traversal", re.compile(
        r"""\b(?:open|readFile|sendFile|FileInputStream)\s*\(\s*(?!["'`])""")),
)

#: Framework file-based routes (Next.js / Nuxt style) are converted from
#: their file path when no explicit route literal exists.
_FILE_ROUTE_RE = re.compile(
    r"""(?:^|/)(?:src/)?(?:pages|app)/(api/.*?|.*?)/?(?:route|index)?\.(?:[cm]?[jt]sx?)$""",
    re.IGNORECASE)

_DYNAMIC_ROUTE_RE = re.compile(
    r""":([A-Za-z_]\w*)|<([^>]+)>|\{([^}]+)\}|\$\{([^}]+)\}|\*""")

_ABSOLUTE_URL_RE = re.compile(r"""https?://[^\s"'`<>]+""", re.IGNORECASE)


@dataclass
class SourceReconConfig:
    max_files: int = 5000
    max_file_bytes: int = 1_000_000
    max_total_bytes: int = 50_000_000
    max_routes: int = 1000
    max_sinks: int = 500


def _clean_route(path: str) -> str:
    """Normalize one extracted route string; ``''`` means unusable."""
    raw = str(path or "").strip().strip("\"'`")
    if not raw or len(raw) > 300:
        return ""
    if raw.startswith(("http://", "https://")):
        # Absolute URLs are handled separately (same-origin only).
        return ""
    if raw.startswith("//"):
        return ""
    raw = raw.split("#", 1)[0].strip()
    if not raw.startswith("/"):
        raw = "/" + raw
    if any(ch in raw for ch in ("\n", "\r", "\t", " ", "\\")):
        return ""
    if len(raw) > 200:
        return ""
    lowered = raw.lower().split("?", 1)[0]
    ext = os.path.splitext(lowered)[1]
    if ext in STATIC_EXTENSIONS:
        return ""
    return raw


def _concretize_route(path: str) -> str:
    """Replace framework placeholders with a harmless concrete segment."""
    concrete = _DYNAMIC_ROUTE_RE.sub("1", str(path or ""))
    concrete = concrete.replace("//", "/")
    return concrete or "/"


def _file_route(rel_path: str) -> str:
    """Derive a route from a Next.js/Nuxt-style file path, or ``''``."""
    normalized = rel_path.replace("\\", "/")
    if not re.search(r"(?:^|/)(?:pages|app)/(?:api/|.*?/route\.)", normalized,
                     re.IGNORECASE):
        return ""
    match = _FILE_ROUTE_RE.search(normalized)
    if not match:
        return ""
    route = match.group(1)
    route = re.sub(r"\[\[?\.\.\.[^\]]+\]?\]", "1", route)
    route = re.sub(r"\[[^\]]+\]", "1", route)
    route = route.replace("index", "").strip("/")
    if not route:
        return ""
    return _clean_route("/" + route)


def _origin_of(base_url: str) -> str:
    raw = str(base_url or "").strip()
    if not raw:
        return ""
    if "://" not in raw:
        raw = "https://" + raw
    try:
        parsed = urlparse(raw)
    except Exception:
        return ""
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        return ""
    return "%s://%s" % (parsed.scheme, parsed.netloc)


def _origins(base_urls:Sequence[str]) -> List[str]:
    seen = []
    for base in base_urls or []:
        origin = _origin_of(base)
        if origin and origin not in seen:
            seen.append(origin)
    return seen


def _iter_files(repo: str, config: SourceReconConfig):
    yielded = 0
    for root, dirs, files in os.walk(repo, followlinks=False):
        dirs[:] = sorted(
            d for d in dirs
            if d.lower() not in SKIP_DIRS and not d.startswith("."))
        for name in sorted(files):
            if yielded >= max(1, int(config.max_files)):
                return
            ext = os.path.splitext(name)[1].lower()
            if ext not in SOURCE_EXTENSIONS:
                continue
            path = os.path.join(root, name)
            if os.path.islink(path):
                continue
            try:
                if not os.path.isfile(path):
                    continue
                if os.path.getsize(path) > max(1, int(config.max_file_bytes)):
                    continue
            except OSError:
                continue
            yielded += 1
            yield path


def _read_text(path: str) -> Optional[str]:
    try:
        with open(path, "rb") as fh:
            raw = fh.read()
    except OSError:
        return None
    if b"\x00" in raw[:4096]:
        return None
    try:
        return raw.decode("utf-8", errors="replace")
    except Exception:
        return None


def _is_comment(line: str) -> bool:
    stripped = line.strip()
    return stripped.startswith(("//", "#", "*", "/*", "<!--"))


def harvest_source(repo_path: str, base_urls: Sequence[str],
                   config: Optional[SourceReconConfig] = None) -> Dict[str, Any]:
    """Harvest same-origin route candidates and sink locations.

    Returns a JSON-safe dict.  Missing/unreadable paths degrade to
    ``status: skipped``; the caller never has to guard this call.
    """
    cfg = config or SourceReconConfig()
    result: Dict[str, Any] = {
        "status": "skipped",
        "detail": "",
        "repo": str(repo_path or ""),
        "files_scanned": 0,
        "bytes_scanned": 0,
        "routes": [],
        "urls": [],
        "sinks": [],
        "stats": {},
        "truncated": False,
        "warnings": [],
    }
    repo = os.path.abspath(str(repo_path or "")) if repo_path else ""
    if not repo or not os.path.isdir(repo):
        result["detail"] = "source repo not found or not a directory"
        return result
    origins = _origins(base_urls)
    if not origins:
        result["detail"] = "no same-origin target URL for source candidates"
        return result

    max_routes = max(1, int(cfg.max_routes))
    max_sinks = max(1, int(cfg.max_sinks))
    max_total = max(1, int(cfg.max_total_bytes))
    routes: List[Dict[str, Any]] = []
    sinks: List[Dict[str, Any]] = []
    seen_routes = set()
    seen_sinks = set()

    for path in _iter_files(repo, cfg):
        text = _read_text(path)
        if text is None:
            result["warnings"].append("skipped unreadable/binary file: %s"
                                      % os.path.relpath(path, repo))
            continue
        if result["bytes_scanned"] + len(text.encode("utf-8", "replace")) > max_total:
            result["truncated"] = True
            result["warnings"].append("total byte budget reached")
            break
        result["files_scanned"] += 1
        result["bytes_scanned"] += len(text.encode("utf-8", "replace"))
        rel = os.path.relpath(path, repo).replace("\\", "/")
        lines = text.splitlines()

        for lineno, line in enumerate(lines, 1):
            if _is_comment(line):
                continue
            for kind, pattern in ROUTE_PATTERNS:
                for match in pattern.finditer(line):
                    route = _clean_route(match.group(1))
                    if not route:
                        continue
                    concrete = _concretize_route(route)
                    key = concrete.lower()
                    if key in seen_routes:
                        continue
                    if len(routes) >= max_routes:
                        result["truncated"] = True
                        continue
                    seen_routes.add(key)
                    routes.append({
                        "path": route,
                        "candidate": concrete,
                        "kind": kind,
                        "source": "%s:%d" % (rel, lineno),
                    })
            for kind, pattern in SINK_PATTERNS:
                if not pattern.search(line):
                    continue
                key = (kind, rel, lineno)
                if key in seen_sinks:
                    continue
                if len(sinks) >= max_sinks:
                    result["truncated"] = True
                    continue
                seen_sinks.add(key)
                sinks.append({"kind": kind, "file": rel, "line": lineno})
            # Same-origin absolute URLs in source (docs excluded by comment
            # filter above; static assets rejected by _clean_route).
            for match in _ABSOLUTE_URL_RE.finditer(line):
                absolute = match.group(0).rstrip(".,);")
                parsed = urlparse(absolute)
                origin = "%s://%s" % (parsed.scheme, parsed.netloc)
                if origin not in origins:
                    continue
                route = _clean_route(parsed.path or "")
                if not route:
                    continue
                concrete = _concretize_route(route)
                key = concrete.lower()
                if key in seen_routes or len(routes) >= max_routes:
                    continue
                seen_routes.add(key)
                routes.append({
                    "path": parsed.path or route,
                    "candidate": concrete,
                    "kind": "absolute_url",
                    "source": "%s:%d" % (rel, lineno),
                })

        # Framework file-based routes are independent of file contents.
        file_route = _file_route(rel)
        if file_route:
            concrete = _concretize_route(file_route)
            if concrete.lower() not in seen_routes and len(routes) < max_routes:
                seen_routes.add(concrete.lower())
                routes.append({
                    "path": file_route,
                    "candidate": concrete,
                    "kind": "file_route",
                    "source": rel,
                })

    routes.sort(key=lambda r: (r.get("candidate", ""), r.get("source", "")))
    sinks.sort(key=lambda s: (s.get("file", ""), int(s.get("line", 0)),
                              s.get("kind", "")))
    urls: List[str] = []
    for origin in origins:
        for route in routes:
            candidate = str(route.get("candidate") or "")
            if not candidate:
                continue
            url = origin + candidate
            if url not in urls:
                urls.append(url)
    result.update({
        "status": "completed",
        "detail": ("source recon: %d file(s), %d route(s), %d URL(s), "
                   "%d sink location(s)" % (result["files_scanned"],
                                            len(routes), len(urls),
                                            len(sinks))),
        "routes": routes,
        "urls": urls,
        "sinks": sinks,
        "stats": {
            "files_scanned": result["files_scanned"],
            "routes_found": len(routes),
            "urls_found": len(urls),
            "sinks_found": len(sinks),
        },
    })
    return result
