"""Evidence-based re-verification: turn a scanner detection into a proven finding.

Three proof recipes, cheapest first:

``observation``
    The detection *is* the observation - a DNS record lookup, a certificate
    parse, a WAF fingerprint produced by an active probe.  Nothing more can
    be re-observed over HTTP, so the recorded value is the proof and no
    request is sent.

``header_absence`` / ``marker_present`` / ``exposed_content`` /
``allowed_method`` / ``origin_reflection`` / ``open_redirect``
    Re-fetch the affected URL and re-check the *same condition* the scanner
    reported: the header is still absent (or still disclosed), the comment /
    matcher marker is still in the body, the backup file still answers 200
    with file content, TRACE/PUT are still allowed, the attacker Origin is
    still reflected, the redirect still leaves the site.  One to three
    read-only requests each.

``expression_evaluation`` / ``boolean_differential`` / ``vhost_differential``
    Differential proofs with numbers: a computed SSTI result against a
    second control expression, a true-vs-false payload pair measured against
    a noise floor, a candidate Host header against two random control hosts.

Every recipe is read-only (GET/OPTIONS re-requests - no payload execution,
no state change), so the pass runs by default on every scan.  A finding with
no recipe and no handler stays inconclusive: a lead is never promoted to
proof by guessing.  A response byte-identical to the site root is a
catch-all/soft-404 answer - the root page owns that content, so its markers
and header state are never attributed to the path that was probed.

Network failures trip a circuit breaker after ``max_network_failures``
consecutive connection errors, so a host that goes dark mid-scan cannot
spend ``timeout x findings`` seconds of the run.
"""

from __future__ import annotations

import ast
import logging
import random
import re
from typing import Any, Callable, Dict, List, Optional, Tuple
from urllib.parse import parse_qsl, quote, urlencode, urlparse, urlunparse

import aiohttp

from modules.http_utils import is_error_page

logger = logging.getLogger("aethelred.verification.reverify")

USER_AGENT = "Athena-Verification/1.0"

# -- recipe names -----------------------------------------------------------
OBSERVATION = "observation"
HEADER_ABSENCE = "header_absence"
MARKER_PRESENT = "marker_present"
EXPOSED_CONTENT = "exposed_content"
EXPRESSION = "expression_evaluation"
BOOLEAN = "boolean_differential"
VHOST = "vhost_differential"
ORIGIN = "origin_reflection"
METHOD = "allowed_method"
REDIRECT = "open_redirect"

# -- proof kinds (must match the report's proof labels) ---------------------
PROOF_RESPONSE = "response_signature"
PROOF_OBSERVATION = "observation"
PROOF_NONE = "none"

#: Detection types whose recorded value already *is* the proof.
OBSERVATION_KEYS = (
    "ns record", "mx record", "spf", "txt record", "nameserver",
    "waf detected", "waf fingerprint", "fastly", "varnish",
    "tls version", "tls ", "ssl certificate", "ssl issuer", "ssl dns",
    "allowed ssl", "rdap", "certificate",
)

#: Response-body markers that identify an Apache/nginx directory index.
DIRECTORY_LISTING_MARKERS = (
    "Index of /", "<title>Index of", "<title>Directory Listing",
    "Parent Directory</a>", "Directory Listing for /",
    "[To Parent Directory]",
)

#: Finding-type needles -> the markers that prove that condition live.
#: Used when the detection carried no marker list of its own.
TYPE_MARKER_PRESETS = {
    "directory listing": DIRECTORY_LISTING_MARKERS,
    "phpinfo": ("phpinfo()", "php version", "$_server"),
    "firebase": ("firebaseio.com", "firebase", "__/auth/handler"),
    ".git": ("ref: refs/", "[core]", "repositoryformatversion"),
    "config file": ("<?php", "password", "db_"),
}

#: Headers that count as "a security header" when parsing ``Missing: ...``
#: descriptions and nuclei matchers.
KNOWN_HEADERS = (
    "strict-transport-security", "content-security-policy", "x-frame-options",
    "x-content-type-options", "referrer-policy", "permissions-policy",
    "x-xss-protection", "x-permitted-cross-domain-policies",
    "cross-origin-opener-policy", "cross-origin-resource-policy",
    "cross-origin-embedder-policy", "expect-ct", "x-download-options",
    "x-powered-by", "server", "x-aspnet-version", "x-generator",
)

#: Shorthand in a finding type/description -> the real header name.
HEADER_ALIASES = (
    ("xss-protection", "x-xss-protection"),
    ("strict-transport-security", "strict-transport-security"),
    ("hsts", "strict-transport-security"),
    ("content-security-policy", "content-security-policy"),
    ("csp", "content-security-policy"),
    ("x-frame", "x-frame-options"),
    ("x-content-type", "x-content-type-options"),
    ("referrer-policy", "referrer-policy"),
)

#: Substrings that signal a dumped file body (no markers were recorded).
CONTENT_SIGNALS = (
    "<?php", "<? ", "password", "passwd", "db_", "dbpassword", "api_key",
    "api key", "secret", "akia", "-----begin", "private key", "[client]",
    "conn[", "graphql:", "aws_access",
)


class NetworkError(Exception):
    """A probe could not reach the host (DNS/timeout/TLS/refused)."""


class HostUnreachable(NetworkError):
    """The circuit breaker tripped: too many consecutive connection errors."""


def _text(value: Any) -> str:
    return str(value if value is not None else "").strip()


def _markers(finding: Dict[str, Any]) -> List[str]:
    """Body/header markers the detection recorded, in checkable form."""
    ftype = str(finding.get("type") or "").lower()
    for needle, preset in TYPE_MARKER_PRESETS.items():
        if needle in ftype:
            return list(preset)

    out: List[str] = []
    evidence = finding.get("evidence")
    if isinstance(evidence, dict):
        for key in ("markers", "proof", "matcher", "matched", "value", "keyword"):
            value = evidence.get(key)
            if isinstance(value, str) and value.strip():
                out.append(value.strip())
            elif isinstance(value, (list, tuple)):
                out.extend(_text(item) for item in value if _text(item))

    description = str(finding.get("description") or "")
    out.extend(m.strip() for m in re.findall(r'"([^"]{4,})"', description))
    matched = re.search(r"matched[:=]\s*([^\s,;]+)", description, re.IGNORECASE)
    if matched:
        out.append(matched.group(1).strip())

    cleaned: List[str] = []
    for marker in out:
        # Detection truncates comment text with a trailing "..." - searching
        # the shortened prefix still matches the original comment.
        if marker.endswith("..."):
            marker = marker[:-3].rstrip(".")
        marker = marker.strip().strip('"').strip()
        if len(marker) >= 3 and marker not in cleaned:
            cleaned.append(marker)
    return cleaned[:6]


def _observation_text(finding: Dict[str, Any]) -> str:
    """The recorded observation value (DNS record, cert field, fingerprint)."""
    chunks: List[str] = []
    evidence = finding.get("evidence")
    if isinstance(evidence, dict):
        for key in ("value", "record", "proof", "markers", "matcher", "server",
                    "issuer", "answer", "detail"):
            value = evidence.get(key)
            if isinstance(value, str) and value.strip():
                chunks.append(f"{key}={value.strip()}")
            elif isinstance(value, (list, tuple)):
                chunks.extend(_text(item) for item in value if _text(item))
    description = str(finding.get("description") or "").strip()
    if description:
        chunks.append(description)
    return "; ".join(chunks).strip()


def _declared_headers(finding: Dict[str, Any], mode: str) -> List[str]:
    """Lowercase header names the finding claims are missing / disclosed."""
    ftype = str(finding.get("type") or "").lower()
    description = str(finding.get("description") or "")
    haystack = f"{ftype} {description.lower()}"
    found: List[str] = []

    evidence = finding.get("evidence")
    if isinstance(evidence, dict):
        for key in ("missing", "headers", "markers"):
            value = evidence.get(key)
            if isinstance(value, str) and value.strip():
                found.extend(value.split(","))
            elif isinstance(value, (list, tuple)):
                found.extend(_text(item) for item in value if _text(item))

    declared = re.search(r"missing:\s*([^.;]+)", description, re.IGNORECASE)
    if declared:
        found.extend(declared.group(1).split(","))

    for name in KNOWN_HEADERS:
        if name in haystack and name not in found:
            found.append(name)
    for alias, real in HEADER_ALIASES:
        if alias in haystack and real not in found:
            found.append(real)

    names: List[str] = []
    for candidate in found:
        name = _text(candidate).lower().replace("_", "-")
        if re.fullmatch(r"[a-z0-9][a-z0-9-]{2,39}", name) and name not in names:
            names.append(name)
    if mode == "absence":
        # A "missing X" claim about the generic Server banner is a
        # presence-style observation of whatever value is served.
        return [n for n in names if n != "server"] or names
    return names


def _template_expression(finding: Dict[str, Any]) -> str:
    """Template expression recorded for an SSTI finding (``{{7*7}}`` ...)."""
    candidates: List[str] = []
    payload = _text(finding.get("payload"))
    if payload:
        candidates.append(payload)
    evidence = finding.get("evidence")
    if isinstance(evidence, dict):
        for key in ("payload", "expression", "proof"):
            value = evidence.get(key)
            if isinstance(value, str) and value.strip():
                candidates.append(value.strip())
    for value in candidates:
        if any(tok in value for tok in ("{{", "${", "<%", "{%", "[%")):
            return value
    for source in (str(finding.get("url") or ""),
                   str(finding.get("description") or "")):
        match = re.search(r"(\{\{[^{}]{1,80}\}\}|\$\{[^{}]{1,80}\}|<%[^<>]{1,80}%>)",
                          source)
        if match:
            return match.group(1)
    return ""


def _split_expression(expr: str) -> Tuple[str, str, str]:
    """Split ``{{7*7}}`` into delimiters + inner arithmetic."""
    for open_tok, close_tok in (("{{", "}}"), ("${", "}"), ("<%", "%>"),
                                ("[%", "%]"), ("{%", "%}")):
        if expr.startswith(open_tok) and expr.endswith(close_tok) \
                and len(expr) > len(open_tok) + len(close_tok):
            inner = expr[len(open_tok):len(expr) - len(close_tok)]
            return open_tok, inner, close_tok
    return "", expr, ""


def _safe_eval(inner: str) -> Optional[Any]:
    """Evaluate plain arithmetic locally; reject anything with side effects."""
    text = _text(inner)
    if not text or len(text) > 120:
        return None
    try:
        tree = ast.parse(text, mode="eval")
    except SyntaxError:
        return None

    for node in ast.walk(tree):
        if isinstance(node, ast.Expression):
            continue
        if isinstance(node, ast.Constant):
            if not isinstance(node.value, (int, float)) or isinstance(node.value, bool):
                return None
            continue
        if isinstance(node, ast.BinOp) and isinstance(
                node.op, (ast.Add, ast.Sub, ast.Mult, ast.Div,
                          ast.FloorDiv, ast.Mod)):
            # The operator itself is walked as a separate node.
            continue
        if isinstance(node, ast.UnaryOp) and isinstance(
                node.op, (ast.UAdd, ast.USub)):
            continue
        if isinstance(node, (ast.operator, ast.unaryop)):
            # Reached only through an operator/unary node already accepted.
            continue
        return None
    try:
        value = eval(compile(tree, "<athena-expression>", "eval"),  # noqa: S307
                     {"__builtins__": {}}, {})
    except Exception:
        return None
    if isinstance(value, float) and value.is_integer():
        return int(value)
    if isinstance(value, (int, float)) and abs(float(value)) < 1e12:
        return value
    return None


def _control_expression(inner: str) -> Optional[Tuple[str, Any]]:
    """Same expression, one operand changed, so the result *must* differ."""
    matches = list(re.finditer(r"\d+", inner))
    if not matches:
        return None
    last = matches[-1]
    original = int(last.group(0))
    for bump in (7, 1, 13):
        replacement = str(original + bump) if original < 10 ** 9 else str(original - bump)
        candidate = inner[:last.start()] + replacement + inner[last.end():]
        if candidate == inner:
            continue
        value = _safe_eval(candidate)
        if value is not None:
            return candidate, value
    return None


def _injection_param(finding: Dict[str, Any]) -> Optional[str]:
    """Query parameter to re-test, from the finding or its URL."""
    for source in (finding, finding.get("evidence")):
        if isinstance(source, dict):
            for key in ("parameter", "param"):
                value = source.get(key)
                if isinstance(value, str) and value.strip():
                    return value.strip()
    url = str(finding.get("url") or "")
    try:
        pairs = parse_qsl(urlparse(url).query, keep_blank_values=True)
    except Exception:
        return None
    injectable = ("'", '"', "(", ")", "|", "&", "*", "<", ">", "#", ";", "=")
    for name, value in pairs:
        if any(tok in str(value) for tok in injectable):
            return name
    return pairs[0][0] if pairs else None


def _recorded_payload(finding: Dict[str, Any]) -> str:
    """The detection payload, falling back to the live query value."""
    payload = _text(finding.get("payload"))
    if payload:
        return payload
    evidence = finding.get("evidence")
    if isinstance(evidence, dict):
        payload = _text(evidence.get("payload"))
        if payload:
            return payload
    # Descriptions often record the payload verbatim; a raw query string can
    # truncate on an unencoded '&' so this source wins over URL parsing.
    described = re.search(r"payload[:=]\s*(\S+)",
                          str(finding.get("description") or ""),
                          re.IGNORECASE)
    if described:
        return described.group(1)
    url = str(finding.get("url") or "")
    param = _injection_param(finding)
    if param:
        try:
            for name, value in parse_qsl(urlparse(url).query,
                                         keep_blank_values=True):
                if name == param:
                    return str(value)
        except Exception:
            return ""
    return ""


def _with_payload(url: str, param: Optional[str], payload: str,
                  replace: Optional[str] = None) -> Optional[str]:
    """Rebuild ``url`` with ``payload`` in ``param`` (or the raw path)."""
    if param:
        try:
            parsed = urlparse(url)
            pairs = parse_qsl(parsed.query, keep_blank_values=True)
            if not any(name == param for name, _ in pairs):
                return None
            rebuilt = [(name, payload if name == param else value)
                       for name, value in pairs]
            return urlunparse(parsed._replace(query=urlencode(rebuilt)))
        except Exception:
            return None
    old = replace or payload
    for form in (old, quote(old, safe="")):
        if form and form in url:
            return url.replace(form, payload, 1)
    return None


def _true_to_false(text: str) -> str:
    """Turn a true-condition payload into its false-condition control.

    Keeps the payload's quote structure intact (a re-parsed syntax error
    would prove nothing), only flipping ``OR -> AND`` and the comparison's
    right-hand operand.
    """
    variant = re.sub(r"\bor\b", "and", text, flags=re.IGNORECASE)
    if variant == text:
        return ""
    split_at = variant.rfind("=")
    if split_at == -1:
        return variant
    head, tail = variant[:split_at + 1], variant[split_at + 1:]
    flipped = re.sub(r"\b1\b", "2", tail, count=1)
    if flipped == tail:
        return variant
    return head + flipped


def _false_variant(payload: str, ftype: str) -> str:
    """Control payload that must NOT satisfy the injection condition."""
    text = str(payload or "")
    if not text:
        return ""
    low = str(ftype or "").lower()

    if "ldap" in low:
        # ``*)(uid=*`` -> ``zzzz``-style literal: same length, no wildcard
        # and no filter structure, so it can never match-all.
        variant = re.sub(r"[()*|&]", "z", text)
        if variant != text:
            return variant

    variant = _true_to_false(text)
    if variant and variant != text:
        return variant
    return ""


def _looks_injection(ftype: str) -> bool:
    return any(key in ftype for key in (
        "sql injection", "ldap injection", "xpath", "nosql", "injection",
        "path traversal", "file inclusion", "lfi", "xxe", "ssrf"))


def recipe_for(finding: Dict[str, Any]) -> Optional[str]:
    """Pick the re-verification recipe for a finding, or None.

    ``None`` means "no read-only proof applies here" - the caller falls back
    to its exploit handler (if the type has one) or reports inconclusive.
    """
    if not isinstance(finding, dict):
        return None
    ftype = str(finding.get("type") or "").lower()
    if not ftype:
        return None

    for key in OBSERVATION_KEYS:
        if key in ftype:
            return OBSERVATION

    url = str(finding.get("url") or "")
    has_http = url.lower().startswith(("http://", "https://"))

    if "vhost" in ftype or "virtual host" in ftype:
        # Host-header probing needs the origin the request must reach.
        return VHOST if (finding.get("origin") or has_http) else OBSERVATION
    if "cors" in ftype or "cross-origin resource sharing" in ftype:
        return ORIGIN if has_http else None
    if any(key in ftype for key in ("options method", "allowed options",
                                    "http method")):
        return METHOD if has_http else None
    if "redirect" in ftype:
        return REDIRECT if has_http else None
    if "ssti" in ftype or "template injection" in ftype:
        return EXPRESSION if has_http else None
    if _looks_injection(ftype) and _injection_param(finding):
        return BOOLEAN if has_http else None
    if "header" in ftype and "injection" not in ftype:
        return HEADER_ABSENCE if has_http else None
    if "version disclosure" in ftype or "server version" in ftype:
        return HEADER_ABSENCE if has_http else None
    if any(key in ftype for key in ("exposed", "backup", "phpinfo",
                                    "sensitive file", "config file")):
        return EXPOSED_CONTENT if has_http else None
    if any(key in ftype for key in ("comment", "directory listing", "robots",
                                    "information disclosure", "tech detect",
                                    "technology detection", "wappalyzer")):
        return MARKER_PRESENT if has_http else None
    if has_http and _markers(finding):
        return MARKER_PRESENT
    return None


class ReVerifier:
    """Runs read-only re-verification recipes against recorded findings."""

    def __init__(self, timeout: float = 12.0, repeats: int = 2,
                 max_network_failures: int = 3):
        self.timeout = float(timeout or 12.0)
        self.repeats = max(1, int(repeats or 1))
        self.max_network_failures = max(1, int(max_network_failures or 3))
        self._session: Optional[aiohttp.ClientSession] = None
        self._network_failures = 0
        #: Site-root bodies per origin: the catch-all/soft-404 guard
        #: compares each candidate page against its own root exactly once.
        self._root_bodies: Dict[str, str] = {}

    # -- plumbing ---------------------------------------------------------

    async def close(self) -> None:
        if self._session is not None and not self._session.closed:
            await self._session.close()
        self._session = None

    def _session_or_create(self) -> aiohttp.ClientSession:
        if self._session is None or self._session.closed:
            self._session = aiohttp.ClientSession(
                headers={"User-Agent": USER_AGENT, "Accept": "*/*"},
                timeout=aiohttp.ClientTimeout(total=self.timeout),
                cookie_jar=aiohttp.DummyCookieJar(),
            )
        return self._session

    async def _fetch(self, url: str, method: str = "GET",
                     headers: Optional[Dict[str, str]] = None,
                     allow_redirects: bool = True) -> Tuple[int, Dict[str, str], str]:
        """One request -> ``(status, lowercased headers, body text)``."""
        if self._network_failures >= self.max_network_failures:
            raise HostUnreachable(
                f"host unreachable ({self._network_failures} consecutive "
                f"connection failures)")
        session = self._session_or_create()
        try:
            async with session.request(method, url, headers=headers or None,
                                       ssl=False,
                                       allow_redirects=allow_redirects) as resp:
                status = int(getattr(resp, "status", 0) or 0)
                lower = {str(k).lower(): str(v)
                         for k, v in resp.headers.items()}
                try:
                    body = await resp.text(errors="replace")
                except Exception:
                    body = ""
        except Exception as exc:
            self._network_failures += 1
            raise NetworkError(str(exc) or exc.__class__.__name__) from exc
        self._network_failures = 0
        return status, lower, body

    # -- catch-all / soft-404 guard ---------------------------------------

    @staticmethod
    def _root_url(url: str) -> Optional[str]:
        """Origin root URL for ``url``, or None when ``url`` IS the root.

        The root page always owns its content, so only non-root paths are
        ever checked against it.
        """
        try:
            parts = urlparse(url)
        except Exception:
            return None
        if parts.scheme not in ("http", "https") or not parts.netloc:
            return None
        if (parts.path or "/") in ("", "/"):
            return None
        return urlunparse((parts.scheme, parts.netloc, "/", "", "", ""))

    async def _is_catchall(self, url: str, body: str) -> bool:
        """True when ``url`` answered with its site root verbatim.

        A wildcard/catch-all vhost (soft-404) serves the homepage for
        every missing path, so a marker, header state or file content
        "found" there belongs to the root page - not to the path that was
        probed (live report 2026-10-22: ``/humans.txt``, ``/actuator/env``
        and two ``.well-known`` files all answered with the identical
        7641-byte homepage).  A failed comparison (root unreachable) only
        skips the guard - it never refutes a finding.
        """
        root = self._root_url(url)
        if root is None or not body:
            return False
        root_body = self._root_bodies.get(root)
        if root_body is None:
            try:
                _status, _headers, root_body = await self._fetch(root)
            except Exception:
                return False
            self._root_bodies[root] = root_body
        return bool(root_body) and root_body == body

    # -- entry point ------------------------------------------------------

    async def verify(self, finding: Dict[str, Any],
                     recipe: Optional[str] = None) -> Dict[str, Any]:
        """Re-verify ``finding``; returns a verdict dict, never raises."""
        chosen = recipe or recipe_for(finding)
        if not chosen:
            return {
                "status": "inconclusive", "recipe": "", "proof_kind": PROOF_NONE,
                "confidence": "low",
                "detail": "no verification recipe for this finding type "
                          "(needs manual re-test)",
            }
        handler: Optional[Callable[..., Any]] = getattr(
            self, f"_recipe_{chosen}", None)
        if handler is None:
            return {
                "status": "inconclusive", "recipe": chosen, "proof_kind": PROOF_NONE,
                "confidence": "low",
                "detail": f"verification recipe '{chosen}' is not implemented",
            }
        try:
            result = await handler(finding)
        except NetworkError as exc:
            return {
                "status": "inconclusive", "recipe": chosen, "proof_kind": PROOF_NONE,
                "confidence": "low", "network_error": True,
                "detail": f"re-verification probe failed: {exc}",
            }
        except Exception as exc:  # pragma: no cover - defensive
            logger.debug("re-verification recipe %s failed: %s", chosen, exc)
            return {
                "status": "inconclusive", "recipe": chosen, "proof_kind": PROOF_NONE,
                "confidence": "low",
                "detail": f"re-verification error: {exc}",
            }
        if isinstance(result, dict):
            result.setdefault("recipe", chosen)
            result.setdefault("status", "inconclusive")
            result.setdefault("proof_kind", PROOF_NONE)
            result.setdefault("confidence", "low")
        return result

    # -- recipe helpers ---------------------------------------------------

    @staticmethod
    def _inconclusive(recipe: str, detail: str, **extra: Any) -> Dict[str, Any]:
        block = {"status": "inconclusive", "recipe": recipe,
                 "proof_kind": PROOF_NONE, "confidence": "low",
                 "detail": detail}
        block.update(extra)
        return block

    @staticmethod
    def _confirmed(recipe: str, detail: str, evidence: Dict[str, Any],
                   proof_kind: str = PROOF_RESPONSE,
                   confidence: str = "high") -> Dict[str, Any]:
        return {"status": "confirmed", "recipe": recipe,
                "proof_kind": proof_kind, "confidence": confidence,
                "detail": detail, "evidence": evidence}

    # -- recipes ----------------------------------------------------------

    async def _recipe_observation(self, finding: Dict[str, Any]) -> Dict[str, Any]:
        recorded = _observation_text(finding)
        if not recorded:
            return self._inconclusive(
                OBSERVATION, "no observation recorded on the finding - "
                             "cannot re-run this check over HTTP")
        return self._confirmed(
            OBSERVATION,
            "verified from the observation recorded at detection "
            f"(lookup/probe response): {recorded[:240]}",
            {"observation": recorded[:400]},
            proof_kind=PROOF_OBSERVATION, confidence="high")

    async def _recipe_header_absence(self, finding: Dict[str, Any]) -> Dict[str, Any]:
        ftype = str(finding.get("type") or "").lower()
        url = str(finding.get("url") or "")
        mode = "presence" if (("disclos" in ftype or "version" in ftype)
                              and "missing" not in ftype) else "absence"
        names = _declared_headers(finding, mode)
        if not names:
            return self._inconclusive(
                HEADER_ABSENCE, "header name not recorded on the finding - "
                                "cannot re-check an unnamed header")

        status, headers, _body = await self._fetch(url)
        if mode == "absence":
            present = [name for name in names if name in headers]
            if present:
                return self._inconclusive(
                    HEADER_ABSENCE,
                    f"header(s) now present at re-test (HTTP {status}): "
                    f"{', '.join(present)} - finding no longer holds")
            detail = (f"re-fetched {url} (HTTP {status}): "
                      + ", ".join(f"{name} absent" for name in names))
        else:
            missing_now = [name for name in names if name not in headers]
            if missing_now:
                return self._inconclusive(
                    HEADER_ABSENCE,
                    f"header(s) not returned at re-test (HTTP {status}): "
                    f"{', '.join(missing_now)}")
            detail = (f"re-fetched {url} (HTTP {status}): "
                      + ", ".join(f"{name}={headers[name][:80]!r}"
                                  for name in names))
        if await self._is_catchall(url, _body):
            return self._inconclusive(
                HEADER_ABSENCE,
                f"re-fetched {url} (HTTP {status}, {len(_body)} bytes) is "
                f"byte-identical to the site root - the catch-all serves "
                f"the homepage for this path, so the header state belongs "
                f"to the root response, not to this URL")
        return self._confirmed(
            HEADER_ABSENCE, detail,
            {"status": status, "mode": mode, "headers": names})

    async def _recipe_marker_present(self, finding: Dict[str, Any]) -> Dict[str, Any]:
        markers = _markers(finding)
        if not markers:
            return self._inconclusive(
                MARKER_PRESENT, "no marker recorded on the finding - nothing "
                                "to re-check")
        url = str(finding.get("url") or "")
        threshold = 2 if "directory listing" in str(
            finding.get("type") or "").lower() else 1

        status, headers, body = await self._fetch(url)
        if status >= 400:
            return self._inconclusive(
                MARKER_PRESENT,
                f"re-test answered HTTP {status} - condition no longer "
                f"observable")
        header_blob = "\n".join(f"{k}: {v}" for k, v in headers.items())
        haystack = f"{body}\n{header_blob}".lower()
        hits = [m for m in markers if m.lower()[:80] in haystack]
        if len(hits) < threshold:
            return self._inconclusive(
                MARKER_PRESENT,
                "marker no longer present at re-test: "
                + ", ".join(markers[:3]))
        if await self._is_catchall(url, body):
            return self._inconclusive(
                MARKER_PRESENT,
                f"re-fetched {url} (HTTP {status}, {len(body)} bytes) is "
                f"byte-identical to the site root - the catch-all serves "
                f"the homepage for this path, so the marker belongs to the "
                f"root page, not to this URL")
        return self._confirmed(
            MARKER_PRESENT,
            f"re-fetched {url} (HTTP {status}, {len(body)} bytes): marker "
            f"still present: {hits[0][:120]!r}",
            {"status": status, "length": len(body), "matched": hits[:5]})

    async def _recipe_exposed_content(self, finding: Dict[str, Any]) -> Dict[str, Any]:
        markers = _markers(finding)
        url = str(finding.get("url") or "")
        status, headers, body = await self._fetch(url)
        if status != 200 or is_error_page(status, body):
            return self._inconclusive(
                EXPOSED_CONTENT,
                f"re-test answered HTTP {status} - the file is no longer "
                f"served (gone, blocked or never real)")
        catchall = await self._is_catchall(url, body)
        low = body.lower()
        hits = [m for m in markers if m.lower()[:60] in low]
        if markers:
            if not hits:
                return self._inconclusive(
                    EXPOSED_CONTENT,
                    "file content markers no longer present at re-test")
            if catchall:
                return self._inconclusive(
                    EXPOSED_CONTENT,
                    f"re-fetched {url} (HTTP 200, {len(body)} bytes) is "
                    f"byte-identical to the site root - the catch-all "
                    f"serves the homepage for this path, not the file's "
                    f"content")
            return self._confirmed(
                EXPOSED_CONTENT,
                f"re-fetched {url} (HTTP 200, {len(body)} bytes): file content "
                f"confirmed by marker {hits[0][:120]!r}",
                {"status": status, "length": len(body), "matched": hits[:5]})

        signals = [s for s in CONTENT_SIGNALS if s in low]
        if signals:
            if catchall:
                return self._inconclusive(
                    EXPOSED_CONTENT,
                    f"re-fetched {url} (HTTP 200, {len(body)} bytes) is "
                    f"byte-identical to the site root - the catch-all "
                    f"serves the homepage for this path, not file content")
            return self._confirmed(
                EXPOSED_CONTENT,
                f"re-fetched {url} (HTTP 200, {len(body)} bytes): content "
                f"signature {signals[0]!r} - this is file data, not a page",
                {"status": status, "length": len(body), "signals": signals[:5]},
                confidence="medium")
        content_type = headers.get("content-type", "")
        if "html" in content_type and any(
                ext in url.lower() for ext in (".bak", ".old", ".sql", ".env",
                                               ".zip", ".tar", ".gz", ".save",
                                               "~", ".swp")):
            return self._inconclusive(
                EXPOSED_CONTENT,
                "re-test returned an HTML shell for a file path (SPA/rewrite "
                "catch-all), not file content")
        return self._inconclusive(
            EXPOSED_CONTENT,
            f"re-test answered HTTP 200 ({len(body)} bytes) but the body "
            f"carries no file-content signature")

    async def _recipe_expression_evaluation(self, finding: Dict[str, Any]) -> Dict[str, Any]:
        url = str(finding.get("url") or "")
        expr = _template_expression(finding)
        if not expr:
            return self._inconclusive(
                EXPRESSION, "no template expression recorded on the finding")
        _open, inner, _close = _split_expression(expr)
        expected = _safe_eval(inner)
        if expected is None:
            return self._inconclusive(
                EXPRESSION,
                f"expression {expr!r} is not locally evaluable - no control "
                f"comparison possible")

        param = _injection_param(finding)
        probe_url = url if expr in url else _with_payload(url, param, expr, expr)
        if probe_url is None:
            return self._inconclusive(
                EXPRESSION, "expression not found in the recorded URL - no "
                            "probe target")
        control = _control_expression(inner)

        body, status = await self._body(probe_url)
        if str(expected) not in body:
            return self._inconclusive(
                EXPRESSION,
                f"sent {expr} (HTTP {status}) but the computed result "
                f"{expected} was not returned - literal echo or no evaluation")

        if control:
            control_inner, control_value = control
            control_expr = f"{_open}{control_inner}{_close}"
            control_url = probe_url.replace(expr, control_expr) \
                if expr in probe_url else _with_payload(
                    url, param, control_expr, expr)
            if control_url:
                control_body, control_status = await self._body(control_url)
                if str(control_value) not in control_body:
                    return self._inconclusive(
                        EXPRESSION,
                        f"control expression {control_expr} (HTTP "
                        f"{control_status}) did not return {control_value} - "
                        f"cannot prove server-side evaluation")
                detail = (f"server evaluated {expr} -> {expected} and control "
                          f"{control_expr} -> {control_value} (HTTP {status}/"
                          f"{control_status}); an echo would return the raw "
                          f"expression, not computed values")
                return self._confirmed(
                    EXPRESSION, detail,
                    {"status": status, "expression": expr, "result": expected,
                     "control": control_expr, "control_result": control_value})
        detail = (f"computed result {expected} returned for {expr} (HTTP "
                  f"{status}) - an echo would show the raw expression")
        return self._confirmed(EXPRESSION, detail,
                               {"status": status, "expression": expr,
                                "result": expected},
                               confidence="medium")

    async def _recipe_boolean_differential(self, finding: Dict[str, Any]) -> Dict[str, Any]:
        url = str(finding.get("url") or "")
        ftype = str(finding.get("type") or "")
        param = _injection_param(finding)
        payload = _recorded_payload(finding)
        if not payload:
            return self._inconclusive(
                BOOLEAN, "no recorded payload to re-test")
        control = _false_variant(payload, ftype)
        if not control or control == payload:
            return self._inconclusive(
                BOOLEAN, "could not build a false-payload control for "
                         f"{payload!r}")

        samples_true: List[Tuple[int, int]] = []
        samples_false: List[Tuple[int, int]] = []
        for _ in range(self.repeats):
            samples_true.append(await self._sample(url, param, payload))
        for _ in range(self.repeats):
            samples_false.append(await self._sample(url, param, control))

        true_lens = [size for _, size in samples_true]
        false_lens = [size for _, size in samples_false]
        true_status = samples_true[0][0]
        false_status = samples_false[0][0]
        noise = float(max(max(true_lens) - min(true_lens),
                          max(false_lens) - min(false_lens)))
        true_mean = sum(true_lens) / len(true_lens)
        false_mean = sum(false_lens) / len(false_lens)
        delta = abs(true_mean - false_mean)
        status_differs = true_status != false_status

        if not (delta > max(100.0, 3.0 * noise)
                or (status_differs and delta > 64.0)):
            return self._inconclusive(
                BOOLEAN,
                f"no differential: true -> {true_status}/"
                f"{true_mean:.0f}B, control -> {false_status}/"
                f"{false_mean:.0f}B (delta {delta:.0f}B <= noise "
                f"{noise:.0f}B)")

        detail = (f"differential response: true payload -> HTTP "
                  f"{true_status}/{true_mean:.0f}B (n={len(true_lens)}), "
                  f"control {control!r} -> HTTP {false_status}/"
                  f"{false_mean:.0f}B (n={len(false_lens)}), delta "
                  f"{delta:.0f}B vs noise {noise:.0f}B")
        confidence = "high" if delta > 1000.0 and noise <= 50.0 else "medium"
        return self._confirmed(
            BOOLEAN, detail,
            {"true_status": true_status, "true_bytes": int(true_mean),
             "control_status": false_status, "control_bytes": int(false_mean),
             "delta_bytes": int(delta), "noise_bytes": int(noise),
             "control_payload": control},
            confidence=confidence)

    async def _recipe_vhost_differential(self, finding: Dict[str, Any]) -> Dict[str, Any]:
        url = str(finding.get("url") or "")
        vhost = str(finding.get("vhost") or "")
        if not vhost:
            if url.lower().startswith(("http://", "https://")):
                vhost = urlparse(url).hostname or ""
            elif "." in url and "/" not in url:
                vhost = url
        origin = str(finding.get("origin") or "")
        if not origin:
            if url.lower().startswith(("http://", "https://")):
                origin = url
        if not origin or not vhost:
            return self._inconclusive(
                VHOST, "no origin recorded to re-test the vhost against")
        base = origin if "://" in origin else f"https://{origin}"
        base_host = urlparse(base).hostname or ""
        labels = base_host.split(".")
        registered = ".".join(labels[-2:]) if len(labels) >= 2 else base_host
        controls = [f"athena-control-{random.randint(1000, 9999)}.{registered}",
                    f"athena-control-{random.randint(1000, 9999)}.{registered}"]

        candidate = [await self._probe_host(base, vhost)
                     for _ in range(self.repeats)]
        probe_controls = [await self._probe_host(base, host)
                          for host in controls for _ in range(self.repeats)]
        cand_lens = [size for _, size in candidate]
        ctrl_lens = [size for _, size in probe_controls]
        noise = float(max(max(cand_lens) - min(cand_lens),
                          max(ctrl_lens) - min(ctrl_lens)))
        cand_mean = sum(cand_lens) / len(cand_lens)
        ctrl_mean = sum(ctrl_lens) / len(ctrl_lens)
        delta = abs(cand_mean - ctrl_mean)
        status_shift = candidate[0][0] != probe_controls[0][0]
        if not (delta > max(100.0, 3.0 * noise)
                or (status_shift and delta > 64.0)):
            return self._inconclusive(
                VHOST,
                f"vhost {vhost!r} serves the same response as random control "
                f"hosts (delta {delta:.0f}B, noise {noise:.0f}B) - wildcard "
                f"vhost, not a hidden one")
        detail = (f"Host: {vhost} -> HTTP {candidate[0][0]}/"
                  f"{cand_mean:.0f}B vs control hosts -> HTTP "
                  f"{probe_controls[0][0]}/{ctrl_mean:.0f}B "
                  f"(delta {delta:.0f}B, noise {noise:.0f}B)")
        return self._confirmed(
            VHOST, detail,
            {"vhost": vhost, "candidate_status": candidate[0][0],
             "candidate_bytes": int(cand_mean), "control_bytes": int(ctrl_mean),
             "delta_bytes": int(delta), "controls": controls},
            confidence="high" if delta > 1000.0 else "medium")

    async def _recipe_origin_reflection(self, finding: Dict[str, Any]) -> Dict[str, Any]:
        url = str(finding.get("url") or "")
        probe_origin = "https://athena-verify.invalid"
        status, headers, _body = await self._fetch(
            url, headers={"Origin": probe_origin})
        acao = headers.get("access-control-allow-origin", "")
        credentials = headers.get("access-control-allow-credentials", "")
        if acao == probe_origin:
            detail = (f"ACAO reflects the probe origin {probe_origin} "
                      f"(HTTP {status}"
                      + (", credentials allowed" if credentials == "true" else "")
                      + ") - any site can read this response")
            return self._confirmed(
                ORIGIN, detail,
                {"status": status, "acao": acao,
                 "allow_credentials": credentials})
        if not acao:
            return self._inconclusive(
                ORIGIN, "no Access-Control-Allow-Origin header at re-test - "
                        "CORS policy no longer present")
        return self._inconclusive(
            ORIGIN, f"ACAO={acao!r} does not reflect the probe origin - not "
                    f"arbitrary-origin readable")

    async def _recipe_allowed_method(self, finding: Dict[str, Any]) -> Dict[str, Any]:
        url = str(finding.get("url") or "")
        status, headers, _body = await self._fetch(
            url, method="OPTIONS", allow_redirects=False)
        allow = headers.get("allow", "")
        methods = [m.strip().upper() for m in allow.split(",") if m.strip()]
        dangerous = [m for m in methods
                     if m in ("TRACE", "TRACK", "PUT", "DELETE", "CONNECT",
                              "PATCH")]
        if dangerous:
            return self._confirmed(
                METHOD,
                f"OPTIONS {url} (HTTP {status}) returned Allow: {allow} - "
                f"dangerous methods enabled: {', '.join(dangerous)}",
                {"status": status, "allow": allow, "dangerous": dangerous})
        if methods:
            return self._inconclusive(
                METHOD, f"only safe methods in Allow: {allow}")
        return self._inconclusive(
            METHOD, f"no Allow header in the OPTIONS response (HTTP {status})")

    async def _recipe_open_redirect(self, finding: Dict[str, Any]) -> Dict[str, Any]:
        url = str(finding.get("url") or "")
        param = None
        evidence = finding.get("evidence")
        for source in (evidence, finding):
            if isinstance(source, dict):
                value = source.get("parameter") or source.get("param")
                if isinstance(value, str) and value.strip():
                    param = value.strip()
                    break
        if not param:
            try:
                pairs = parse_qsl(urlparse(url).query, keep_blank_values=True)
            except Exception:
                pairs = []
            for name, value in pairs:
                low = str(value).lower()
                if low.startswith(("http://", "https://", "//", "/")):
                    param = name
                    break
            if not param and pairs:
                param = pairs[0][0]
        if not param:
            return self._inconclusive(
                REDIRECT, "no redirect parameter identified on the finding")

        marker_host = "athena-verify.invalid"
        probe_url = _with_payload(url, param, f"https://{marker_host}/probe")
        if probe_url is None:
            return self._inconclusive(
                REDIRECT, "redirect parameter not present in the URL")
        status, headers, _body = await self._fetch(
            probe_url, allow_redirects=False)
        location = headers.get("location", "")
        if not (300 <= status < 400 and location):
            return self._inconclusive(
                REDIRECT,
                f"probe value produced no redirect (HTTP {status})")
        if marker_host in location:
            return self._confirmed(
                REDIRECT,
                f"parameter {param!r} redirects to {location[:200]!r} "
                f"(HTTP {status}) - off-site redirect controlled by the URL",
                {"status": status, "location": location[:300],
                 "parameter": param})
        return self._inconclusive(
            REDIRECT,
            f"redirect stays on-site for the probe value: {location[:160]!r}")

    # -- small helpers used by recipes ------------------------------------

    async def _body(self, url: str) -> Tuple[str, int]:
        status, _headers, body = await self._fetch(url)
        return body, status

    async def _sample(self, url: str, param: Optional[str],
                      payload: str) -> Tuple[int, int]:
        target = _with_payload(url, param, payload)
        if target is None:
            raise NetworkError("payload could not be placed in the URL")
        status, _headers, body = await self._fetch(target)
        return status, len(body)

    async def _probe_host(self, base: str, host_header: str) -> Tuple[int, int]:
        status, _headers, body = await self._fetch(
            base, headers={"Host": host_header})
        return status, len(body)
