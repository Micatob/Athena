import asyncio
import json
import logging
import re
import sqlite3
import os
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timedelta
from typing import Dict, List, Optional, Any, Tuple
from dataclasses import dataclass, field

# --------------------------------------------------------------------------
# Process-wide NVD rate gate (bug 3).
#
# The async client (CVEMapper._nvd_get) and the synchronous report-generation
# client (reporting._query_nvd_api_sync) used to keep two independent
# timestamps, so a scan could draw up to *double* one IP's request budget and
# earn 403s / IP throttling.  A single module-level timestamp makes every NVD
# caller in the process share one budget and one API key.
# --------------------------------------------------------------------------
_NVD_LAST = 0.0
_NVD_USER_AGENT = 'Athena-Security-Suite/3.0'


def nvd_api_key() -> str:
    """NVD API key from the environment ('' when unauthenticated)."""
    return os.environ.get('NVD_API_KEY', '').strip()


def nvd_gap() -> float:
    """Seconds required between NVD requests: 5 req/30s anonymously
    (6.2s), 50 req/30s with ``NVD_API_KEY`` (0.6s)."""
    return 0.6 if nvd_api_key() else 6.2


def nvd_wait_seconds() -> float:
    """How long to block before the next request stays inside the budget."""
    return max(0.0, _NVD_LAST + nvd_gap() - time.time())


def nvd_stamp() -> None:
    """Record that a request was just issued (success or failure)."""
    global _NVD_LAST
    _NVD_LAST = time.time()


def nvd_fetch_sync(params: Dict[str, Any],
                   timeout: int = 20) -> Optional[Dict[str, Any]]:
    """One rate-limited, API-key-aware, connection-closing NVD request.

    Synchronous counterpart to :meth:`CVEMapper._nvd_get` that shares the
    same process-wide gate and API key, so report generation can never
    exceed one IP's rate budget (bug 3).  Never raises.
    """
    if nvd_api_key():
        params = {**params, 'apiKey': nvd_api_key()}
    url = ('https://services.nvd.nist.gov/rest/json/cves/2.0?'
           + urllib.parse.urlencode(params))
    wait = nvd_wait_seconds()
    if wait > 0:
        time.sleep(wait)
    for attempt in (1, 2):
        try:
            req = urllib.request.Request(
                url, headers={'User-Agent': _NVD_USER_AGENT})
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                code, body = resp.getcode(), resp.read()
            nvd_stamp()
            if code == 200:
                return json.loads(body.decode('utf-8'))
            return None
        except Exception as e:                      # noqa: BLE001
            nvd_stamp()
            logging.getLogger(__name__).debug(
                'NVD request failed (attempt %d): %s', attempt, e)
            if attempt == 1:
                time.sleep(3.0)                     # transient 503/timeout
    return None


@dataclass
class CVEResult:
    cve_id: str
    description: str
    cvss_score: Optional[float] = None
    cvss_vector: Optional[str] = None
    exploit_available: bool = False
    exploit_source: Optional[str] = None
    remediation: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        data: Dict[str, Any] = {
            "cve_id": self.cve_id,
            "description": self.description,
            "cvss_score": self.cvss_score,
            "cvss_vector": self.cvss_vector,
            "exploit_available": self.exploit_available,
            "exploit_source": self.exploit_source,
            "remediation": self.remediation,
        }
        # KEV annotation and other enrichment attach dynamic attributes;
        # round-trip them so a resumed run loses nothing.
        for key in ("kev", "kev_due_date", "kev_name"):
            if hasattr(self, key):
                data[key] = getattr(self, key)
        return data

    @classmethod
    def from_dict(cls, data: Any) -> "CVEResult":
        data = data if isinstance(data, dict) else {}
        obj = cls(
            cve_id=str(data.get("cve_id", "") or ""),
            description=str(data.get("description", "") or ""),
            cvss_score=data.get("cvss_score"),
            cvss_vector=data.get("cvss_vector"),
            exploit_available=bool(data.get("exploit_available", False)),
            exploit_source=data.get("exploit_source"),
            remediation=data.get("remediation"),
        )
        for key in ("kev", "kev_due_date", "kev_name"):
            if key in data:
                try:
                    setattr(obj, key, data[key])
                except Exception:
                    pass
        return obj


@dataclass
class VersionCVEResult:
    technology: str
    version: str
    confidence: int
    cves: List[CVEResult] = field(default_factory=list)
    max_cvss: Optional[float] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "technology": self.technology,
            "version": self.version,
            "confidence": self.confidence,
            "cves": [c.to_dict() if hasattr(c, "to_dict") else {}
                     for c in (self.cves or [])],
            "max_cvss": self.max_cvss,
        }

    @classmethod
    def from_dict(cls, data: Any) -> "VersionCVEResult":
        data = data if isinstance(data, dict) else {}
        return cls(
            technology=str(data.get("technology", "") or ""),
            version=str(data.get("version", "") or ""),
            confidence=int(data.get("confidence", 0) or 0),
            cves=[CVEResult.from_dict(c) for c in (data.get("cves") or [])
                  if isinstance(c, dict)],
            max_cvss=data.get("max_cvss"),
        )


def cve_results_to_json(results: Any) -> List[Dict[str, Any]]:
    """Serialize CVE mapping results for checkpoints (objects or dicts)."""
    out: List[Dict[str, Any]] = []
    for item in results or []:
        if hasattr(item, "to_dict"):
            try:
                out.append(item.to_dict())
                continue
            except Exception:
                pass
        if isinstance(item, dict):
            out.append(dict(item))
    return out


def cve_results_from_json(data: Any) -> List[VersionCVEResult]:
    """Restore CVE mapping results saved by :func:`cve_results_to_json`."""
    return [VersionCVEResult.from_dict(item) for item in (data or [])
            if isinstance(item, dict)]


CURATED_DB: Dict[str, Dict[str, List[Tuple[str, str, float, bool]]]] = {
    'apache': {
        '2.4.49': [('CVE-2021-41773', 'Path Traversal & RCE in Apache 2.4.49', 7.5, True)],
        '2.4.50': [('CVE-2021-42013', 'RCE bypass for CVE-2021-41773', 9.8, True)],
        '2.4.48': [('CVE-2021-44790', 'mod_lua RCE in Apache <= 2.4.48', 9.8, True)],
        '2.4.46': [('CVE-2021-40438', 'SSRF in mod_proxy (affects 2.4.30-2.4.46)', 7.5, False)],
        '2.4.43': [('CVE-2021-33193', 'HTTP/2 request splitting', 7.5, False)],
        '2.4.39': [('CVE-2019-10081', 'HTTP/2 push request memory corruption', 5.0, False)],
        '2.4.38': [('CVE-2019-0211', 'Privilege escalation via shared memory', 9.8, True)],
        '2.4.37': [('CVE-2019-0215', 'mod_ssl access control bypass', 9.1, False)],
        '2.4.35': [('CVE-2018-11763', 'mod_http2 denial of service', 7.5, False)],
        '2.4.34': [('CVE-2018-8011', 'mod_md denial of service', 5.0, False)],
        '2.4.33': [('CVE-2018-1303', 'mod_cache_sm problem', 5.0, False)],
        '2.2.32': [('CVE-2017-15710', 'mod_auth_digest out-of-bounds write', 7.5, False)],
    },
    'nginx': {
        '1.22.0': [('CVE-2022-41741', 'Memory disclosure in ngx_http_mp4_module', 7.5, False)],
        '1.21.0': [('CVE-2021-3618', 'ALPACA TLS triple handshake attack', 5.9, False)],
        '1.20.0': [('CVE-2021-23017', 'DNS Spoofing via resolver', 7.5, False)],
        '1.16.1': [('CVE-2019-20372', 'Directory traversal in error_page', 7.5, False)],
        '1.14.0': [('CVE-2018-16845', 'Memory disclosure in MP4 module', 7.5, False)],
        '1.13.0': [('CVE-2017-7529', 'Integer overflow in range filter', 7.5, True)],
        '1.4.0': [('CVE-2013-2028', 'Stack buffer overflow in chunked encoding', 7.5, True)],
    },
    'php': {
        '8.1.0': [('CVE-2021-21703', 'Local privilege escalation in PHP-FPM', 7.8, True)],
        '8.0.0': [('CVE-2021-21703', 'Local privilege escalation in PHP-FPM', 7.8, True)],
        '7.4.30': [('CVE-2022-31631', 'SQL injection via PDO', 9.8, True)],
        '7.4.0': [('CVE-2019-11048', 'HTTP header injection via LDAP', 7.5, False)],
        '7.3.0': [('CVE-2018-17082', 'URL heap corruption in EXIF parser', 7.5, False)],
        '7.1.0': [('CVE-2017-16642', 'Invalid pointer in FILTER_VALIDATE_EMAIL', 5.0, False)],
        '5.6.30': [('CVE-2016-10397', 'Memory corruption in WDDX decoder', 7.5, True)],
        '5.6.0': [('CVE-2018-19518', 'IMAP extension RCE', 9.8, True)],
        '5.4.0': [('CVE-2013-1643', 'SOAP client XXE injection', 7.5, True)],
    },
    'wordpress': {
        '6.3.0': [('CVE-2023-39999', 'Open redirect via wp_validate_redirect', 6.1, False)],
        '6.1.0': [('CVE-2022-3590', 'Stored XSS via Custom CSS', 6.1, True)],
        '5.9.0': [('CVE-2022-21661', 'SQL injection via WP_Term_Query', 9.8, True)],
        '5.8.0': [('CVE-2021-39200', 'Information disclosure via REST API', 4.3, False)],
        '5.7.0': [('CVE-2021-29504', 'Stored XSS via post meta', 6.1, True)],
        '5.0.0': [('CVE-2018-20148', 'PHP object injection via PHAR deserialization', 9.8, True)],
        '4.7.0': [('CVE-2016-10033', 'RCE via PHPMailer', 9.8, True)],
    },
    'drupal': {
        '9.0.0': [('CVE-2020-13671', 'XSS via RSS feed aggregation', 6.1, True)],
        '8.6.0': [('CVE-2019-6339', 'RCE via Phar deserialization', 9.8, True)],
        '7.58': [('CVE-2018-7600', 'Drupalgeddon RCE (SA-CORE-2018-002)', 9.8, True)],
        '7.0.0': [('CVE-2018-7602', 'Drupalgeddon2 RCE', 9.8, True)],
    },
    'joomla': {
        '4.2.0': [('CVE-2023-23752', 'Unauthenticated REST API info disclosure', 7.5, True)],
        '3.7.0': [('CVE-2017-8917', 'SQL injection in Joomla 3.7.0', 9.8, True)],
        '3.4.0': [('CVE-2015-8562', 'RCE via sessions', 9.8, True)],
    },
    'laravel': {
        '9.0.0': [('CVE-2022-31279', 'SQL injection via DB::raw()', 9.8, True)],
        '8.0.0': [('CVE-2021-3129', 'Ignition RCE (debug mode)', 9.8, True)],
    },
    'tomcat': {
        '9.0.0': [('CVE-2018-8037', 'Open redirection via /..;param', 5.0, False)],
        '8.5.0': [('CVE-2020-1938', 'Ghostcat: AJP file read/RCE', 9.8, True)],
        '7.0.0': [('CVE-2017-12617', 'RCE via PUT method', 9.8, True)],
    },
    'iis': {
        '7.5': [('CVE-2015-1635', 'MS15-034: HTTP.sys RCE via Range header', 9.8, True)],
        '6.0': [('CVE-2010-2730', 'Buffer overflow in FastCGI', 7.5, True)],
    },
    'openssh': {
        '9.3': [('CVE-2023-38408', 'RCE via forwarding of PKCS#11 tokens', 9.8, True)],
        '8.9': [('CVE-2023-28531', 'Privilege escalation via ssh-agent', 7.8, True)],
        '8.0': [('CVE-2019-6111', 'Information disclosure via SCP', 5.3, False)],
        '7.7': [('CVE-2018-20685', 'Username enumeration via scp', 5.3, False)],
        '7.2': [('CVE-2016-6210', 'Username enumeration via SSHD', 5.3, False)],
        '7.0': [('CVE-2015-6564', 'Privilege escalation via sshd PAM', 7.8, True)],
    },
    'mysql': {
        '8.0.0': [('CVE-2018-2767', 'DoS via optimizer', 5.0, False)],
        '5.7.0': [('CVE-2017-3313', 'RCE via yaSSL', 9.8, True)],
        '5.6.0': [('CVE-2016-6662', 'RCE via crafted my.cnf', 9.8, True)],
    },
    'postgresql': {
        '15.0': [('CVE-2023-2454', 'Mitigation bypass in pgcrypto', 5.0, False)],
        '14.0': [('CVE-2022-21724', 'DoS via btree', 5.0, False)],
        '13.0': [('CVE-2020-25694', 'Account misidentification via SSCM', 5.3, False)],
        '12.0': [('CVE-2020-1720', 'ALTER .. DEPENDS ON EXTENSION misuse', 7.5, False)],
        '11.0': [('CVE-2018-16850', 'SQL injection via CREATE TRIGGER', 9.8, True)],
    },
    'openssl': {
        '1.1.1': [('CVE-2023-3446', 'DoS via DH key generation', 5.0, False)],
        '1.0.2': [('CVE-2016-2107', 'Padding oracle in AES-CBC (Lucky13)', 5.9, True)],
        '1.0.1': [('CVE-2014-0160', 'Heartbleed: memory disclosure via heartbeat', 7.5, True)],
    },
    'python': {
        '3.11.0': [('CVE-2023-24329', 'URL parser bypass for blocklist', 5.3, False)],
        '3.10.0': [('CVE-2021-3737', 'Infinite loop in HTTP client', 7.5, False)],
        '3.9.0': [('CVE-2021-29921', 'IPv4 address spoofing via ipaddress module', 5.3, False)],
        '3.8.0': [('CVE-2019-9740', 'CRLF injection via urllib', 7.5, True)],
        '3.7.0': [('CVE-2018-1000802', 'Directory traversal in urllib', 7.5, True)],
        '2.7.0': [('CVE-2019-9948', 'File disclosure via urllib CRLF injection', 7.5, True)],
    },
    'node.js': {
        '18.0.0': [('CVE-2022-35256', 'DoS via HTTP request smuggling', 7.5, False)],
        '16.0.0': [('CVE-2021-22931', 'Improper proxy handling', 5.3, False)],
        '14.0.0': [('CVE-2020-8252', 'RCE via buffer overflow in realpath', 7.5, True)],
        '12.0.0': [('CVE-2019-15604', 'DoS via HTTP/2 memory exhaustion', 7.5, False)],
    },
    'redis': {
        '6.2.0': [('CVE-2022-35951', 'Lua sandbox escape', 9.8, True)],
        '6.0.0': [('CVE-2020-14147', 'Integer overflow in Lua scripts', 5.0, False)],
        '5.0.0': [('CVE-2019-10193', 'LUA sandbox bypass via Redis', 9.8, True)],
        '3.2.0': [('CVE-2016-8339', 'Buffer overflow in cluster process', 7.5, True)],
    },
    'mongodb': {
        '5.0.0': [('CVE-2021-32039', 'DoS via crafted queries', 5.0, False)],
        '4.4.0': [('CVE-2020-7921', 'DoS via crafted LDAP query', 5.0, False)],
    },
    'docker': {
        '20.10.0': [('CVE-2021-41091', 'Moby information disclosure', 7.5, True)],
        '19.03.0': [('CVE-2020-13401', 'IPv6 address spoofing via networks', 5.3, False)],
        '18.09.0': [('CVE-2019-13139', 'Command injection via docker build', 9.8, True)],
        '17.12.0': [('CVE-2018-15664', 'Symlink swap attack during container build', 7.5, True)],
    },
    'kubernetes': {
        '1.27.0': [('CVE-2023-2431', 'Privilege escalation via subpath', 8.8, True)],
        '1.24.0': [('CVE-2022-3172', 'Privilege escalation via Aggregated API', 8.8, True)],
        '1.22.0': [('CVE-2021-25741', 'Symlink traversal via subpath', 8.8, True)],
        '1.20.0': [('CVE-2020-8554', 'MITM via ExternalName services', 7.5, True)],
    },
    'gitlab': {
        '14.0.0': [('CVE-2021-22205', 'Unauthenticated RCE via ExifTool', 9.9, True)],
    },
    'jenkins': {
        '2.300': [('CVE-2022-45387', 'RCE via crafted config file', 9.9, True)],
        '2.200': [('CVE-2021-21690', 'RCE via Agent-to-Controller', 9.0, True)],
        '2.100': [('CVE-2020-2099', 'XSS via build log output', 6.1, True)],
        '2.0': [('CVE-2018-1000861', 'RCE via crafted URL', 9.8, True)],
    },
    'grafana': {
        '8.0.0': [('CVE-2021-28146', 'SSRF via data source proxy', 7.5, False)],
        '7.0.0': [('CVE-2020-13379', 'SSRF via avatar URL processing', 7.5, True)],
    },
}

SEVERITY_THRESHOLDS = {
    'CRITICAL': 9.0,
    'HIGH': 7.0,
    'MEDIUM': 4.0,
    'LOW': 0.0,
}

#: NVD CPE ``virtualMatchString`` mapping (vendor, product).  A CPE match is
#: authoritative for "this version is affected"; keyword search only proves
#: the version is *mentioned* (often in "fixed in" text), so CPE wins.
CPE_MAP: Dict[str, Tuple[str, str]] = {
    'php': ('php', 'php'),
    'exim': ('exim', 'exim'),
    'dovecot': ('dovecot', 'dovecot'),
    'apache': ('apache', 'http_server'),
    'nginx': ('nginx', 'nginx'),
    'openssh': ('openbsd', 'openssh'),
    'mysql': ('mysql', 'mysql'),
    'postgresql': ('postgresql', 'postgresql'),
    'openssl': ('openssl', 'openssl'),
    'tomcat': ('apache', 'tomcat'),
    'iis': ('microsoft', 'iis'),
    'redis': ('redislabs', 'redis'),
    'wordpress': ('wordpress', 'wordpress'),
    'drupal': ('drupal', 'drupal'),
    'joomla': ('joomla', 'joomla'),
    'python': ('python', 'python'),
    'node.js': ('nodejs', 'node'),
    'nodejs': ('nodejs', 'node'),
    'gitlab': ('gitlab', 'gitlab'),
    'jenkins': ('jenkins', 'jenkins'),
    'grafana': ('grafana', 'grafana'),
    'mongodb': ('mongodb', 'mongodb'),
    'docker': ('docker', 'docker'),
    'kubernetes': ('kubernetes', 'kubernetes'),
}

_NAME_VERSION_RE = re.compile(r'^(.*?)[\s/:]+(v?\d+(?:\.\d+)*(?:[a-z]\d+)?)$',
                              re.IGNORECASE)


def split_name_version(name: str, version: str = '') -> Tuple[str, str]:
    """Return ``(product, version)`` from a technology entry.

    Tech lists often carry the version inline ('PHP 8.0.30') with no
    separate ``version`` key — that mismatch silently disabled every lookup
    before (0 CVEs reported even though NVD works).  Handles both shapes.

    When the caller *does* pass a ``version`` but the name also repeats it,
    the trailing copy is removed from the product ('PHP 8.0.30' + version
    '8.0.30' -> ('PHP', '8.0.30')); leaving it in made every ``CPE_MAP`` /
    ``CURATED_DB`` lookup miss because the key became 'php 8.0.30' (bug 2).
    Trailing qualifier tags such as '(suspected)' are dropped first so they
    can't block version extraction (bug 7).
    """
    version = (version or '').strip().lstrip('vV')
    name = (name or '').strip()
    # Strip trailing '(suspected)'-style tags before any parsing.
    base_name = re.sub(r'\s*\([^)]*\)\s*$', '', name).strip() or name

    if version:
        stripped = re.sub(
            r'[\s/:]+v?' + re.escape(version) + r'$', '', base_name,
            flags=re.IGNORECASE).strip()
        return (stripped or base_name), version

    m = _NAME_VERSION_RE.match(base_name)
    if m:
        base = re.sub(r'\(.*?\)$', '', m.group(1)).strip()   # drop '(suspected)'
        ver = m.group(2).lstrip('vV')
        if base and ver and not base.lower().startswith('v'):
            return base, ver
    return base_name, ''


class CVEMapper:
    def __init__(self, db_path: Optional[str] = None):
        self.logger = logging.getLogger(__name__)
        self._cache: Dict[str, List[CVEResult]] = {}
        self._cache_ttl: Dict[str, float] = {}
        self._cache_duration = 3600
        self.db_path = db_path
        # NOTE: the NVD rate-limit gate now lives at module scope
        # (_NVD_LAST / nvd_wait_seconds) so both NVD clients share one
        # per-IP budget instead of drifting apart (bug 3).

    def _get_cvss_severity(self, score: float) -> str:
        for severity, threshold in sorted(SEVERITY_THRESHOLDS.items(), key=lambda x: -x[1]):
            if score >= threshold:
                return severity
        return 'LOW'

    def _lookup_curated(self, name_lower: str, version: str) -> List[CVEResult]:
        results = []
        tech_db = CURATED_DB.get(name_lower, {})
        direct = tech_db.get(version)
        if direct:
            for cve_id, desc, score, has_exploit in direct:
                results.append(CVEResult(
                    cve_id=cve_id, description=desc, cvss_score=score,
                    exploit_available=has_exploit,
                    remediation=f'Update {name_lower} to latest version'
                ))
        parts = version.split('.')
        if len(parts) >= 2:
            major_minor = '.'.join(parts[:2])
            if major_minor != version:
                mm_result = tech_db.get(major_minor)
                if mm_result:
                    for cve_id, desc, score, has_exploit in mm_result:
                        results.append(CVEResult(
                            cve_id=cve_id, description=desc, cvss_score=score,
                            exploit_available=has_exploit,
                            remediation=f'Update {name_lower} to latest version'
                        ))
        return results

    async def _nvd_get(self, params: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        """One rate-limited, retried NVD API 2.0 request.  Never raises.

        Uses the *process-wide* gate (``nvd_wait_seconds`` / ``nvd_stamp``)
        so it shares one IP budget with the synchronous report client.
        """
        if nvd_api_key():
            params = {**params, 'apiKey': nvd_api_key()}
        url = ('https://services.nvd.nist.gov/rest/json/cves/2.0?'
               + urllib.parse.urlencode(params))
        wait = nvd_wait_seconds()
        if wait > 0:
            await asyncio.sleep(wait)
        for attempt in (1, 2):
            try:
                req = urllib.request.Request(
                    url, headers={'User-Agent': _NVD_USER_AGENT})
                loop = asyncio.get_event_loop()

                def _open() -> Tuple[int, bytes]:
                    # Context manager closes the socket: the response was
                    # previously left open, leaking one file descriptor per
                    # NVD request on long scans (bug 8).
                    with urllib.request.urlopen(req, timeout=20) as resp:
                        return resp.getcode(), resp.read()

                code, body = await loop.run_in_executor(None, _open)
                nvd_stamp()
                if code == 200:
                    return json.loads(body.decode('utf-8'))
                return None
            except Exception as e:
                nvd_stamp()
                self.logger.debug('NVD request failed (attempt %d): %s', attempt, e)
                if attempt == 1:
                    await asyncio.sleep(3.0)   # transient 503/timeout: one retry
        return None

    @staticmethod
    def _parse_nvd_items(data: Optional[Dict[str, Any]]) -> List[CVEResult]:
        """Public parser (unchanged contract): CVE results only."""
        return [res for res, _ in CVEMapper._parse_nvd_pairs(data)]

    @staticmethod
    def _parse_nvd_pairs(
            data: Optional[Dict[str, Any]],
    ) -> List[Tuple[CVEResult, Dict[str, Any]]]:
        """Like :meth:`_parse_nvd_items` but also returns each raw ``cve``
        object so callers can inspect ``configurations`` for version ranges."""
        results: List[Tuple[CVEResult, Dict[str, Any]]] = []
        if not isinstance(data, dict):
            return results
        for item in (data.get('vulnerabilities', []) or []):
            if not isinstance(item, dict):
                continue
            cve = item.get('cve') or {}
            if not isinstance(cve, dict):
                continue
            cve_id = cve.get('id', '') or ''
            if not cve_id:
                continue
            descriptions = cve.get('descriptions', []) or []
            if not isinstance(descriptions, list):
                descriptions = []
            desc = next((d.get('value', '') for d in descriptions
                         if isinstance(d, dict) and d.get('lang') == 'en'), '')
            score = None
            metrics = cve.get('metrics') or {}
            if not isinstance(metrics, dict):
                metrics = {}
            for key in ('cvssMetricV31', 'cvssMetricV30', 'cvssMetricV2'):
                entries = metrics.get(key)
                if entries and isinstance(entries, list) and entries:
                    first = entries[0] if isinstance(entries[0], dict) else {}
                    cvsd = first.get('cvssData') if isinstance(first.get('cvssData'), dict) else {}
                    score = cvsd.get('baseScore') if isinstance(cvsd, dict) else None
                    if score is not None:
                        break
            results.append((
                CVEResult(cve_id=cve_id, description=str(desc or '')[:300],
                          cvss_score=score),
                cve,
            ))
        return results

    # ------------------------------------------------------------------
    # Bug 5: authoritative version-range matching from NVD CPE data.
    #
    # NVD carries ``versionStartIncluding`` / ``versionStartExcluding`` /
    # ``versionEndIncluding`` / ``versionEndExcluding`` on each ``cpeMatch``.
    # Deciding affectedness from those ranges is authoritative — unlike
    # guessing from description text.  We only ever DROP a CVE on positive
    # range evidence of non-coverage, so absence of data keeps current
    # behaviour (no new false negatives).
    # ------------------------------------------------------------------

    @staticmethod
    def _version_tuple(v: str) -> Tuple[int, ...]:
        parts: List[int] = []
        for seg in re.split(r'[.\-+_]', v or ''):
            m = re.match(r'\d+', seg)
            parts.append(int(m.group()) if m else 0)
        return tuple(parts)

    @classmethod
    def _cmp_version(cls, a: str, b: str) -> int:
        """-1 / 0 / 1 comparing two version strings numerically."""
        ta, tb = cls._version_tuple(a), cls._version_tuple(b)
        n = max(len(ta), len(tb))
        ta = ta + (0,) * (n - len(ta))
        tb = tb + (0,) * (n - len(tb))
        return (ta > tb) - (ta < tb)

    @classmethod
    def _range_covers(cls, match: Dict[str, Any], version: str) -> Optional[bool]:
        """True/False when the entry carries range bounds that do/don't cover
        ``version``; None when it carries no range data at all."""
        if not isinstance(match, dict):
            return None
        si = match.get('versionStartIncluding')
        se = match.get('versionStartExcluding')
        ei = match.get('versionEndIncluding')
        ee = match.get('versionEndExcluding')
        if not any(v not in (None, '') for v in (si, se, ei, ee)):
            return None
        if si not in (None, '') and cls._cmp_version(version, si) < 0:
            return False
        if se not in (None, '') and cls._cmp_version(version, se) <= 0:
            return False
        if ei not in (None, '') and cls._cmp_version(version, ei) > 0:
            return False
        if ee not in (None, '') and cls._cmp_version(version, ee) >= 0:
            return False
        return True

    @staticmethod
    def _criteria_parts(criteria: Any) -> Optional[List[str]]:
        if not isinstance(criteria, str) or ':' not in criteria:
            return None
        parts = criteria.split(':')
        # cpe:2.3:<part>:<vendor>:<product>:<version>:... -> need index 5
        if len(parts) < 6:
            return None
        return parts

    @classmethod
    def _vulnerable_cpe_matches(cls, cve_obj: Any, vendor: str,
                                product: str) -> List[Dict[str, Any]]:
        """All ``vulnerable`` cpeMatch entries for our vendor:product,
        across ``configurations[].nodes[]`` and flat ``cpeMatch``."""
        if not isinstance(cve_obj, dict):
            return []
        out: List[Dict[str, Any]] = []
        configs = cve_obj.get('configurations')
        if not isinstance(configs, list):
            return out
        v_lo, p_lo = vendor.lower(), product.lower()

        def consider(entries: Any) -> None:
            if not isinstance(entries, list):
                return
            for m in entries:
                if not isinstance(m, dict):
                    continue
                if m.get('vulnerable') is False:
                    continue
                parts = cls._criteria_parts(m.get('criteria'))
                if not parts:
                    continue
                if parts[3].lower() != v_lo or parts[4].lower() != p_lo:
                    continue
                out.append(m)

        for conf in configs:
            if not isinstance(conf, dict):
                continue
            nodes = conf.get('nodes')
            if isinstance(nodes, list):
                for node in nodes:
                    if isinstance(node, dict):
                        consider(node.get('cpeMatch'))
            consider(conf.get('cpeMatch'))   # tolerate flat shape
        return out

    @classmethod
    def _cve_affects_version(cls, cve_obj: Any, vendor: str, product: str,
                             version: str) -> Optional[bool]:
        """Does NVD's CPE data say this CVE affects ``version``?

        True  – range covers target, or a vulnerable CPE pins the exact target.
        False – range bounds exist for our product and exclude the target.
        None  – no decisive CPE evidence; caller falls back to text heuristics.
        """
        matches = cls._vulnerable_cpe_matches(cve_obj, vendor, product)
        if not matches:
            return None
        # 1) Exact vulnerable CPE pin equal to the target version -> affected.
        for m in matches:
            parts = cls._criteria_parts(m.get('criteria'))
            if not parts:
                continue
            crit_ver = parts[5]
            if crit_ver not in ('*', '-', '', None) and cls._cmp_version(crit_ver, version) == 0:
                if cls._range_covers(m, version) is not True:
                    return True
        # 2) Range evidence decides.
        saw_range = False
        for m in matches:
            covers = cls._range_covers(m, version)
            if covers is None:
                continue
            saw_range = True
            if covers:
                return True
        if saw_range:
            return False
        return None

    #: Phrases that, followed by a version, mean the target is already patched.
    _FIXED_PHRASES = ('before', 'fixed in', 'prior to', 'earlier than')

    @staticmethod
    def _already_fixed(description: str, version: str) -> bool:
        """True when a CVE description says it was fixed *at* the version the
        target runs — 'Exim before 4.100.1' does not affect Exim 4.100.1, so
        matching it would be a false CVE claim in the report.

        The version must terminate at a version boundary.  A raw substring
        test ('before 2.4.5' in 'before 2.4.50') wrongly marked a still-
        vulnerable 2.4.5 target as patched and silently dropped real CVEs
        (bug 1).  ``(?![\\d.])`` rejects a longer version that merely starts
        with the target version.
        """
        d = (description or '').lower()
        v = (version or '').strip().lower()
        if not d or not v:
            return False
        esc = re.escape(v)
        guard = r'(?![\d.])'
        return any(
            re.search(rf'\b{re.escape(p)}\s+{esc}{guard}', d)
            for p in CVEMapper._FIXED_PHRASES
        )

    @classmethod
    def _should_drop(cls, cve_obj: Any, result: 'CVEResult', vendor: str,
                     product: str, version: str) -> bool:
        """Should this CVE be excluded for a target running ``version``?

        NVD's CPE version-range data wins when present (bug 5): if the bounds
        exist and exclude the target, drop it.  Otherwise fall back to the
        description heuristic (bug 1).  When neither source has an opinion we
        KEEP the CVE — we only drop on positive evidence the target is
        patched, so no new false negatives are introduced.
        """
        verdict = cls._cve_affects_version(cve_obj, vendor, product, version)
        if verdict is False:
            return True           # range bounds exclude the target version
        if verdict is True:
            return False          # range bounds cover the target version
        return cls._already_fixed(result.description, version)

    async def _lookup_live(self, name_lower: str, name: str,
                           version: str) -> List[CVEResult]:
        """Live NVD lookup.  CPE ``virtualMatchString`` first (authoritative
        'affects this version'), then keyword search as fallback.

        CPE versions escalate: exact ('4.100.1') -> drop patch ('4.100') when
        the exact CPE does not exist; matches found via a shortened variant
        are then filtered for 'fixed in <full version>' text so an already-
        patched target never gets a false CVE row.  Keyword only runs when
        CPE found nothing (or product has no CPE), which keeps us inside the
        5-req/30s anonymous rate limit.
        """
        if not version:
            return []
        cache_key = f'live:{name_lower}:{version}'
        now = time.time()
        if cache_key in self._cache and now - self._cache_ttl.get(cache_key, 0) < self._cache_duration:
            return self._cache[cache_key]
        cves: List[CVEResult] = []
        product = CPE_MAP.get(name_lower)
        if product:
            vendor, prod = product
            variants = [version]
            parts = version.split('.')
            if len(parts) > 2:
                variants.append('.'.join(parts[:2]))   # 4.100.1 -> 4.100
            for ver_variant in variants:
                data = await self._nvd_get({
                    'virtualMatchString':
                        f'cpe:2.3:a:{vendor}:{prod}:{ver_variant}:*:*:*:*:*:*:*',
                        'resultsPerPage': 20})
                pairs = self._parse_nvd_pairs(data)
                if pairs:
                    seen = set()
                    for c, raw in pairs:
                        if c.cve_id in seen:
                            continue
                        seen.add(c.cve_id)
                        if self._should_drop(raw, c, vendor, prod, version):
                            continue
                        cves.append(c)
                    break
        if not cves:
            data = await self._nvd_get({'keywordSearch': f'{name} {version}',
                                        'resultsPerPage': 10})
            # product is only set when CPE_MAP knows this tech; without a
            # vendor:product pair there are no ranges to check, so we fall
            # back to the text heuristic alone.
            for c, raw in self._parse_nvd_pairs(data):
                if product and self._should_drop(
                        raw, c, product[0], product[1], version):
                    continue
                elif self._already_fixed(c.description, version):
                    continue
                cves.append(c)
        if cves:
            self._cache[cache_key] = cves
            self._cache_ttl[cache_key] = now
        return cves

    async def query_nvd_api(self, keyword: str) -> Optional[List[CVEResult]]:
        """Keyword search against live NVD (kept for callers/back-compat)."""
        now = time.time()
        cache_key = f"nvd:{keyword}"
        if cache_key in self._cache and now - self._cache_ttl.get(cache_key, 0) < self._cache_duration:
            return self._cache[cache_key]
        data = await self._nvd_get({'keywordSearch': keyword,
                                    'resultsPerPage': 10})
        results = self._parse_nvd_items(data)
        if results:
            self._cache[cache_key] = results
            self._cache_ttl[cache_key] = now
            return results
        return None

    async def check_exploit_db(self, cve_id: str) -> Tuple[bool, Optional[str]]:
        try:
            import urllib.request
            url = f"https://www.exploit-db.com/search?cve={cve_id}"
            req = urllib.request.Request(url, headers={'User-Agent': 'Mozilla/5.0'})
            resp = await asyncio.get_event_loop().run_in_executor(None, lambda: urllib.request.urlopen(req, timeout=5))
            if resp.getcode() == 200:
                body = resp.read().decode('utf-8', errors='ignore')
                if 'exploit' in body.lower() and 'no results' not in body.lower():
                    return True, url
        except Exception:
            search_url = f"https://www.exploit-db.com/search?cve={cve_id}"
            return False, search_url
        return False, None

    async def map_versions(self, technologies: List[Dict[str, Any]]) -> List[VersionCVEResult]:
        results = []
        seen = set()
        for tech in technologies:
            raw_name = tech.get('technology', '')
            name, version = split_name_version(raw_name, tech.get('version', ''))
            confidence = tech.get('confidence', 3)
            if not version:
                continue          # nothing versioned to map; name alone is noise
            dedupe_key = f'{name.lower()}:{version}'
            if dedupe_key in seen:
                continue
            seen.add(dedupe_key)
            name_lower = name.strip().lower()
            cves = self._lookup_curated(name_lower, version)
            try:
                live = await self._lookup_live(name_lower, name.strip(), version)
            except Exception as e:       # offline? rate-limited? scan continues
                self.logger.debug('live NVD lookup failed for %s %s: %s',
                                  name, version, e)
                live = []
            existing_ids = {c.cve_id for c in cves}
            for cve in live:
                if cve.cve_id not in existing_ids:
                    cves.append(cve)
            max_cvss = max((c.cvss_score for c in cves if c.cvss_score), default=None)
            results.append(VersionCVEResult(
                technology=name, version=version, confidence=confidence,
                cves=cves, max_cvss=max_cvss
            ))
        return results

    def get_remediation(self, cve: CVEResult, tech: str) -> str:
        if cve.remediation:
            return cve.remediation
        return f"Update {tech} to a patched version. See {cve.cve_id} for details."
