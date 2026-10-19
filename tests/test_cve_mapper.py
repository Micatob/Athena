"""
tests/test_cve_mapper.py — CVE/NVD regression suite
====================================================
Pins the 2026-10-19 CVE fix wave so none of it can silently regress:

  * bug 1 - _already_fixed version-token boundary (no false negatives)
  * bug 2 - split_name_version strips the inline version from the product key
  * bug 3 - both NVD clients share ONE process-wide rate gate + API key
  * bug 4 - curated DB holds no fabricated / wrong-product CVE entries
            (both cve_mapper.CURATED_DB and reporting._get_curated_cve)
  * bug 5 - NVD CPE version-range bounds decide affectedness
  * bug 7 - '(suspected)' banner suffixes don't block version parsing
  * bug 8 - NVD responses are closed (no file-descriptor leak)

All tests are network-free: NVD I/O is monkeypatched.
"""

import asyncio
import json
import re
import sys
from pathlib import Path

import pytest

HERE = Path(__file__).parent.parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import modules.cve_mapper as cm
import modules.reporting as reporting_mod
from modules.cve_mapper import (
    CVEMapper,
    CVEResult,
    CURATED_DB,
    split_name_version,
)


# --------------------------------------------------------------------------
# fixtures / helpers
# --------------------------------------------------------------------------

@pytest.fixture(autouse=True)
def _reset_nvd_gate():
    """The rate gate is process-wide module state; keep tests isolated."""
    cm._NVD_LAST = 0.0
    yield
    cm._NVD_LAST = 0.0


class _FakeResp:
    """Mimics urllib's response object, recording whether it was closed."""

    def __init__(self, payload=b'{"vulnerabilities": []}', code=200):
        self._payload = payload
        self._code = code
        self.closed = False

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.closed = True
        return False

    def getcode(self):
        return self._code

    def read(self):
        return self._payload


def _cfg(vendor, product, vulnerable=True, **bounds):
    """One NVD configurations[].nodes[] shape with optional version bounds."""
    match = {
        "vulnerable": vulnerable,
        "criteria": f"cpe:2.3:a:{vendor}:{product}:*:*:*:*:*:*:*",
    }
    match.update(bounds)
    return {"nodes": [{"cpeMatch": [match]}]}


def _cve(configs, cve_id="CVE-0000-0000"):
    return {"id": cve_id, "configurations": configs}


# --------------------------------------------------------------------------
# bug 1 — _already_fixed must not treat a prefix version as patched
# --------------------------------------------------------------------------

class TestAlreadyFixedBoundary:

    @pytest.mark.parametrize("desc,version,expect", [
        # target still vulnerable (version prefixes the 'fixed in' version)
        ("Fixed in 1.0.5", "1.0", False),
        ("Apache before 2.4.50", "2.4.5", False),
        ("fixed in 2.4.52", "2.4.5", False),
        ("before 4.100.1", "4.100", False),
        # target genuinely patched — must still be excluded
        ("Exim before 4.100.1", "4.100.1", True),
        ("fixed in 2.4.50", "2.4.50", True),
        ("prior to 1.2.3", "1.2.3", True),
        ("earlier than 8.1.29", "8.1.29", True),
        # degenerate inputs
        ("", "1.0", False),
        ("before 2.4.50", "", False),
        ("before 2.4.50 and 1.0", "1.0", False),
    ])
    def test_boundary(self, desc, version, expect):
        assert CVEMapper._already_fixed(desc, version) is expect


# --------------------------------------------------------------------------
# bugs 2 + 7 — split_name_version
# --------------------------------------------------------------------------

class TestSplitNameVersion:

    @pytest.mark.parametrize("name,version,expect", [
        # bug 2: inline version must be stripped when a version is supplied
        ("PHP 8.0.30", "8.0.30", ("PHP", "8.0.30")),
        ("Apache 2.4.49", "2.4.49", ("Apache", "2.4.49")),
        ("Node.js 18.19.0", "18.19.0", ("Node.js", "18.19.0")),
        ("OpenSSH 8.9p1", "8.9p1", ("OpenSSH", "8.9p1")),
        # version not present in name → leave the name alone
        ("nginx", "1.22.0", ("nginx", "1.22.0")),
        # inline parse (no version key)
        ("PHP 8.0.30", "", ("PHP", "8.0.30")),
        # bug 7: '(suspected)' must not block version extraction
        ("Apache 2.4.49 (suspected)", "", ("Apache", "2.4.49")),
        ("PHP 8.0.30 (suspected)", "8.0.30", ("PHP", "8.0.30")),
        # other shapes still work
        ("Dovecot/2.3.21", "", ("Dovecot", "2.3.21")),
        ("PHP", "", ("PHP", "")),
    ])
    def test_split(self, name, version, expect):
        assert split_name_version(name, version) == expect

    def test_product_key_resolves_in_cpe_map(self):
        """The whole point of bug 2: the key must hit CPE_MAP."""
        name, ver = split_name_version("PHP 8.0.30", "8.0.30")
        assert name.lower() in cm.CPE_MAP, "product key no longer resolves"
        assert ver == "8.0.30"


# --------------------------------------------------------------------------
# bug 5 — version-range matching from NVD CPE bounds
# --------------------------------------------------------------------------

class TestVersionRangeMatching:

    @pytest.mark.parametrize("bounds,version,expect", [
        ({"versionEndExcluding": "2.4.50"}, "2.4.49", True),
        ({"versionEndExcluding": "2.4.50"}, "2.4.50", False),
        ({"versionEndExcluding": "2.4.50"}, "2.4.5", True),   # prefix trap
        ({"versionStartIncluding": "1.0"}, "0.9", False),
        ({"versionStartIncluding": "1.0"}, "1.0", True),
        ({"versionStartExcluding": "1.0"}, "1.0", False),
        ({"versionEndIncluding": "4.100.1"}, "4.100.1", True),
        ({}, "1.0", None),                                    # no data
    ])
    def test_range_covers(self, bounds, version, expect):
        assert CVEMapper._range_covers(bounds, version) is expect

    def test_prefix_target_stays_affected(self):
        """2.4.5 must stay affected by a '<2.4.52' advisory (bugs 1 + 5)."""
        raw = _cve([_cfg("apache", "http_server", versionEndExcluding="2.4.52")])
        verdict = CVEMapper._cve_affects_version(raw, "apache", "http_server", "2.4.5")
        assert verdict is True

    def test_patched_target_excluded(self):
        raw = _cve([_cfg("apache", "http_server", versionEndExcluding="2.4.50")])
        verdict = CVEMapper._cve_affects_version(raw, "apache", "http_server", "2.4.50")
        assert verdict is False

    def test_no_evidence_is_inconclusive(self):
        raw = _cve([_cfg("nginx", "nginx", versionEndExcluding="1.0")])
        verdict = CVEMapper._cve_affects_version(raw, "apache", "http_server", "2.4.49")
        assert verdict is None

    def test_non_vulnerable_entry_ignored(self):
        raw = _cve([_cfg("apache", "http_server", vulnerable=False,
                         versionEndExcluding="9.9")])
        verdict = CVEMapper._cve_affects_version(raw, "apache", "http_server", "2.4.49")
        assert verdict is None

    def test_should_drop_only_on_positive_evidence(self):
        covering = _cve([_cfg("apache", "http_server", versionEndExcluding="2.4.50")])
        excluding = _cve([_cfg("apache", "http_server", versionEndExcluding="2.4.49")])
        no_range = _cve([_cfg("apache", "http_server")])
        patched = CVEResult("CVE-1", "Apache fixed in 2.4.50")

        # range says affected → keep, even against weak text
        assert CVEMapper._should_drop(covering, patched, "apache", "http_server",
                                      "2.4.49") is False
        # range excludes the target → drop
        assert CVEMapper._should_drop(excluding, patched, "apache", "http_server",
                                      "2.4.49") is True
        # no range data → fall back to the text heuristic
        assert CVEMapper._should_drop(no_range, patched, "apache", "http_server",
                                      "2.4.50") is True
        assert CVEMapper._should_drop(no_range, patched, "apache", "http_server",
                                      "2.4.49") is False


# --------------------------------------------------------------------------
# bug 4 — curated DB integrity (both files)
# --------------------------------------------------------------------------

#: Removed 2026-10-19: 2 CVE IDs that do not exist in NVD + 12 real CVEs
#: that NVD attributes to a *different* product.  Must never come back.
REMOVED_BAD_ENTRIES = [
    ("nginx", "1.18.0", "CVE-2020-11724"),     # actually OpenResty
    ("php", "7.4.28", "CVE-2022-2405"),        # actually WP Popup Builder
    ("wordpress", "6.4.0", "CVE-2023-6896"),   # actually SourceCodester
    ("wordpress", "6.2.0", "CVE-2023-2854"),   # actually Wireshark
    ("drupal", "9.2.0", "CVE-2021-32780"),     # actually Envoy
    ("laravel", "10.0.0", "CVE-2023-24209"),   # NOT IN NVD (fabricated)
    ("laravel", "7.0.0", "CVE-2020-19347"),    # NOT IN NVD (fabricated)
    ("laravel", "6.0.0", "CVE-2020-11022"),    # actually jQuery
    ("mysql", "8.0.25", "CVE-2022-21292"),     # actually Oracle WebLogic
    ("mongodb", "6.0.0", "CVE-2022-45169"),    # actually LIVEBOX vDesk
    ("mongodb", "3.6.0", "CVE-2017-17427"),    # actually Radware Alteon
    ("gitlab", "15.0.0", "CVE-2022-1946"),     # actually Gallery WP plugin
    ("gitlab", "13.0.0", "CVE-2020-13258"),    # actually Contentful
    ("grafana", "9.0.0", "CVE-2022-21707"),    # actually wasmCloud
]


class TestCuratedDbIntegrity:

    @pytest.mark.parametrize("prod,ver,cve", REMOVED_BAD_ENTRIES)
    def test_wrong_product_entries_absent_from_cve_mapper(self, prod, ver, cve):
        entries = CURATED_DB.get(prod, {}).get(ver, [])
        ids = [e[0] for e in entries]
        assert cve not in ids, f"{cve} reappeared under {prod} {ver}"

    @pytest.mark.parametrize("prod,ver,cve", REMOVED_BAD_ENTRIES)
    def test_wrong_product_entries_absent_from_reporting(self, prod, ver, cve):
        """reporting keeps a second curated DB inside _get_curated_cve."""
        gen = reporting_mod.ReportGenerator()
        result = gen._get_curated_cve(prod, ver)
        if result:
            assert not any(cve in s for s in result), \
                f"{cve} still served by reporting for {prod} {ver}"

    def test_every_curated_id_is_well_formed(self):
        pat = re.compile(r"^CVE-\d{4}-\d{4,}$")
        for prod, versions in CURATED_DB.items():
            for ver, entries in versions.items():
                for entry in entries:
                    assert pat.match(entry[0]), \
                        f"malformed CVE id {entry[0]!r} under {prod} {ver}"

    def test_curated_entry_shape(self):
        """Each entry is (cve_id, description, score, has_exploit)."""
        for prod, versions in CURATED_DB.items():
            for ver, entries in versions.items():
                assert isinstance(entries, list)
                for cve_id, desc, score, exploit in entries:
                    assert isinstance(desc, str) and desc.strip()
                    assert isinstance(score, (int, float))
                    assert isinstance(exploit, bool)


# --------------------------------------------------------------------------
# bug 3 — one process-wide rate gate + API key for both NVD clients
# --------------------------------------------------------------------------

class TestSharedNvdGate:

    def test_fresh_gate_needs_no_wait(self):
        assert cm.nvd_wait_seconds() == 0.0

    def test_stamp_enforces_anonymous_budget(self):
        cm.nvd_stamp()
        wait = cm.nvd_wait_seconds()
        # unauthenticated NVD budget = 5 req/30s → 6.2s spacing
        assert 6.0 < wait <= 6.2

    def test_keyed_budget_is_faster(self, monkeypatch):
        monkeypatch.setenv("NVD_API_KEY", "unit-test-key")
        assert cm.nvd_api_key() == "unit-test-key"
        assert cm.nvd_gap() == 0.6

    def test_unkeyed_budget_is_slow(self, monkeypatch):
        monkeypatch.delenv("NVD_API_KEY", raising=False)
        assert cm.nvd_api_key() == ""
        assert cm.nvd_gap() == 6.2

    def test_fetch_sync_injects_api_key(self, monkeypatch):
        fake = _FakeResp()
        seen = {}

        def fake_urlopen(req, timeout=None):
            seen["url"] = getattr(req, "full_url", str(req))
            return fake

        monkeypatch.setattr(cm.urllib.request, "urlopen", fake_urlopen)
        monkeypatch.setenv("NVD_API_KEY", "unit-test-key")
        cm.nvd_fetch_sync({"keywordSearch": "php 8.0"})
        assert "apiKey=unit-test-key" in seen["url"]

    def test_fetch_sync_uses_shared_gate_and_stamp(self, monkeypatch):
        """A sync fetch must move the SAME gate _nvd_get reads (bug 3)."""
        monkeypatch.setattr(cm.urllib.request, "urlopen",
                            lambda req, timeout=None: _FakeResp())
        cm.nvd_fetch_sync({"keywordSearch": "php 8.0"})
        assert cm.nvd_wait_seconds() > 0, "sync fetch did not stamp shared gate"

    def test_report_path_delegates_to_shared_client(self, monkeypatch):
        """_query_nvd_api_sync must not keep its own private NVD client."""
        calls = []

        def recorder(params):
            calls.append(params)
            return {"vulnerabilities": []}

        monkeypatch.setattr(reporting_mod, "nvd_fetch_sync", recorder)

        def boom(*a, **k):                       # noqa: ARG001
            raise AssertionError("reporting called urlopen directly")

        monkeypatch.setattr(cm.urllib.request, "urlopen", boom)

        gen = reporting_mod.ReportGenerator()
        gen._query_nvd_api_sync("php 8.0.30")
        assert calls, "reporting did not delegate to nvd_fetch_sync"
        assert calls[0]["keywordSearch"] == "php 8.0.30"
        # bug 3 also fixed the 8s timeout / unclosed socket by delegation
        assert calls[0].get("resultsPerPage") == 5


# --------------------------------------------------------------------------
# bug 8 — responses are closed (no fd leak)
# --------------------------------------------------------------------------

class TestResponsesClosed:

    def test_sync_client_closes_response(self, monkeypatch):
        fake = _FakeResp()
        monkeypatch.setattr(cm.urllib.request, "urlopen",
                            lambda req, timeout=None: fake)
        cm.nvd_fetch_sync({"keywordSearch": "php 8.0"})
        assert fake.closed, "sync NVD response leaked (bug 8)"

    def test_sync_client_timeout_raised_to_20s(self, monkeypatch):
        seen = {}

        def fake_urlopen(req, timeout=None):
            seen["timeout"] = timeout
            return _FakeResp()

        monkeypatch.setattr(cm.urllib.request, "urlopen", fake_urlopen)
        cm.nvd_fetch_sync({"keywordSearch": "php 8.0"})
        assert seen["timeout"] == 20, "expected the 20s timeout, not the old 8s"

    def test_async_client_closes_response(self, monkeypatch):
        fake = _FakeResp()
        monkeypatch.setattr(cm.urllib.request, "urlopen",
                            lambda req, timeout=None: fake)
        mapper = CVEMapper.__new__(CVEMapper)     # skip DB init
        out = asyncio.run(mapper._nvd_get({"keywordSearch": "php 8.0"}))
        assert out == {"vulnerabilities": []}
        assert fake.closed, "async NVD response leaked (bug 8)"
