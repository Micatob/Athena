"""Verification edge: evidence re-verification (L1/L2) + reachability fixes.

Covers:
  * recipe classification: observation vs HTTP recipes vs no-recipe
  * marker / header / exposure re-reads confirm - and de-confirm - live
  * SSTI proof by computed result with a second control expression
  * boolean true-vs-false differential measured against a noise floor
  * vhost candidate-vs-control Host probing
  * CORS origin reflection, allowed methods, open redirect
  * circuit breaker: consecutive connection failures stop the probes
  * runner wiring: unsupported types verified, handler fallback re-verifies
  * coverage: every URL-bearing finding becomes a candidate
  * CLI --no-verify alias, known_reachable gate bypass, reachability retries
  * report renders the Proof line and the OBSERVED proof label
"""

import argparse
import sys
from pathlib import Path

import aiohttp
import pytest
from aioresponses import aioresponses

HERE = Path(__file__).resolve().parents[1]
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import athena  # noqa: E402
from modules.engagement import (  # noqa: E402
    AD_HOC_TECHNIQUES,
    Technique,
    ad_hoc_engagement,
)
from modules.exploitation_runner import ExploitationRunner  # noqa: E402
from modules.reporting import ReportGenerator  # noqa: E402
from modules.verification.reverify import (  # noqa: E402
    HostUnreachable,
    NetworkError,
    ReVerifier,
    _false_variant,
    _recorded_payload,
    _safe_eval,
    recipe_for,
)

TARGET = 'https://target.test.local'
PAGE = f'{TARGET}/page'


def make_runner(**kwargs) -> ExploitationRunner:
    kwargs.setdefault('engagement', ad_hoc_engagement(
        [TARGET],
        techniques=list(dict.fromkeys(
            [*AD_HOC_TECHNIQUES, Technique.EXPLOITATION.value]))))
    kwargs.setdefault('delay', 0)
    kwargs.setdefault('enable_timing', False)
    kwargs.setdefault('oob', False)
    kwargs.setdefault('enable_reverify', True)
    return ExploitationRunner(**kwargs)


async def verify(finding, **kwargs):
    """One-shot ReVerifier run with the session released afterwards."""
    engine = ReVerifier(**kwargs)
    try:
        return await engine.verify(finding)
    finally:
        await engine.close()


# ---------------------------------------------------------------------------
# Recipe classification
# ---------------------------------------------------------------------------


class TestRecipeSelection:

    @pytest.mark.parametrize('finding,expected', [
        ({'type': 'MX Record Detected', 'url': 'x.test'}, 'observation'),
        ({'type': 'TLS Version - Detect', 'url': 'x.test'}, 'observation'),
        ({'type': 'Missing Security Headers', 'url': PAGE},
         'header_absence'),
        ({'type': 'XSS-Protection Header - Cross-Site Scripting', 'url': PAGE},
         'header_absence'),
        ({'type': 'Sensitive Comment in Source', 'url': PAGE},
         'marker_present'),
        ({'type': 'Directory Listing Enabled', 'url': f'{TARGET}/files/'},
         'marker_present'),
        ({'type': 'Exposed Backup File', 'url': f'{TARGET}/db.sql.bak'},
         'exposed_content'),
        ({'type': 'SSTI', 'url': f'{TARGET}/v?name={{{{7*7}}}}'},
         'expression_evaluation'),
        ({'type': 'XPath Injection', 'url': f"{TARGET}/i?id=1' or '1'='1"},
         'boolean_differential'),
        ({'type': 'Hidden Vhost', 'url': 'secret.x.test',
          'origin': TARGET}, 'vhost_differential'),
        ({'type': 'CORS Misconfiguration', 'url': PAGE},
         'origin_reflection'),
        ({'type': 'Allowed Options Method', 'url': PAGE}, 'allowed_method'),
        ({'type': 'Open Redirect', 'url': f'{TARGET}/r?next=https://a.b'},
         'open_redirect'),
        # No proof applies: handler path (or an honest lead) instead.
        ({'type': 'Host Header Injection', 'url': PAGE}, None),
        ({'type': 'Some Unknown Finding', 'url': PAGE}, None),
        ({'type': 'Sensitive Comment in Source'}, None),
        ('not-a-dict', None),
    ])
    def test_recipe_for(self, finding, expected):
        assert recipe_for(finding) == expected

    def test_false_variant_flips_the_condition(self):
        sql_false = _false_variant("1' or '1'='1", 'SQL Injection')
        assert sql_false == "1' and '1'='2"
        assert _false_variant("1' or '1'='1", 'XPath Injection') == "1' and '1'='2"
        assert _false_variant('*)(&', 'LDAP Injection') == 'zzzz'
        assert _false_variant('', 'SQL Injection') == ''

    def test_safe_eval_only_allows_arithmetic(self):
        assert _safe_eval('7*7') == 49
        assert _safe_eval('2+3') == 5
        assert _safe_eval('__import__("os")') is None
        assert _safe_eval('open("x")') is None

    def test_recorded_payload_prefers_the_payload_field(self):
        payload = _recorded_payload({
            'type': 'LDAP Injection',
            'url': f'{TARGET}/search?user=*)(&',
            'payload': '*)(&'})
        assert payload == '*)(&'


# ---------------------------------------------------------------------------
# Re-verification recipes (HTTP mocked)
# ---------------------------------------------------------------------------


class TestHeaderAbsence:

    @pytest.mark.asyncio
    async def test_confirms_when_headers_still_missing(self):
        finding = {'type': 'Missing Security Headers', 'url': PAGE,
                   'description': 'Missing: X-Frame-Options, Content-Security-Policy'}
        with aioresponses() as m:
            m.get(PAGE, status=200, body='<html>ok</html>',
                  headers={'Server': 'nginx'}, repeat=True)

            result = await verify(finding)

        assert result['status'] == 'confirmed'
        assert result['recipe'] == 'header_absence'
        assert 'x-frame-options absent' in result['detail']
        assert result['evidence']['headers'] == [
            'x-frame-options', 'content-security-policy']

    @pytest.mark.asyncio
    async def test_deconfirms_when_header_appeared(self):
        finding = {'type': 'Missing Security Headers', 'url': PAGE,
                   'description': 'Missing: X-Frame-Options'}
        with aioresponses() as m:
            m.get(PAGE, status=200, body='ok',
                  headers={'X-Frame-Options': 'DENY'})

            result = await verify(finding)

        assert result['status'] == 'inconclusive'
        assert 'now present' in result['detail']

    @pytest.mark.asyncio
    async def test_version_disclosure_proves_the_banner(self):
        finding = {'type': 'Server Version Disclosure', 'url': PAGE,
                   'description': 'Server version disclosed: nginx/1.18.0'}
        with aioresponses() as m:
            m.get(PAGE, status=200, body='ok',
                  headers={'Server': 'nginx/1.18.0 (Ubuntu)'})

            result = await verify(finding)

        assert result['status'] == 'confirmed'
        assert 'nginx/1.18.0' in result['detail']

    @pytest.mark.asyncio
    async def test_unnamed_header_stays_an_honest_lead(self):
        finding = {'type': 'Some Header Finding', 'url': PAGE}
        result = await verify(finding)

        assert result['status'] == 'inconclusive'
        assert 'header name not recorded' in result['detail']


class TestMarkerPresent:

    @pytest.mark.asyncio
    async def test_comment_marker_survives_retest(self):
        finding = {'type': 'Sensitive Comment in Source', 'url': PAGE,
                   'evidence': {'markers': ['TODO: remove debug backdoor']}}
        with aioresponses() as m:
            m.get(PAGE, status=200, body='<html><!-- TODO: remove debug backdoor --></html>',
                  repeat=True)

            result = await verify(finding)

        assert result['status'] == 'confirmed'
        assert 'marker still present' in result['detail']
        assert result['evidence']['matched'] == ['TODO: remove debug backdoor']

    @pytest.mark.asyncio
    async def test_marker_gone_deconfirms(self):
        finding = {'type': 'Sensitive Comment in Source', 'url': PAGE,
                   'evidence': {'markers': ['TODO: remove debug backdoor']}}
        with aioresponses() as m:
            m.get(PAGE, status=200, body='<html>clean now</html>')

            result = await verify(finding)

        assert result['status'] == 'inconclusive'
        assert 'no longer present' in result['detail']

    @pytest.mark.asyncio
    async def test_error_status_is_not_proof(self):
        finding = {'type': 'Sensitive Comment in Source', 'url': PAGE,
                   'evidence': {'markers': ['TODO: x']}}
        with aioresponses() as m:
            m.get(PAGE, status=404, body='not found')

            result = await verify(finding)

        assert result['status'] == 'inconclusive'
        assert 'HTTP 404' in result['detail']


class TestExposedContent:

    @pytest.mark.asyncio
    async def test_file_content_marker_confirms(self):
        finding = {'type': 'Exposed Backup File',
                   'url': f'{TARGET}/backup.sql.bak',
                   'evidence': {'markers': ['CREATE TABLE users']}}
        url = f'{TARGET}/backup.sql.bak'
        with aioresponses() as m:
            m.get(url, status=200,
                  body='CREATE TABLE users (id int, password text);')

            result = await verify(finding)

        assert result['status'] == 'confirmed'
        assert 'CREATE TABLE users' in result['detail']

    @pytest.mark.asyncio
    async def test_missing_file_deconfirms(self):
        finding = {'type': 'Exposed Backup File',
                   'url': f'{TARGET}/backup.sql.bak',
                   'evidence': {'markers': ['CREATE TABLE users']}}
        url = f'{TARGET}/backup.sql.bak'
        with aioresponses() as m:
            m.get(url, status=404, body='gone')

            result = await verify(finding)

        assert result['status'] == 'inconclusive'
        assert 'HTTP 404' in result['detail']

    @pytest.mark.asyncio
    async def test_spa_catch_all_is_not_file_content(self):
        finding = {'type': 'Exposed Backup File',
                   'url': f'{TARGET}/app.js.bak'}
        url = f'{TARGET}/app.js.bak'
        with aioresponses() as m:
            m.get(url, status=200,
                  body='<html><body><div id="root"></div></body></html>',
                  headers={'Content-Type': 'text/html'})

            result = await verify(finding)

        assert result['status'] == 'inconclusive'
        assert 'HTML shell' in result['detail']


class TestExpressionEvaluation:

    @pytest.mark.asyncio
    async def test_computed_result_with_control_confirms(self):
        finding = {'type': 'SSTI',
                   'url': f'{TARGET}/v?name={{{{7*7}}}}'}
        probe = f'{TARGET}/v?name={{{{7*7}}}}'
        control = f'{TARGET}/v?name={{{{7*14}}}}'
        with aioresponses() as m:
            m.get(probe, status=200, body='computed 49', repeat=True)
            m.get(control, status=200, body='computed 98', repeat=True)

            result = await verify(finding)

        assert result['status'] == 'confirmed'
        assert result['confidence'] == 'high'
        assert result['evidence']['result'] == 49
        assert result['evidence']['control_result'] == 98
        assert 'an echo would return the raw expression' in result['detail']

    @pytest.mark.asyncio
    async def test_literal_echo_is_not_evaluation(self):
        finding = {'type': 'SSTI',
                   'url': f'{TARGET}/v?name={{{{7*7}}}}'}
        probe = f'{TARGET}/v?name={{{{7*7}}}}'
        with aioresponses() as m:
            m.get(probe, status=200, body='you entered {{7*7}}', repeat=True)

            result = await verify(finding)

        assert result['status'] == 'inconclusive'
        assert 'literal echo' in result['detail']


class TestBooleanDifferential:

    @pytest.mark.asyncio
    async def test_size_delta_over_noise_confirms(self):
        true_url = f"{TARGET}/item?id=1%27+or+%271%27%3D%271"
        false_url = f"{TARGET}/item?id=1%27+and+%271%27%3D%272"
        finding = {'type': 'XPath Injection',
                   'url': f"{TARGET}/item?id=1%27%20or%20%271%27%3D%271",
                   'payload': "1' or '1'='1"}
        with aioresponses() as m:
            m.get(true_url, status=200, body='x' * 3000, repeat=True)
            m.get(false_url, status=200, body='y' * 40, repeat=True)

            result = await verify(finding)

        assert result['status'] == 'confirmed'
        assert result['evidence']['true_bytes'] == 3000
        assert result['evidence']['control_bytes'] == 40
        assert result['evidence']['noise_bytes'] == 0
        assert 'delta' in result['detail']

    @pytest.mark.asyncio
    async def test_no_control_no_proof(self):
        finding = {'type': 'XPath Injection',
                   'url': f'{TARGET}/item?id=5', 'payload': 'plain'}
        result = await verify(finding)

        assert result['status'] == 'inconclusive'
        assert 'false-payload control' in result['detail']


class TestVhostCorsMethodsRedirect:

    @pytest.mark.asyncio
    async def test_vhost_differs_from_control_hosts(self, monkeypatch):
        async def _fake_fetch(self, url, method='GET', headers=None,
                              allow_redirects=True):
            host = (headers or {}).get('Host', '')
            body = 'C' * 300 if host.startswith('athena-control-') else 'V' * 4000
            return 200, {}, body

        monkeypatch.setattr(ReVerifier, '_fetch', _fake_fetch)
        finding = {'type': 'Hidden Vhost', 'url': 'secret.target.test.local',
                   'origin': TARGET}

        result = await verify(finding)

        assert result['status'] == 'confirmed'
        assert 'Host: secret.target.test.local' in result['detail']
        assert result['evidence']['delta_bytes'] >= 3000

    @pytest.mark.asyncio
    async def test_vhost_matching_controls_is_wildcard(self, monkeypatch):
        async def _fake_fetch(self, url, method='GET', headers=None,
                              allow_redirects=True):
            return 200, {}, 'same response for everything'

        monkeypatch.setattr(ReVerifier, '_fetch', _fake_fetch)
        finding = {'type': 'Hidden Vhost', 'url': 'secret.target.test.local',
                   'origin': TARGET}

        result = await verify(finding)

        assert result['status'] == 'inconclusive'
        assert 'wildcard vhost' in result['detail']

    @pytest.mark.asyncio
    async def test_cors_reflected_origin_confirms(self):
        finding = {'type': 'CORS Misconfiguration', 'url': PAGE}
        with aioresponses() as m:
            m.get(PAGE, status=200, body='data',
                  headers={'Access-Control-Allow-Origin':
                           'https://athena-verify.invalid',
                           'Access-Control-Allow-Credentials': 'true'},
                  repeat=True)

            result = await verify(finding)

        assert result['status'] == 'confirmed'
        assert 'reflects the probe origin' in result['detail']

    @pytest.mark.asyncio
    async def test_cors_wildcard_is_not_reflection(self):
        finding = {'type': 'CORS Misconfiguration', 'url': PAGE}
        with aioresponses() as m:
            m.get(PAGE, status=200, body='data',
                  headers={'Access-Control-Allow-Origin': '*'})

            result = await verify(finding)

        assert result['status'] == 'inconclusive'
        assert 'does not reflect' in result['detail']

    @pytest.mark.asyncio
    async def test_trace_allowed_confirms(self):
        finding = {'type': 'Allowed Options Method', 'url': PAGE}
        with aioresponses() as m:
            m.options(PAGE, status=200, body='',
                      headers={'Allow': 'GET, HEAD, OPTIONS, TRACE'},
                      repeat=True)

            result = await verify(finding)

        assert result['status'] == 'confirmed'
        assert 'TRACE' in result['detail']

    @pytest.mark.asyncio
    async def test_safe_methods_only_stay_inconclusive(self):
        finding = {'type': 'Allowed Options Method', 'url': PAGE}
        with aioresponses() as m:
            m.options(PAGE, status=200, body='',
                      headers={'Allow': 'GET, HEAD, OPTIONS'})

            result = await verify(finding)

        assert result['status'] == 'inconclusive'
        assert 'safe methods' in result['detail']

    @pytest.mark.asyncio
    async def test_open_redirect_leaving_the_site_confirms(self):
        finding = {'type': 'Open Redirect',
                   'url': f'{TARGET}/r?next=https://a.example'}
        probe = f'{TARGET}/r?next=https%3A%2F%2Fathena-verify.invalid%2Fprobe'
        with aioresponses() as m:
            m.get(probe, status=302, body='',
                  headers={'Location': 'https://athena-verify.invalid/probe'})

            result = await verify(finding)

        assert result['status'] == 'confirmed'
        assert 'athena-verify.invalid' in result['detail']

    @pytest.mark.asyncio
    async def test_on_site_redirect_is_not_proof(self):
        finding = {'type': 'Open Redirect',
                   'url': f'{TARGET}/r?next=https://a.example'}
        probe = f'{TARGET}/r?next=https%3A%2F%2Fathena-verify.invalid%2Fprobe'
        with aioresponses() as m:
            m.get(probe, status=302, body='',
                  headers={'Location': '/login'})

            result = await verify(finding)

        assert result['status'] == 'inconclusive'
        assert 'on-site' in result['detail']


# ---------------------------------------------------------------------------
# Observations and network behaviour
# ---------------------------------------------------------------------------


class TestObservationAndNetwork:

    @pytest.mark.asyncio
    async def test_observation_confirms_without_a_probe(self):
        finding = {'type': 'SPF Record Detected', 'url': 'x.test',
                   'description': 'v=spf1 include:_spf.mail.test -all'}
        with aioresponses():  # no routes registered: any request would fail
            result = await verify(finding)

        assert result['status'] == 'confirmed'
        assert result['proof_kind'] == 'observation'
        assert 'v=spf1' in result['detail']

    @pytest.mark.asyncio
    async def test_network_errors_flag_the_result(self, monkeypatch):
        import aiohttp

        class _BrokenSession:
            closed = False

            def request(self, *args, **kwargs):
                raise aiohttp.ClientError('dns down')

        monkeypatch.setattr(ReVerifier, '_session_or_create',
                            lambda self: _BrokenSession())
        finding = {'type': 'Sensitive Comment in Source', 'url': PAGE,
                   'evidence': {'markers': ['TODO: x']}}

        result = await verify(finding, max_network_failures=10)

        assert result['status'] == 'inconclusive'
        assert result['network_error'] is True
        assert 'probe failed' in result['detail']

    @pytest.mark.asyncio
    async def test_circuit_breaker_stops_a_dark_host(self, monkeypatch):
        import aiohttp

        class _BrokenSession:
            closed = False

            def request(self, *args, **kwargs):
                raise aiohttp.ClientError('refused')

        monkeypatch.setattr(ReVerifier, '_session_or_create',
                            lambda self: _BrokenSession())
        engine = ReVerifier(max_network_failures=3)
        finding = {'type': 'Sensitive Comment in Source', 'url': PAGE,
                   'evidence': {'markers': ['TODO: x']}}

        for _ in range(3):
            with pytest.raises(NetworkError):
                await engine._fetch(PAGE)
        with pytest.raises(HostUnreachable):
            await engine._fetch(PAGE)

        result = await engine.verify(finding)
        assert result['status'] == 'inconclusive'
        assert 'consecutive' in result['detail']
        await engine.close()

    @pytest.mark.asyncio
    async def test_no_recipe_is_reported_honestly(self):
        result = await verify({'type': 'Some Unknown Thing', 'url': PAGE})

        assert result['status'] == 'inconclusive'
        assert 'no verification recipe' in result['detail']


# ---------------------------------------------------------------------------
# Runner wiring
# ---------------------------------------------------------------------------


class TestRunnerWiring:

    @pytest.mark.asyncio
    async def test_unsupported_type_is_verified_from_evidence(self):
        finding = {'type': 'Sensitive Comment in Source', 'url': PAGE,
                   'severity': 'MEDIUM',
                   'evidence': {'markers': ['TODO: remove me']}}
        runner = make_runner()
        with aioresponses() as m:
            m.get(PAGE, status=200, body='<!-- TODO: remove me -->',
                  repeat=True)

            summary = await runner.execute(TARGET, [finding])

        assert summary['status'] == 'executed'
        assert summary['confirmed'] == 1
        assert summary['coverage_pct'] == 100.0
        assert finding['verified'] is True
        assert finding['verification']['by'] == 'athena.reverify'
        assert finding['verification']['recipe'] == 'marker_present'
        assert summary['attempts'][0]['proof_kind'] == 'response_signature'
        await runner.close()

    @pytest.mark.asyncio
    async def test_handler_inconclusive_falls_back_to_differential(self):
        finding = {'type': 'SQL Injection', 'url': f'{TARGET}/view?id=1',
                   'severity': 'CRITICAL', 'payload': "1' or '1'='1"}
        runner = make_runner()

        async def _no_proof(_finding):
            return None

        runner.module.exploit_vulnerability = _no_proof
        true_url = f'{TARGET}/view?id=1%27+or+%271%27%3D%271'
        false_url = f'{TARGET}/view?id=1%27+and+%271%27%3D%272'
        with aioresponses() as m:
            m.get(true_url, status=200, body='x' * 5000, repeat=True)
            m.get(false_url, status=200, body='x' * 60, repeat=True)

            summary = await runner.execute(TARGET, [finding])

        assert summary['confirmed'] == 1
        assert finding['verified'] is True
        assert finding['verification']['recipe'] == 'boolean_differential'
        assert 'reverify' in str(finding['verification']['evidence'])
        await runner.close()

    @pytest.mark.asyncio
    async def test_all_url_bearers_become_candidates(self):
        runner = make_runner(enable_reverify=False, max_findings=0)
        findings = [
            {'type': 'Sensitive Comment in Source', 'url': PAGE},
            {'type': 'Missing Security Headers', 'url': PAGE},
            {'type': 'Wappalyzer Vulnerability Detection', 'url': PAGE},
            {'type': 'GraphQL Introspection', 'url': f'{TARGET}/graphql'},
            {'type': 'No URL at all'},
            'garbage',
        ]

        selected = runner.select_candidates(findings)

        assert len(selected) == 4
        await runner.close()

    @pytest.mark.asyncio
    async def test_reverify_disabled_keeps_handler_and_static_paths(self):
        runner = make_runner(enable_reverify=False)

        async def _no_proof(_finding):
            return None

        runner.module.exploit_vulnerability = _no_proof

        # Self-evident disclosure still confirms from its own evidence.
        disclosure = {'type': 'Sensitive Comment in Source', 'url': PAGE,
                      'severity': 'MEDIUM',
                      'evidence': {'markers': ['TODO: remove me']}}
        # Not self-evident and no handler: stays an unproven lead.
        headers = {'type': 'Missing Security Headers', 'url': PAGE,
                   'severity': 'MEDIUM',
                   'evidence': {'missing': ['X-Frame-Options']}}
        with aioresponses():  # no route: any live probe would fail loudly
            summary = await runner.execute(TARGET, [disclosure, headers])

        assert summary['confirmed'] == 1
        assert disclosure['verification']['by'] == 'athena.automatic_exploitation'
        assert 'verified' not in headers
        assert headers['verification']['status'] == 'inconclusive'
        await runner.close()


# ---------------------------------------------------------------------------
# CLI and reachability gate
# ---------------------------------------------------------------------------


class TestCliAndGate:

    def test_no_verify_alias_disables_the_stage(self, monkeypatch):
        monkeypatch.setattr(sys, 'argv',
                            ['athena.py', '-t', TARGET, '--no-verify'])
        assert athena.parse_args().no_auto_exploit is True

    @pytest.mark.asyncio
    async def test_quick_reachable_retries_both_schemes(self, monkeypatch):
        calls = []

        async def _fail(url, timeout=10.0):
            calls.append(url)
            return False

        async def _sleep(_seconds):
            return None

        monkeypatch.setattr(athena, '_probe_once', _fail)
        monkeypatch.setattr(athena.asyncio, 'sleep', _sleep)

        assert await athena._quick_reachable('https://down.test.local') is False
        assert len(calls) == 6, '3 attempts x (https + http)'
        assert calls[0] == 'https://down.test.local'
        assert calls[1] == 'http://down.test.local'

        calls.clear()

        async def _succeed(url, timeout=10.0):
            calls.append(url)
            return True

        monkeypatch.setattr(athena, '_probe_once', _succeed)
        assert await athena._quick_reachable('bare.test.local') is True
        assert calls == ['https://bare.test.local']

    @pytest.mark.asyncio
    async def test_known_reachable_skips_the_probe(self, monkeypatch):
        async def _must_not_run(*args, **kwargs):
            raise AssertionError('reachability probe must be skipped')

        monkeypatch.setattr(athena, '_quick_reachable', _must_not_run)
        args = argparse.Namespace(scope_file=None, engagement_id=None,
                                  exploit_max=5, exploit_delay=0.0,
                                  exploit_aggressive=False,
                                  exploit_concurrency=1, mode='full')

        summary = await athena.run_auto_exploitation(
            TARGET,
            [{'type': 'Some Unknown Finding', 'url': PAGE, 'severity': 'LOW'}],
            args, known_reachable=True)

        assert summary['status'] == 'executed'
        assert summary['attempted'] == 1

    @pytest.mark.asyncio
    async def test_probe_failure_still_denies_without_hint(self, monkeypatch):
        async def _down(url, timeout=10.0):
            return False

        async def _sleep(_seconds):
            return None

        monkeypatch.setattr(athena, '_probe_once', _down)
        monkeypatch.setattr(athena.asyncio, 'sleep', _sleep)
        args = argparse.Namespace(scope_file=None, engagement_id=None,
                                  exploit_max=5, exploit_delay=0.0,
                                  exploit_aggressive=False)

        summary = await athena.run_auto_exploitation(
            TARGET, [{'type': 'XSS', 'url': f'{TARGET}/?q=1'}], args)

        assert summary['status'] == 'denied'
        assert 'unreachable' in summary['scope_reason']


# ---------------------------------------------------------------------------
# Report rendering
# ---------------------------------------------------------------------------


class TestReportProofRendering:

    @staticmethod
    def _report(vulns, exploitation=None):
        return ReportGenerator().generate_comprehensive_report({
            'target': TARGET,
            'vulnerabilities': vulns,
            'discovery': {},
            'exploitation': exploitation or [],
        })

    def test_proof_line_names_recipe_engine_and_evidence(self):
        report = self._report([{
            'type': 'Missing Security Headers',
            'severity': 'MEDIUM',
            'url': TARGET,
            'description': 'Missing: X-Frame-Options, Content-Security-Policy',
            'verified': True,
            'verification': {
                'status': 'confirmed', 'by': 'athena.reverify',
                'recipe': 'header_absence',
                'proof_kind': 'response_signature',
                'evidence': {'description':
                             're-fetched https://target.test.local/ (HTTP 200): '
                             'x-frame-options absent'},
            },
        }])
        html = athena._generate_html_report(report)

        assert 'Proof: RESPONSE / header_absence (athena.reverify)' in html
        assert 're-fetched https://target.test.local/' in html
        assert 'proven: 1' in html

    def test_observed_proof_label_for_dns_style_findings(self):
        report = self._report([{
            'type': 'MX Record Detected',
            'severity': 'INFO',
            'url': 'target.test.local',
            'description': 'mail.target.test.local -> 10 mailhost',
            'verified': True,
            'verification': {
                'status': 'confirmed', 'by': 'athena.reverify',
                'recipe': 'observation', 'proof_kind': 'observation',
                'evidence': {'description':
                             'verified from the observation recorded at '
                             'detection: record=10 mailhost'},
            },
        }])
        html = athena._generate_html_report(report)

        assert 'Proof: OBSERVED / observation (athena.reverify)' in html

    def test_attempt_table_renders_observed_proofs(self):
        report = self._report([], exploitation=[
            {'type': 'MX Record Detected', 'url': 'target.test.local',
             'status': 'confirmed', 'proof_kind': 'observation',
             'detail': 'recorded lookup: 10 mailhost'},
        ])
        html = athena._generate_html_report(report)

        assert 'Automated Exploitation' in html
        assert 'OBSERVED' in html

    def test_detailed_analysis_carries_proof_fields(self):
        report = self._report([{
            'type': 'Directory Listing Enabled',
            'severity': 'HIGH',
            'url': f'{TARGET}/files/',
            'description': 'Directory listing is enabled',
            'evidence': {'markers': 3},
            'verified': True,
            'verification': {
                'status': 'confirmed', 'by': 'athena.reverify',
                'recipe': 'marker_present', 'proof_kind': 'response_signature',
                'evidence': {'description': 'marker still present: "Index of /"'},
            },
        }])
        details = report['athena_security_audit']['detailed_analysis'][
            'Directory Listing Enabled']

        assert details['verified_count'] == 1
        row = details['confirmed_findings'][0]
        assert row['proof_kind'] == 'response_signature'
        assert row['verification_recipe'] == 'marker_present'
        assert row['verification_by'] == 'athena.reverify'
        assert 'marker still present' in row['verification_detail']


class TestCatchAllGuard:
    """A response byte-identical to the site root is the catch-all/soft-404
    page - markers and header state belong to the root, never to the probed
    path (live report 2026-10-22: four URLs all answered with the identical
    7641-byte homepage, manufacturing four "Sensitive Comment" findings).
    """

    @pytest.mark.asyncio
    async def test_marker_on_catchall_page_is_refuted(self):
        finding = {'type': 'Sensitive Comment in Source', 'url': PAGE,
                   'evidence': {'markers': ['<title>HireSphere']}}
        body = '<html><!-- <title>HireSphere</title> --></html>'
        with aioresponses() as m:
            m.get(PAGE, status=200, body=body, repeat=True)
            m.get(f'{TARGET}/', status=200, body=body, repeat=True)

            result = await verify(finding)

        assert result['status'] == 'inconclusive'
        assert 'site root' in result['detail']
        assert 'catch-all' in result['detail']

    @pytest.mark.asyncio
    async def test_marker_on_a_distinct_page_still_confirms(self):
        finding = {'type': 'Sensitive Comment in Source', 'url': PAGE,
                   'evidence': {'markers': ['TODO: keep']}}
        with aioresponses() as m:
            m.get(PAGE, status=200,
                  body='<html><!-- TODO: keep --></html>', repeat=True)
            m.get(f'{TARGET}/', status=200, body='<html>root</html>',
                  repeat=True)

            result = await verify(finding)

        assert result['status'] == 'confirmed'
        assert 'marker still present' in result['detail']

    @pytest.mark.asyncio
    async def test_missing_headers_on_catchall_are_refuted(self):
        url = f'{TARGET}/.well-known/assetlinks.json'
        finding = {'type': 'Missing Security Headers', 'url': url,
                   'description': 'Missing: X-Frame-Options, Content-Security-Policy'}
        body = '<html>home</html>'
        with aioresponses() as m:
            m.get(url, status=200, body=body, repeat=True)
            m.get(f'{TARGET}/', status=200, body=body, repeat=True)

            result = await verify(finding)

        assert result['status'] == 'inconclusive'
        assert 'site root' in result['detail']

    @pytest.mark.asyncio
    async def test_root_urls_are_never_checked_against_themselves(self):
        finding = {'type': 'Missing Security Headers', 'url': f'{TARGET}/',
                   'description': 'Missing: X-Frame-Options'}
        with aioresponses() as m:
            m.get(f'{TARGET}/', status=200, body='<html>ok</html>',
                  repeat=True)

            result = await verify(finding)

        assert result['status'] == 'confirmed'

    @pytest.mark.asyncio
    async def test_exposed_file_identical_to_root_is_refuted(self):
        url = f'{TARGET}/dump.sql.bak'
        finding = {'type': 'Exposed Backup File', 'url': url,
                   'evidence': {'markers': ['password=']}}
        body = '<html>password= homepage</html>'
        with aioresponses() as m:
            m.get(url, status=200, body=body, repeat=True)
            m.get(f'{TARGET}/', status=200, body=body, repeat=True)

            result = await verify(finding)

        assert result['status'] == 'inconclusive'
        assert 'site root' in result['detail']

    @pytest.mark.asyncio
    async def test_unreachable_root_never_refutes_a_finding(self):
        finding = {'type': 'Sensitive Comment in Source', 'url': PAGE,
                   'evidence': {'markers': ['TODO: keep']}}
        with aioresponses() as m:
            m.get(PAGE, status=200,
                  body='<html><!-- TODO: keep --></html>', repeat=True)
            m.get(f'{TARGET}/',
                  exception=aiohttp.ClientConnectionError('root is down'))

            result = await verify(finding)

        assert result['status'] == 'confirmed'
