"""Consolidated remediation + readable compliance (2026-10-22 session).

From the live report review of report_nacosogitech.com.ng.html:

  * every finding whose type was not in the old hard-coded map got
    "Investigate this finding against vendor guidance, apply the fix..." -
    a sentence a pentester cannot act on (SSTI, XPath, LDAP, CSRF, ...);
  * "Directory Listing"/"Directory Listing Enabled" and
    "Sensitive Comment"/"Sensitive Comment in Source" each rendered TWICE
    with two different severities, because the dedup key was the map key
    and the second phrasing fell through to the placeholder branch;
  * remediation severity came from the table, not from the finding;
  * the compliance block was a raw JSON dump with no scope, no meaning and
    no next step - unreadable to anyone doing the actual test.
"""
import sys
from pathlib import Path

import pytest

HERE = Path(__file__).parent.parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import athena
from modules.reporting import ReportGenerator, resolve_fix


FINDINGS = [
    {'type': 'Server-Side Template Injection (Jinja2/Twig)',
     'url': 'https://x.test/event?post=%7B%7B7%2A7%7D%7D',
     'severity': 'CRITICAL'},
    {'type': 'XPath Injection (Boolean bypass)',
     'url': 'https://x.test/search', 'severity': 'HIGH'},
    {'type': 'LDAP Injection (OR injection)',
     'url': 'https://x.test/login', 'severity': 'HIGH'},
    {'type': 'LDAP Injection (Filter injection)',
     'url': 'https://x.test/login', 'severity': 'HIGH'},
    {'type': 'Directory Listing Enabled',
     'url': 'https://x.test/uploads/', 'severity': 'HIGH'},
    {'type': 'Directory Listing',
     'url': 'https://x.test/backup/', 'severity': 'MEDIUM'},
    {'type': 'Missing Security Headers',
     'url': 'https://x.test/', 'severity': 'MEDIUM'},
    {'type': 'Potential CSRF Vulnerability',
     'url': 'https://x.test/contact', 'severity': 'MEDIUM'},
    {'type': 'Sensitive Comment', 'url': 'https://x.test/',
     'severity': 'LOW'},
    {'type': 'Sensitive Comment in Source',
     'url': 'https://x.test/about', 'severity': 'MEDIUM'},
]


def _recs(findings):
    return ReportGenerator().generate_recommendations(findings)


class TestEveryFindingGetsARealFix:
    @pytest.mark.parametrize('vtype', [f['type'] for f in FINDINGS])
    def test_no_vendor_guidance_placeholder(self, vtype):
        recs = _recs([{'type': vtype, 'severity': 'MEDIUM'}])
        assert len(recs) == 1
        text = recs[0]['recommendation']
        assert 'vendor guidance' not in text
        assert 'apply the fix' not in text
        assert len(text) > 60

    def test_report_has_no_placeholder_anywhere(self):
        report = ReportGenerator().generate_comprehensive_report({
            'target': 'https://x.test', 'vulnerabilities': FINDINGS,
            'discovery': {'urls': ['https://x.test/']}})
        audit = report['athena_security_audit']
        blob = str(audit['remediation_recommendations']) + str(
            audit['detailed_analysis'])
        assert 'vendor guidance' not in blob

    @pytest.mark.parametrize('vtype,needle', [
        ('Server-Side Template Injection (Jinja2/Twig)', 'Sandbox'),
        ('XPath Injection (Boolean bypass)', 'parameteris'),
        ('LDAP Injection (Filter injection)', 'RFC 4515'),
        ('NoSQL Injection (Operator injection)', 'operator'),
        ('SQL Injection (Boolean-based blind)', 'parameteris'),
        ('Potential CSRF Vulnerability', 'anti-CSRF'),
        ('Directory Listing Enabled', 'autoindex off'),
        ('Missing Security Headers', 'Strict-Transport-Security'),
    ])
    def test_fix_is_class_specific(self, vtype, needle):
        _, fix = resolve_fix(vtype)
        assert needle.lower() in fix.lower()


class TestConsolidation:
    def test_directory_listing_variants_collapse_to_one_entry(self):
        recs = _recs([{'type': 'Directory Listing Enabled',
                       'severity': 'HIGH'},
                      {'type': 'Directory Listing', 'severity': 'MEDIUM'}])
        assert [r['issue'] for r in recs] == ['Directory Listing']
        # worst severity of the class wins, timeline follows it
        assert recs[0]['severity'] == 'HIGH'
        assert recs[0]['timeline'] == 'Urgent'

    def test_sensitive_comment_variants_collapse_to_one_entry(self):
        recs = _recs([{'type': 'Sensitive Comment', 'severity': 'LOW'},
                      {'type': 'Sensitive Comment in Source',
                       'severity': 'MEDIUM'}])
        assert [r['issue'] for r in recs] == ['Sensitive Comment']
        assert recs[0]['severity'] == 'MEDIUM'

    def test_ldap_variants_collapse_to_one_entry(self):
        recs = _recs([{'type': 'LDAP Injection (OR injection)',
                       'severity': 'HIGH'},
                      {'type': 'LDAP Injection (Filter injection)',
                       'severity': 'HIGH'}])
        assert [r['issue'] for r in recs] == ['LDAP Injection']

    def test_full_report_is_consolidated(self):
        recs = _recs(FINDINGS)
        issues = [r['issue'] for r in recs]
        assert len(issues) == len(set(issues)), issues
        # 10 findings, 7 distinct weakness classes
        assert len(issues) == 7

    def test_sorted_highest_severity_first(self):
        assert [r['severity'] for r in _recs(FINDINGS)] == sorted(
            [r['severity'] for r in _recs(FINDINGS)],
            key=lambda s: ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO'].index(s))


class TestSeverityComesFromTheFinding:
    def test_table_severity_is_not_used(self):
        recs = _recs([{'type': 'SQL Injection', 'severity': 'LOW'}])
        assert recs[0]['severity'] == 'LOW'
        assert recs[0]['timeline'] == 'Scheduled'

    def test_missing_severity_defaults_to_medium(self):
        recs = _recs([{'type': 'SQL Injection'}])
        assert recs[0]['severity'] == 'MEDIUM'


class TestComplianceIsReadable:
    def _audit(self, vulns=None):
        report = ReportGenerator().generate_comprehensive_report({
            'target': 'https://x.test', 'vulnerabilities': vulns or [],
            'discovery': {'urls': ['https://x.test/']}})
        return report['athena_security_audit']

    def test_each_framework_explains_itself(self):
        for node in self._audit(FINDINGS)['compliance_audit'].values():
            assert node['status'] in ('NON-COMPLIANT', 'FAIL', 'NOT_ASSESSED')
            assert node['standard']
            assert node['scope']
            assert node['what_this_means']
            assert node['next_steps']
            # training wording: what the status word means + a sentence a
            # trainee can repeat back to a client
            assert node['status_explained']
            assert node['in_plain_words']

    def test_gdpr_entry_names_the_clause_the_url_and_the_fix(self):
        node = self._audit(FINDINGS)['compliance_audit']['gdpr_assessment']
        assert node['status'] == 'NON-COMPLIANT'
        joined = ' '.join(node['findings'])
        assert 'Art. 32' in joined
        assert 'https://x.test/login' in joined
        # the mapped finding carries its fix, not an accusation
        assert 'RFC 4515' in joined

    def test_html_block_is_rendered_not_dumped(self):
        html_out = athena._generate_html_report(self._audit(FINDINGS))
        assert 'What this means' in html_out
        assert 'Steps to take' in html_out
        assert 'In plain words' in html_out
        assert 'Status explained' in html_out
        assert '"gdpr_assessment"' not in html_out
        assert 'not</strong> a certification' in html_out

    def test_status_semantics_unchanged(self):
        clean = self._audit()['compliance_audit']
        assert clean['gdpr_assessment']['status'] == 'NOT_ASSESSED'
        assert clean['pci_dss_assessment']['status'] == 'NOT_ASSESSED'
        sqli = self._audit([{'type': 'SQL Injection',
                             'url': 'https://x.test/?id=1',
                             'severity': 'CRITICAL'}])['compliance_audit']
        assert sqli['pci_dss_assessment']['status'] == 'FAIL'


class TestStepsAreFollowable:
    def test_fix_splits_into_ordered_steps(self):
        steps = _recs(FINDINGS)[0]['steps']
        assert len(steps) >= 3
        assert all(s.endswith(('.', '!', '?')) for s in steps)
        # first steps change something, the last one re-tests it
        assert steps[-1] != steps[0]

    def test_every_kb_entry_splits_without_stubs(self):
        from modules.reporting import FIX_KB, fix_steps, is_verify_step
        for match_key, _issue, fix in FIX_KB:
            steps = fix_steps(fix)
            assert len(steps) >= 2, match_key
            for step in steps:
                # a fragment may only be short when it is the re-test step
                assert len(step) >= 24 or is_verify_step(step), match_key
            # every fix ends with the probe that proves it worked
            assert is_verify_step(steps[-1]), match_key

    def test_abbreviations_and_clauses_never_split(self):
        from modules.reporting import fix_steps
        # "e.g." and clause numbers must not break a step in half
        steps = fix_steps('Turn off indexes, e.g. "Options -Indexes" on '
                          'Apache. Re-request the directory to confirm it '
                          'returns 403.')
        assert len(steps) == 2
        assert steps[0].startswith('Turn off indexes')

    def test_report_carries_the_proof_line_separately(self):
        report = ReportGenerator().generate_comprehensive_report({
            'target': 'https://x.test', 'vulnerabilities': FINDINGS,
            'discovery': {'urls': ['https://x.test/']}})
        vulns = report['athena_security_audit']['detailed_analysis']
        for vtype, node in vulns.items():
            steps, proof = athena.split_fix_steps(node['remediation_steps'])
            assert proof or len(node['remediation_steps']) <= 1, vtype
            assert ' '.join(node['remediation_steps']) == \
                ' '.join(str(node['remediation']).split())

    def test_html_renders_a_numbered_checklist_and_the_proof(self):
        report = ReportGenerator().generate_comprehensive_report({
            'target': 'https://x.test', 'vulnerabilities': FINDINGS,
            'discovery': {'urls': ['https://x.test/']}})
        html_out = athena._generate_html_report(report)
        assert 'Fix - do this in order:' in html_out
        assert 'Proof the fix worked:' in html_out
        assert 'do this in order' in html_out  # training intro
        assert html_out.count('<ol class="fix-steps">') >= 3


class TestNoOperatorLeakInReports:
    def test_html_has_no_home_directory(self):
        report = ReportGenerator().generate_comprehensive_report({
            'target': 'https://x.test',
            'vulnerabilities': FINDINGS + [
                {'type': 'SQL Injection', 'url': 'https://x.test/?id=1',
                 'severity': 'CRITICAL',
                 'evidence': 'binary=C:\\Users\\SomeUser\\tools\\sqlmap.py'}],
            'discovery': {'urls': ['https://x.test/']}})
        html_out = athena._generate_html_report(report)
        assert 'C:\\Users\\SomeUser' not in html_out
        assert '~' in html_out  # the path survives, just anonymised

    def test_json_and_csv_exports_are_masked(self, tmp_path):
        from modules.reporting import mask_paths
        import json as _json
        rg = ReportGenerator()
        results = {'target': 'https://x.test',
                   'vulnerabilities': [{'type': 'XSS',
                                        'url': 'https://x.test/?q=1',
                                        'severity': 'HIGH',
                                        'evidence': 'in /home/SomeUser/app'}]}
        out = tmp_path / 'r.json'
        rg.export_to_json(results, str(out))
        assert '/home/SomeUser' not in _json.loads(out.read_text())[
            'vulnerabilities'][0]['evidence']
        assert mask_paths('/home/SomeUser/app') == '~/app'
        assert mask_paths('plain text, no path') == 'plain text, no path'


class TestBrandingIsAthena:
    def test_recon_pack_flags_prefer_athena_names(self, monkeypatch, capsys):
        import sys as _sys
        monkeypatch.setattr(_sys, 'argv', ['athena.py', '--help'])
        with pytest.raises(SystemExit):
            athena.parse_args()
        out = capsys.readouterr().out
        assert 'Athena recon pack' in out
        assert 'Omega recon pack' not in out

    @pytest.mark.parametrize('flag,attr,value', [
        ('--no-recon-pack', 'no_omega', True),
        ('--no-omega', 'no_omega', True),
        ('--recon-tools', 'omega_tools', 'vhost'),
        ('--omega-tools', 'omega_tools', 'vhost'),
    ])
    def test_both_flag_spellings_work(self, monkeypatch, flag, attr, value):
        import sys as _sys
        argv = ['athena.py', '-t', 'https://x.test', flag]
        if flag in ('--recon-tools', '--omega-tools'):
            argv += [value]
            value = 'vhost'
        monkeypatch.setattr(_sys, 'argv', argv)
        assert getattr(athena.parse_args(), attr) == value

    def test_no_omega_wording_in_html_report(self):
        report = ReportGenerator().generate_comprehensive_report({
            'target': 'https://x.test',
            'vulnerabilities': [{'type': 'hidden-vhost',
                                 'url': 'https://x.test/',
                                 'severity': 'LOW',
                                 'source': 'athena_vhost',
                                 'description': 'Athena vhost finding'}],
            'discovery': {'urls': ['https://x.test/']}})
        html_out = athena._generate_html_report(report)
        assert 'Athena vhost finding' in html_out
        assert 'Omega vhost finding' not in html_out
        assert 'omega' not in html_out.lower()


class TestReconClassGetsARealFix:
    """2026-10-23 report review: recon/CDN/TLS classes fell through to the
    GENERIC_FIX input-hardening text ("constrain this input..." under an MX
    record or a Varnish purge), and the Firebase rows got the login/MFA
    fix.  Every one of them must now resolve to something a pentester can
    actually do."""

    @pytest.mark.parametrize('vtype,needle', [
        ('Varnish Unauthenticated Cache Purge', 'PURGE'),
        ('Fastly CDN Debug Headers Exposure', 'Fastly-Debug'),
        ('TLS Version - Detect', 'TLS 1.2'),
        ('robots.txt file', 'Disallow'),
        ('robots.txt endpoint prober', 'Disallow'),
        ('Allowed Options Method', 'OPTIONS probe'),
        ('RDAP WHOIS', 'privacy'),
        ('hidden-vhost', 'unknown Host'),
        ('Firebase Authentication - Fingerprint', 'firebaseio.com'),
        ('Google Firebase DB URL Finder', 'firebaseio.com'),
    ])
    def test_not_the_generic_fallback(self, vtype, needle):
        _, fix = resolve_fix(vtype)
        from modules.reporting import GENERIC_FIX
        assert fix != GENERIC_FIX
        assert needle.lower() in fix.lower()

    def test_firebase_beats_the_broad_authentication_entry(self):
        # "Firebase Authentication - Fingerprint" contains "authentication"
        # and used to inherit the MFA/login fix.
        issue, _ = resolve_fix('Firebase Authentication - Fingerprint')
        assert issue == 'Firebase Exposure'

    @pytest.mark.parametrize('vtype', [
        'MX Record Detection',
        'NS Record Detection',
        'Detect SSL Certificate Issuer',
        'SSL DNS Names',
        'Wappalyzer Technology Detection',
    ])
    def test_observations_get_an_honest_advisory(self, vtype):
        from modules.reporting import GENERIC_FIX, OBSERVATION_FIX
        issue, fix = resolve_fix(vtype)
        assert issue == vtype
        assert fix == OBSERVATION_FIX
        assert fix != GENERIC_FIX
        assert 'not a vulnerability' in fix
        assert 'nothing to patch' in fix

    def test_observation_advisory_is_a_followable_checklist(self):
        from modules.reporting import OBSERVATION_FIX, fix_steps, is_verify_step
        steps = fix_steps(OBSERVATION_FIX)
        assert len(steps) >= 2
        assert is_verify_step(steps[-1])

    def test_unknown_classes_still_get_the_actionable_fallback(self):
        from modules.reporting import GENERIC_FIX
        _, fix = resolve_fix('Brand New Class Athena Has Never Seen')
        assert fix == GENERIC_FIX

    def test_inconclusive_note_never_denies_what_the_page_shows(self):
        # The note sits inside a visible class card - it must not claim the
        # row is "not listed as findings" while listing it.
        src = (HERE / 'athena.py').read_text(encoding='utf-8')
        assert 'not listed as findings' not in src
        assert 'unverified leads, never confirmed findings' in src
