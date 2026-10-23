<!-- GENERATED FILE - DO NOT EDIT BY HAND.
     Regenerate: python scripts/gen_module_docs.py
     Verify:     python scripts/gen_module_docs.py --check -->

# `tests/test_discovery.py`

> tests/test_discovery.py – Unit tests for DiscoveryModule Covers: * _extract_version_pattern for various version string formats * _extract_version_from_url for script/CSS URL version extraction * _guess_port_service ...

| Stat | Value |
|---|---|
| Source | `tests/test_discovery.py` |
| Lines | 642 (437 non-blank) |
| SHA-256 | `2d39f24e7b077ac007752faf7a07a0bfa7fc39daff1de3ca48bc6384b8174443` |
| Classes | 14 |
| Module functions | 1 |
| Public methods | 76 |

## Athena-internal imports

- `modules.discovery`

## Classes

### `TestExtractVersionPattern` (line 50)

| Method | Signature | Summary |
|---|---|---|
| `test_apache` | `def test_apache(self, discovery)` |  |
| `test_nginx` | `def test_nginx(self, discovery)` |  |
| `test_php` | `def test_php(self, discovery)` |  |
| `test_plain_name_no_version` | `def test_plain_name_no_version(self, discovery)` |  |
| `test_name_map_case_insensitive` | `def test_name_map_case_insensitive(self, discovery)` |  |
| `test_version_with_hyphen_prerelease` | `def test_version_with_hyphen_prerelease(self, discovery)` |  |
| `test_empty_string` | `def test_empty_string(self, discovery)` |  |
| `test_whitespace_only` | `def test_whitespace_only(self, discovery)` |  |
| `test_triple_digit_version` | `def test_triple_digit_version(self, discovery)` |  |
| `test_double_digit_version` | `def test_double_digit_version(self, discovery)` |  |

### `TestExtractVersionFromURL` (line 108)

| Method | Signature | Summary |
|---|---|---|
| `test_jquery` | `def test_jquery(self, discovery)` |  |
| `test_bootstrap` | `def test_bootstrap(self, discovery)` |  |
| `test_vue` | `def test_vue(self, discovery)` |  |
| `test_react` | `def test_react(self, discovery)` |  |
| `test_angular` | `def test_angular(self, discovery)` |  |
| `test_multiple_matches` | `def test_multiple_matches(self, discovery)` |  |
| `test_no_match` | `def test_no_match(self, discovery)` |  |
| `test_case_insensitive` | `def test_case_insensitive(self, discovery)` |  |

### `TestGuessPortService` (line 149)

| Method | Signature | Summary |
|---|---|---|
| `test_ssh` | `def test_ssh(self, discovery)` |  |
| `test_http` | `def test_http(self, discovery)` |  |
| `test_https` | `def test_https(self, discovery)` |  |
| `test_mysql` | `def test_mysql(self, discovery)` |  |
| `test_unknown_port` | `def test_unknown_port(self, discovery)` |  |
| `test_redis` | `def test_redis(self, discovery)` |  |

### `TestIsCommentLibraryNoise` (line 175)

| Method | Signature | Summary |
|---|---|---|
| `test_license_text_is_noise` | `def test_license_text_is_noise(self, discovery)` |  |
| `test_copyright_is_noise` | `def test_copyright_is_noise(self, discovery)` |  |
| `test_minifier_boilerplate_is_noise` | `def test_minifier_boilerplate_is_noise(self, discovery)` |  |
| `test_eslint_directive_is_noise` | `def test_eslint_directive_is_noise(self, discovery)` |  |
| `test_short_single_word_is_noise` | `def test_short_single_word_is_noise(self, discovery)` |  |
| `test_long_comments_are_noise` | `def test_long_comments_are_noise(self, discovery)` |  |
| `test_jsdoc_style_is_noise` | `def test_jsdoc_style_is_noise(self, discovery)` |  |
| `test_meaningful_todo_is_not_noise` | `def test_meaningful_todo_is_not_noise(self, discovery)` |  |
| `test_todo_password_is_not_noise` | `def test_todo_password_is_not_noise(self, discovery)` |  |
| `test_fixme_bypass_is_not_noise` | `def test_fixme_bypass_is_not_noise(self, discovery)` |  |

### `TestSecretPatterns` (line 214)

| Method | Signature | Summary |
|---|---|---|
| `test_aws_access_key` | `def test_aws_access_key(self, discovery)` |  |
| `test_aws_secret_key` | `def test_aws_secret_key(self, discovery)` |  |
| `test_github_token` | `def test_github_token(self, discovery)` |  |
| `test_stripe_api_key` | `def test_stripe_api_key(self, discovery)` |  |
| `test_database_connection_string` | `def test_database_connection_string(self, discovery)` |  |
| `test_private_key_header` | `def test_private_key_header(self, discovery)` |  |
| `test_generic_credential` | `def test_generic_credential(self, discovery)` |  |

### `TestAddTech` (line 251)

| Method | Signature | Summary |
|---|---|---|
| `test_add_tech_adds_to_set` | `def test_add_tech_adds_to_set(self, discovery)` |  |
| `test_add_tech_tracks_confidence` | `def test_add_tech_tracks_confidence(self, discovery)` |  |
| `test_add_tech_default_confidence` | `def test_add_tech_default_confidence(self, discovery)` |  |
| `test_add_tech_max_confidence` | `def test_add_tech_max_confidence(self, discovery)` |  |
| `test_add_versioned_tech_base_and_versioned` | `def test_add_versioned_tech_base_and_versioned(self, discovery)` |  |
| `test_add_versioned_tech_no_version` | `def test_add_versioned_tech_no_version(self, discovery)` |  |
| `test_add_versioned_tech_confidence` | `def test_add_versioned_tech_confidence(self, discovery)` |  |

### `TestSanitizeTechnologies` (line 291)

| Method | Signature | Summary |
|---|---|---|
| `test_removes_html_tags` | `async def test_removes_html_tags(self, discovery)` |  |
| `test_removes_single_character` | `async def test_removes_single_character(self, discovery)` |  |
| `test_removes_html_comment_start` | `async def test_removes_html_comment_start(self, discovery)` |  |
| `test_removes_curly_bracket_start` | `async def test_removes_curly_bracket_start(self, discovery)` |  |
| `test_removes_bracket_start` | `async def test_removes_bracket_start(self, discovery)` |  |
| `test_empty_set` | `async def test_empty_set(self, discovery)` |  |

### `TestAnalyzeDNSRecords` (line 335)

DNS record analysis must return structured info and security assessments.

| Method | Signature | Summary |
|---|---|---|
| `test_dns_a_records_populated` | `async def test_dns_a_records_populated(self, discovery)` |  |
| `test_dns_no_dnspython_fallback` | `async def test_dns_no_dnspython_fallback(self, discovery)` |  |
| `test_dns_detects_cloudflare_cdn` | `async def test_dns_detects_cloudflare_cdn(self, discovery)` |  |
| `test_dns_detects_aws_hosting` | `async def test_dns_detects_aws_hosting(self, discovery)` |  |

### `TestCheckTLSCertificate` (line 371)

TLS certificate check must return domain and parse cert details.

| Method | Signature | Summary |
|---|---|---|
| `test_tls_returns_domain_on_failure` | `async def test_tls_returns_domain_on_failure(self, discovery)` |  |
| `test_tls_parses_subject_and_sans` | `async def test_tls_parses_subject_and_sans(self, discovery)` |  |
| `test_tls_reports_weak_version` | `async def test_tls_reports_weak_version(self, discovery)` |  |
| `test_tls_detects_wildcard_cert` | `async def test_tls_detects_wildcard_cert(self, discovery)` |  |

### `TestDiscoverSecurityEndpoints` (line 446)

Security endpoint discovery must find well-known resources.

| Method | Signature | Summary |
|---|---|---|
| `test_discover_security_endpoints_finds_robots_txt` | `async def test_discover_security_endpoints_finds_robots_txt(self, discovery)` |  |
| `test_discover_security_endpoints_skips_404` | `async def test_discover_security_endpoints_skips_404(self, discovery)` |  |
| `test_discover_security_endpoints_returns_content_length` | `async def test_discover_security_endpoints_returns_content_length(self, discovery)` |  |

### `TestResolveHost` (line 490)

A transient resolver failure must not abort the whole scan.

| Method | Signature | Summary |
|---|---|---|
| `test_retries_then_succeeds` | `def test_retries_then_succeeds(self, monkeypatch)` |  |
| `test_gives_up_after_all_attempts` | `def test_gives_up_after_all_attempts(self, monkeypatch)` |  |

### `TestCatchallPanelFilter` (line 546)

A 200 panel whose body is byte-identical to a guaranteed-missing path is the site's catch-all page, not a panel (the 2026-10-23 live report listed 50 "panels" - /grafana/login, /kibana, ... - on a plain cPanel host ...

| Method | Signature | Summary |
|---|---|---|
| `test_drops_200_panels_identical_to_the_baseline` | `def test_drops_200_panels_identical_to_the_baseline(self)` |  |
| `test_without_a_readable_baseline_everything_is_kept` | `def test_without_a_readable_baseline_everything_is_kept(self)` |  |
| `test_a_redirect_matching_the_baseline_is_still_kept` | `def test_a_redirect_matching_the_baseline_is_still_kept(self)` |  |

### `TestTechnologyVersionGuards` (line 574)

JSON keys and HTML fragments are not product names: '"latitude": 6.5244' from a map config became a "technology" (confidence 3) in the 2026-10-23 live report because the version.txt line parser accepted a quoted JSON ...

| Method | Signature | Summary |
|---|---|---|
| `test_quoted_json_key_line_yields_no_version` | `def test_quoted_json_key_line_yields_no_version(self)` |  |
| `test_unquoted_json_key_line_yields_no_version` | `def test_unquoted_json_key_line_yields_no_version(self)` |  |
| `test_html_fragment_line_yields_no_version` | `def test_html_fragment_line_yields_no_version(self)` |  |
| `test_real_version_strings_still_parse` | `def test_real_version_strings_still_parse(self)` |  |

### `TestTechProbeCatchallGuard` (line 599)

version.txt/robots.txt/wp-json probes on a catch-all host answer with the site root itself; fingerprinting that page invents technologies (fake WordPress/PHP/Node from the expected_tech fallback and content regexes).  ...

| Method | Signature | Summary |
|---|---|---|
| `test_catchall_version_txt_is_not_fingerprinted` | `def test_catchall_version_txt_is_not_fingerprinted(self)` |  |
| `test_real_version_txt_is_still_fingerprinted` | `def test_real_version_txt_is_still_fingerprinted(self)` |  |

## Module functions

| Function | Signature | Summary |
|---|---|---|
| `discovery` | `def discovery()` |  |
