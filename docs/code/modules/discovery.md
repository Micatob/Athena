<!-- GENERATED FILE - DO NOT EDIT BY HAND.
     Regenerate: python scripts/gen_module_docs.py
     Verify:     python scripts/gen_module_docs.py --check -->

# `modules/discovery.py`

> _(no module docstring - consider adding one)_

| Stat | Value |
|---|---|
| Source | `modules/discovery.py` |
| Lines | 3059 (2523 non-blank) |
| SHA-256 | `84183c46d11f8bf5e4fd0b15d8f64a58314c548bc9e735543e1b5c1f0f69948b` |
| Classes | 1 |
| Module functions | 1 |
| Public methods | 14 |

## Athena-internal imports

- `modules.console`
- `modules.framework_config`
- `modules.hidden_asset_scanner`

## Classes

### `DiscoveryModule` (line 53)

| Method | Signature | Summary |
|---|---|---|
| `close` | `async def close(self) -> None` |  |
| `run` | `async def run(self, target: str, stages: Optional[Sequence[str]]=None) -> Dict[str, Any]` | Run discovery ``stages`` selects a subset of :attr:`ALL_STAGES`; ``None`` runs everything. Selecting a subset keeps the report's asset inventory honest without paying for the heavy wordlist-driven phases |
| `crawl_urls` | `async def crawl_urls(self, base_url: str) -> None` | Advanced crawling with recursive discovery, form detection, HTML comment extraction, and script bundle parsing |
| `enumerate_subdomains` | `async def enumerate_subdomains(self, target: str) -> None` | Comprehensive subdomain enumeration with DNS and HTTP verification |
| `scan_ports` | `async def scan_ports(self, target: str) -> List[int]` | Port scanning using thread-pool TCP connects (reliable on all platforms) |
| `detect_technologies` | `async def detect_technologies(self, target: str) -> None` | Advanced technology detection using headers, cookies, content, and well-known paths |
| `find_hidden_directories` | `async def find_hidden_directories(self, target: str) -> None` | Aggressive directory and file enumeration with AI-enhanced validation Uses massive wordlists, smart dedup, SPA-aware validation, and AI to analyze responses and discover hidden attack surface |
| `harvest_directory_listings` | `async def harvest_directory_listings(self, target: str, max_listings: int=3) -> Dict[str, Any]` | Fetch open directory listings, parse their file lists, then prove what is really there: direct-fetch sensitive files (.sql/.zip/.env...) and probe backup copies (``file.bak``, ``file~``, ``file.swp``) of listed source ... |
| `analyze_dns_records` | `async def analyze_dns_records(self, target: str) -> Dict[str, Any]` | Analyze DNS records: MX, TXT (SPF/DKIM/DMARC), NS, A, AAAA for security assessment |
| `check_tls_certificate` | `async def check_tls_certificate(self, target: str) -> Dict[str, Any]` | Check TLS certificate details: issuer, subject, expiry, SANs, and weak ciphers |
| `discover_security_endpoints` | `async def discover_security_endpoints(self, target: str) -> List[Dict[str, Any]]` | Discover security-related endpoints and well-known resources |
| `discover_admin_panels` | `async def discover_admin_panels(self, target: str) -> List[Dict[str, Any]]` | Discover admin panels, cPanel, webmail, and other high-value login targets |
| `harvest_emails` | `async def harvest_emails(self, target: str, urls: List[str]) -> List[Dict[str, Any]]` | Extract email addresses from web pages |
| `scan_ports_advanced` | `async def scan_ports_advanced(self, target: str, scan_types: List[str]=None, ports: List[int]=None, top_ports: str='1000', concurrent: int=200, rate_limit: float=1000, jitter: float=0) -> Dict[str, Any]` | Advanced port scanning with multiple scan types |

## Module functions

| Function | Signature | Summary |
|---|---|---|
| `resolve_host` | `async def resolve_host(domain: str, attempts: int=DNS_LOOKUP_ATTEMPTS) -> str` | Resolve ``domain`` with retries A single transient ``getaddrinfo`` failure used to abort the port scan, the crawl and the subdomain stage at once while the run still reported success - one flaky resolver answer silently ... |
