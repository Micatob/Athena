<!-- GENERATED FILE - DO NOT EDIT BY HAND.
     Regenerate: python scripts/gen_module_docs.py
     Verify:     python scripts/gen_module_docs.py --check -->

# `modules/verification/oob.py`

> Out-of-band (OOB) callback verification For blind injection (SQLi / SSTI / LDAPi) the strongest possible proof is the target's server calling *us* back: a DNS lookup or HTTP request to a unique marker URL we control.  ...

| Stat | Value |
|---|---|
| Source | `modules/verification/oob.py` |
| Lines | 550 (435 non-blank) |
| SHA-256 | `ebc1497d8535aa316a2112585e420932b2ddb97f8cb85e7a3ca8c85795e40188` |
| Classes | 7 |
| Module functions | 6 |
| Public methods | 19 |

## Classes

### `OOBConfig` (line 41)

### `OOBResult` (line 61)

### `OOBCollector` (line 68)

One callback channel.  Subclass per backend

| Method | Signature | Summary |
|---|---|---|
| `available` | `def available(self) -> bool` |  |
| `callback_url` | `def callback_url(self, token: str) -> str` |  |
| `poll` | `async def poll(self, token: str, timeout: float, interval: float=5.0) -> bool` |  |

### `LocalListenerCollector` (line 86)

**Bases:** `OOBCollector`

Loopback HTTP listener.  Only proves callbacks for local targets Binds 127.0.0.1 and records ``GET /hit/<token>``.  A public target can never reach it, so it is only selected when no routable collector exists - and then ...

| Method | Signature | Summary |
|---|---|---|
| `available` | `def available(self) -> bool` |  |
| `start` | `async def start(self) -> bool` |  |
| `stop` | `async def stop(self) -> None` |  |
| `callback_url` | `def callback_url(self, token: str) -> str` |  |
| `poll` | `async def poll(self, token: str, timeout: float, interval: float=5.0) -> bool` |  |

### `InteractshCollector` (line 175)

**Bases:** `OOBCollector`

interactsh OOB channel (requires the ``interactsh-client`` binary) Third-party by default (public interactsh server) - only selected with explicit opt-in.  Session lifecycle (register -> poll -> deregister) is driven ...

| Method | Signature | Summary |
|---|---|---|
| `available` | `def available(self) -> bool` |  |
| `start` | `async def start(self) -> bool` |  |
| `stop` | `async def stop(self) -> None` |  |
| `callback_url` | `def callback_url(self, token: str) -> str` |  |
| `poll` | `async def poll(self, token: str, timeout: float, interval: float=5.0) -> bool` |  |

### `WebhookSiteCollector` (line 275)

**Bases:** `OOBCollector`

webhook.site channel (operator pre-creates the URL) Set ``ATHENA_WEBHOOK_URL`` (or ``OOBConfig.webhook_url``) to a ``https://webhook.site/<uuid>`` URL.  Third-party: opt-in required Polling uses the public token API ...

| Method | Signature | Summary |
|---|---|---|
| `available` | `def available(self) -> bool` |  |
| `callback_url` | `def callback_url(self, token: str) -> str` |  |
| `poll` | `async def poll(self, token: str, timeout: float, interval: float=5.0) -> bool` |  |

### `CustomDomainCollector` (line 336)

**Bases:** `OOBCollector`

Operator-owned domain (their own DNS-log / HTTP-log infrastructure) Marker: ``<token>.oob.<domain>``.  Polling needs ``ATHENA_OOB_POLL_URL`` (or ``OOBConfig.poll_url``) with a ``{token}`` placeholder returning a JSON ...

| Method | Signature | Summary |
|---|---|---|
| `available` | `def available(self) -> bool` |  |
| `callback_url` | `def callback_url(self, token: str) -> str` |  |
| `poll` | `async def poll(self, token: str, timeout: float, interval: float=5.0) -> bool` |  |

## Module functions

| Function | Signature | Summary |
|---|---|---|
| `select_collectors` | `def select_collectors(config: OOBConfig) -> List[OOBCollector]` | Build the usable collector list for ``config`` Order: operator-owned first, third-party only with opt-in, local listener last (loopback can only prove local targets) |
| `new_token` | `def new_token() -> str` |  |
| `attempt_oob` | `async def attempt_oob(inject: Inject, config: OOBConfig, token: str='') -> OOBResult` | Inject a marker URL and wait for the callback Tries each selected collector in order; the first callback wins ``inject`` returning False means the probe request itself never got through (network failure) - polling a ... |
| `sqli_oob_payloads` | `def sqli_oob_payloads(callback_host: str) -> List[str]` | MSSQL/MySQL DNS-exfil probes (no writes, no file reads of secrets) |
| `ssti_oob_payloads` | `def ssti_oob_payloads(callback_url: str) -> List[str]` | Template fetch probes for engines that support outbound includes |
| `ldap_oob_payloads` | `def ldap_oob_payloads(callback_host: str) -> List[str]` | LDAP search-filter probes referencing the marker host |
