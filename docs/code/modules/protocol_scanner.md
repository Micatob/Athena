<!-- GENERATED FILE - DO NOT EDIT BY HAND.
     Regenerate: python scripts/gen_module_docs.py
     Verify:     python scripts/gen_module_docs.py --check -->

# `modules/protocol_scanner.py`

> _(no module docstring - consider adding one)_

| Stat | Value |
|---|---|
| Source | `modules/protocol_scanner.py` |
| Lines | 1063 (942 non-blank) |
| SHA-256 | `9a4da69a4665633120657f345a9aea5b1e273c3cd1599c59450f79e656575f3a` |
| Classes | 16 |
| Module functions | 1 |
| Public methods | 19 |

## Classes

### `ServiceCredential` (line 15)

### `SMBEnumerator` (line 46)

| Method | Signature | Summary |
|---|---|---|
| `enumerate` | `async def enumerate(self, host: str, port: int=445) -> Dict[str, Any]` |  |
| `check_guest_access` | `async def check_guest_access(self, host: str, port: int=445) -> bool` |  |

### `SNMPEnumerator` (line 102)

| Method | Signature | Summary |
|---|---|---|
| `enumerate` | `async def enumerate(self, host: str, port: int=161) -> Dict[str, Any]` |  |

### `SMTPEnumerator` (line 175)

| Method | Signature | Summary |
|---|---|---|
| `enumerate` | `async def enumerate(self, host: str, port: int=25) -> Dict[str, Any]` |  |

### `POP3Enumerator` (line 222)

| Method | Signature | Summary |
|---|---|---|
| `enumerate` | `async def enumerate(self, host: str, port: int=110) -> Dict[str, Any]` |  |

### `IMAPEnumerator` (line 258)

| Method | Signature | Summary |
|---|---|---|
| `enumerate` | `async def enumerate(self, host: str, port: int=143) -> Dict[str, Any]` |  |

### `FTPBruteforcer` (line 289)

| Method | Signature | Summary |
|---|---|---|
| `check_anonymous` | `async def check_anonymous(self, host: str, port: int=21) -> bool` |  |
| `try_login` | `async def try_login(self, host: str, port: int, username: str, password: str) -> bool` |  |

### `SSHBruteforcer` (line 328)

| Method | Signature | Summary |
|---|---|---|
| `try_login` | `async def try_login(self, host: str, port: int, username: str, password: str) -> bool` |  |
| `get_banner` | `async def get_banner(self, host: str, port: int=22) -> Optional[str]` |  |

### `MySQLBruteforcer` (line 367)

| Method | Signature | Summary |
|---|---|---|
| `try_login` | `async def try_login(self, host: str, port: int, username: str, password: str) -> bool` |  |

### `PostgreSQLBruteforcer` (line 394)

| Method | Signature | Summary |
|---|---|---|
| `try_login` | `async def try_login(self, host: str, port: int, username: str, password: str) -> bool` |  |

### `MSSQLBruteforcer` (line 424)

| Method | Signature | Summary |
|---|---|---|
| `try_login` | `async def try_login(self, host: str, port: int, username: str, password: str) -> bool` |  |

### `RedisBruteforcer` (line 452)

| Method | Signature | Summary |
|---|---|---|
| `try_auth` | `async def try_auth(self, host: str, port: int, password: str) -> bool` |  |

### `SMTPBruteforcer` (line 474)

SMTP AUTH (PLAIN/LOGIN) with STARTTLS + implicit-TLS awareness Plain bruteforce without TLS fails on every modern server (it refuses AUTH over cleartext) — this class upgrades via STARTTLS when offered, wraps ...

| Method | Signature | Summary |
|---|---|---|
| `try_login` | `async def try_login(self, host: str, port: int, username: str, password: str) -> bool` |  |

### `POP3Bruteforcer` (line 546)

POP3 USER/PASS with STLS + implicit-TLS awareness

| Method | Signature | Summary |
|---|---|---|
| `try_login` | `async def try_login(self, host: str, port: int, username: str, password: str) -> bool` |  |

### `IMAPBruteforcer` (line 607)

IMAP LOGIN with STARTTLS + implicit-TLS awareness

| Method | Signature | Summary |
|---|---|---|
| `try_login` | `async def try_login(self, host: str, port: int, username: str, password: str) -> bool` |  |

### `ServiceBruteforcer` (line 745)

| Method | Signature | Summary |
|---|---|---|
| `bruteforce_service` | `async def bruteforce_service(self, host: str, port: int, service: str, usernames: List[str], passwords: List[str]) -> List[ServiceCredential]` |  |
| `check_anonymous` | `async def check_anonymous(self, host: str, port: int, service: str) -> Dict[str, Any]` | Public wrapper for the pre-bruteforce anonymous probe |

## Module functions

| Function | Signature | Summary |
|---|---|---|
| `check_anonymous_access` | `async def check_anonymous_access(host: str, port: int, service: str, timeout: int=8) -> Dict[str, Any]` | Probe anonymous / no-auth access BEFORE bruteforce. Never raises |
