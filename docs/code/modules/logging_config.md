<!-- GENERATED FILE - DO NOT EDIT BY HAND.
     Regenerate: python scripts/gen_module_docs.py
     Verify:     python scripts/gen_module_docs.py --check -->

# `modules/logging_config.py`

> Logging Configuration – Athena Security Suite Provides: * ``setup_logging()``    – configure the root logger with file + console handlers * ``AuditLogger``        – structured GDPR/PCI compliance audit trail * ...

| Stat | Value |
|---|---|
| Source | `modules/logging_config.py` |
| Lines | 572 (412 non-blank) |
| SHA-256 | `6da34a420f6bc3802e82d475ad410700a28a3aaf381aed6fc6bf7ea30696635d` |
| Classes | 6 |
| Module functions | 2 |
| Public methods | 12 |

## Athena-internal imports

- `modules.framework_config`

## Classes

### `SilentProbeFilter` (line 41)

**Bases:** `logging.Filter`

Suppress routine network-probe noise while keeping genuine errors visible.

| Method | Signature | Summary |
|---|---|---|
| `filter` | `def filter(self, record: logging.LogRecord) -> bool` |  |

### `ColoredFormatter` (line 91)

**Bases:** `logging.Formatter`

ANSI-coloured log records for the console handler.

| Method | Signature | Summary |
|---|---|---|
| `format` | `def format(self, record: logging.LogRecord) -> str` |  |

### `SafeRotatingFileHandler` (line 111)

**Bases:** `logging.handlers.RotatingFileHandler`

RotatingFileHandler that never crashes the app when rollover fails.

| Method | Signature | Summary |
|---|---|---|
| `doRollover` | `def doRollover(self) -> None` |  |

### `_JSONLineFormatter` (line 134)

**Bases:** `logging.Formatter`

Emit each log record as a single-line JSON object (JSON-L format).

| Method | Signature | Summary |
|---|---|---|
| `format` | `def format(self, record: logging.LogRecord) -> str` |  |

### `AuditLogger` (line 241)

Structured compliance audit trail for GDPR and PCI DSS requirements.

| Method | Signature | Summary |
|---|---|---|
| `log_action` | `def log_action(self, user: str, action: str, target: str, status: str, details: str='') -> None` | Record a general security-relevant action. |
| `log_operation` | `def log_operation(self, operator: str, action: str, target: str, result: str, engagement_id: str='', module: str='core', authorization_decision: str='', scope_decision: str='', evidence_ref: str='', details: str='') -> None` | Record a security-relevant operation with the full audit schema. |
| `read_trail` | `def read_trail(self, limit: Optional[int]=None, action: str='') -> List[Dict[str, Any]]` | Read back recorded audit events (newest last). |
| `log_data_access` | `def log_data_access(self, user: str, data_type: str, target: str, legal_basis: str, purpose: str='') -> None` | Record a personal data access event (GDPR Art. 6 / Art. 30). |
| `log_consent` | `def log_consent(self, user: str, target: str, scope: str, consent_type: str, granted: bool) -> None` | Record a GDPR consent grant or withdrawal (GDPR Art. 7). |
| `log_scope_change` | `def log_scope_change(self, user: str, old_scope: str, new_scope: str, justification: str) -> None` | Record a change in authorisation scope (GDPR Art. 5 / PCI DSS Req 10.2.5). |
| `log_pci_event` | `def log_pci_event(self, actor: str, card_system: str, action: str, outcome: str, details: str='') -> None` | Record a PCI DSS Requirement 10 audit event. |

### `_AuditFormatter` (line 530)

**Bases:** `logging.Formatter`

Pass-through formatter – audit records are already JSON strings.

| Method | Signature | Summary |
|---|---|---|
| `format` | `def format(self, record: logging.LogRecord) -> str` |  |

## Module functions

| Function | Signature | Summary |
|---|---|---|
| `setup_logging` | `def setup_logging(log_file: str='aethelred.log', stealth_mode: bool=True) -> None` | Configure the root logger with file, console, and structured JSON-L handlers. |
| `audit_operation` | `def audit_operation(audit, operator: str, action: str, target: str, result: str, **fields: Any) -> None` | Emit a structured security-operation event through any audit backend. |
