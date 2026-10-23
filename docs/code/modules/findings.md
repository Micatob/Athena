<!-- GENERATED FILE - DO NOT EDIT BY HAND.
     Regenerate: python scripts/gen_module_docs.py
     Verify:     python scripts/gen_module_docs.py --check -->

# `modules/findings.py`

> Athena Findings, Evidence & Secret Handling Standardized finding lifecycle, evidence objects with integrity metadata, and conservative secret redaction

| Stat | Value |
|---|---|
| Source | `modules/findings.py` |
| Lines | 783 (643 non-blank) |
| SHA-256 | `a31214128996d2e9beb3ea4b9a46b0a4dd2b46cc7ec169cb5bff0360ece91447` |
| Classes | 10 |
| Module functions | 3 |
| Public methods | 28 |

## Classes

### `FindingState` (line 35)

**Bases:** `Enum`

### `EvidenceKind` (line 78)

**Bases:** `Enum`

### `ValidationState` (line 90)

**Bases:** `Enum`

### `AssessmentStage` (line 97)

**Bases:** `Enum`

Athena's five assessment concepts (kept strictly separate) A finding must never skip ahead solely because of a hypothesis: an AI-generated or automated hypothesis is *detection* at best and only becomes *validation* ...

### `Evidence` (line 126)

One reproducible observation supporting a finding

| Method | Signature | Summary |
|---|---|---|
| `finalize` | `def finalize(self, artifact: Optional[bytes]=None) -> 'Evidence'` | Compute integrity metadata (and artifact hash when supplied) |
| `to_dict` | `def to_dict(self) -> Dict[str, Any]` |  |
| `from_dict` | `def from_dict(cls, data: Dict[str, Any]) -> 'Evidence'` |  |

### `EvidenceStore` (line 197)

Stores structured evidence and raw artifacts on disk Layout::

| Method | Signature | Summary |
|---|---|---|
| `add` | `def add(self, evidence: Evidence, artifact: Optional[bytes]=None, artifact_name: str='') -> Evidence` | Register evidence; persist artifact bytes when provided |
| `get` | `def get(self, evidence_id: str) -> Optional[Evidence]` |  |
| `list` | `def list(self, engagement_id: str='', finding_id: str='') -> List[Evidence]` |  |
| `artifact_path` | `def artifact_path(self, evidence: Evidence) -> Optional[str]` |  |
| `artifact_bytes` | `def artifact_bytes(self, evidence: Evidence) -> Optional[bytes]` | Read the artifact, decrypting when it was stored encrypted Fails closed: an encrypted artifact whose key is unavailable yields ``None`` rather than ciphertext |
| `verify` | `def verify(self, evidence: Evidence) -> bool` | Re-hash the artifact and compare with the recorded SHA-256 |

### `Finding` (line 387)

Structured security finding with a full lifecycle

| Method | Signature | Summary |
|---|---|---|
| `format_dedup_key` | `def format_dedup_key(self) -> str` | Stable dedup identity: module + asset + title (normalized) |
| `transition` | `def transition(self, new_state: FindingState, reason: str='', actor: str='') -> bool` | Attempt a lifecycle transition; returns False when invalid |
| `mark_confirmed` | `def mark_confirmed(self, evidence: List[Evidence], actor: str='') -> bool` | Confirm only when supporting *validated* evidence exists An AI hypothesis or a raw scan indicator is never sufficient: only evidence whose ``validation_state == CONFIRMED`` may carry a finding to CONFIRMED (see module ... |
| `record_stage` | `def record_stage(self, stage: AssessmentStage, actor: str='', reason: str='') -> None` | Advance the assessment stage; DISCOVERY may be re-entered |
| `to_dict` | `def to_dict(self) -> Dict[str, Any]` |  |
| `from_dict` | `def from_dict(cls, data: Dict[str, Any]) -> 'Finding'` |  |

### `FindingRegistry` (line 536)

In-memory + JSONL finding store with deduplication

| Method | Signature | Summary |
|---|---|---|
| `add` | `def add(self, finding: Finding, replace: bool=False) -> 'Finding'` | Register a finding; ``replace`` allows upserting the same id Without ``replace``, an equivalent finding (same dedup key) is returned instead of inserting a duplicate object |
| `get` | `def get(self, finding_id: str) -> Optional[Finding]` |  |
| `find_by_dedup` | `def find_by_dedup(self, dedup_key: str) -> Optional[Finding]` |  |
| `list` | `def list(self, engagement_id: str='', state: Optional[FindingState]=None) -> List[Finding]` |  |
| `transition` | `def transition(self, finding_id: str, new_state: str, reason: str='', actor: str='') -> bool` |  |
| `attach_evidence` | `def attach_evidence(self, finding_id: str, evidence: Evidence) -> bool` |  |

### `SecretRedactor` (line 669)

Redacts secret-like values and reports what was found (metadata)

| Method | Signature | Summary |
|---|---|---|
| `detect` | `def detect(cls, text: str) -> List[str]` | List secret kinds present in ``text`` (values never returned) |
| `redact` | `def redact(cls, text: str) -> str` | Return ``text`` with secret-bearing substrings replaced by tags |
| `redact_dict` | `def redact_dict(cls, data: Any, depth: int=4) -> Any` | Redact scalar leaves of nested dicts/lists; keys never removed |

### `CredentialMeta` (line 726)

Metadata about a discovered credential — never the value itself

| Method | Signature | Summary |
|---|---|---|
| `to_dict` | `def to_dict(self) -> Dict[str, Any]` |  |
| `to_metadata` | `def to_metadata(self) -> Dict[str, Any]` | Metadata-only view for UIs, logs and LLM payloads Always keyed by the ``SECRET_DISCOVERED`` marker with provenance fields; the secret value itself is never part of this object |
| `discovered` | `def discovered(cls, engagement_id: str, kind: str, source: str, location: str='') -> 'CredentialMeta'` |  |
| `mark_validated` | `def mark_validated(self, evidence_id: str='') -> None` |  |

## Module functions

| Function | Signature | Summary |
|---|---|---|
| `sha256_bytes` | `def sha256_bytes(data: bytes) -> str` |  |
| `sha256_text` | `def sha256_text(text: str) -> str` |  |
| `normalize_severity` | `def normalize_severity(severity: str) -> str` |  |
