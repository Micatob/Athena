<!-- GENERATED FILE - DO NOT EDIT BY HAND.
     Regenerate: python scripts/gen_module_docs.py
     Verify:     python scripts/gen_module_docs.py --check -->

# `modules/lateral_assessment.py`

> Athena Controlled Lateral-Assessment Model Determines whether an already-compromised (authorized foothold) asset *potentially* provides access to additional in-scope assets, under an explicit state machine.  ...

| Stat | Value |
|---|---|
| Source | `modules/lateral_assessment.py` |
| Lines | 332 (261 non-blank) |
| SHA-256 | `d0b9f7d478b832c15077e2efd17c48a9bb90f76615063cac4ba0f743b1699c4e` |
| Classes | 3 |
| Module functions | 0 |
| Public methods | 12 |

## Athena-internal imports

- `modules.engagement`
- `modules.findings`

## Classes

### `LateralState` (line 40)

**Bases:** `Enum`

### `LateralCandidate` (line 64)

One lateral-assessment candidate target discovered from a foothold

| Method | Signature | Summary |
|---|---|---|
| `transition` | `def transition(self, new_state: LateralState, reason: str='', actor: str='') -> bool` | Attempt a state transition; returns False when invalid Every accepted transition is recorded on the timeline |
| `currently_authorized` *(property)* | `def currently_authorized(self) -> bool` | An operator decision has authorized validation only at this state (and beyond). Reachability or scope alone never authorize anything |
| `to_dict` | `def to_dict(self) -> Dict[str, Any]` |  |
| `from_dict` | `def from_dict(cls, data: Dict[str, Any]) -> 'LateralCandidate'` |  |

### `LateralAssessmentEngine` (line 161)

Fail-closed registry driving the lateral-assessment state machine Every candidate is bound to one engagement; scope and technique gates are re-checked at each advance so a revoked engagement stops the pipeline ...

| Method | Signature | Summary |
|---|---|---|
| `consider` | `def consider(self, source_session_id: str, target: str, reachable: bool=False, reachability_source: str='') -> LateralCandidate` | Register a candidate target surfaced from a foothold Fail-closed: without an engagement, ``consider`` denies creation The candidate starts ``DISCOVERED``; a proven scope match advances it to ``IN_SCOPE``. Reachability ... |
| `mark_reachable` | `def mark_reachable(self, candidate_id: str, reachability_source: str) -> Optional[LateralCandidate]` | Record reachability *evidence* without changing state Deliberately a metadata-only operation: reachability never equals authorization in this model |
| `transition_to_assessable` | `def transition_to_assessable(self, candidate_id: str, actor: str='assessment', reason: str='') -> bool` | Advance ``IN_SCOPE`` → ``ASSESSABLE`` Requires an in-scope candidate *and* a recorded reachability basis from the compromised asset. Reachability alone is insufficient (scope is checked first); scope alone is ... |
| `authorize_for_validation` | `def authorize_for_validation(self, candidate_id: str, operator: str='', authorization_ref: str='') -> bool` | Explicit operator authorization: ``ASSESSABLE`` → ``AUTHORIZED_FOR_VALIDATION`` This is the only way a candidate becomes authorized, re-checking the engagement's technique gate. Reachability is never sufficient |
| `validate` | `def validate(self, candidate_id: str, evidence: Any, actor: str='validation') -> bool` | ``AUTHORIZED_FOR_VALIDATION`` → ``VALIDATED`` with validated evidence Mirrors ``Finding.mark_confirmed``: only evidence whose ``validation_state`` is CONFIRMED may advance the candidate |
| `get` | `def get(self, candidate_id: str) -> Optional[LateralCandidate]` |  |
| `list` | `def list(self, state: Optional[LateralState]=None, engagement_id: str='') -> List[LateralCandidate]` |  |
| `summary` | `def summary(self) -> Dict[str, Any]` |  |
