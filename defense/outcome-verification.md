# Independent outcome verification and compensating withdrawal

Experimental, local-only. This phase distinguishes a **reported local state change** from verified production remediation. It does not deploy a repair. It does not equate a later observed signal with causal recovery.

- A separate read-only connection checks the persisted execution policy digest, exact execution identity, scope, state, and record digest. A withdrawn intent requires a matching rollback event. Digests detect inconsistent storage, not a malicious administrator able to rewrite the whole database.
- Follow-up recomputes the original approved plan, re-verifies the signed approval at the dispatch time, and assesses fresh, source-bound later observations. A later good signal is not proof that Wardlattice repaired the source.
- A separately pinned rollback policy scopes independent Ed25519 signer keys to actions and tenant. It issues an expiring random challenge bound to the exact current record and readback. Withdrawal requires a valid signed authorization distinct from the proposer and, where applicable, original approver and approval key.
- The withdrawal transaction records the event, consumes the challenge and changes active local state to withdrawn atomically. It does not delete the original record or reset the durable execution stop. Old high-risk records without signer metadata cannot be withdrawn through this gate. The rollback signer is a configured identity, not independently verified human presence.

Use `python scripts/run_outcome_verification.py --help` for the readback, request-withdrawal and withdraw modes. Provide the existing execution ledger and matching policy, a separately provisioned rollback policy, and externally signed authorization where required. The signing message is domain-separated canonical JSON via `rollback_message`. No private key is accepted by the runtime. The `followup` library function consumes the original evidence and approval store plus new scoped observations.

Production actuators, authenticated independent telemetry, protected key custody, remote verification and actual compensating production changes remain adopter-specific future work. Run the outcome verification and execution tests before relying on the experimental staging semantics.
