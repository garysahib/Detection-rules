# Governed response laboratory (experimental v1)

This is a **synthetic, locally executable** reference for the next defense
stage. It changes only mock endpoint/session records in an explicitly
initialized SQLite database. This is not a production executor, an EDR or
identity provider integration, a credential broker, or an authenticated
authorization service. It never connects to real infrastructure.

The existing [enterprise evaluator](enterprise-risk.md) remains the policy
decision point. The lab recomputes the decision from the original proposal,
separate context, policy, enterprise snapshot/profile and optional synthetic
human approval. It never trusts a supplied decision, score, plan, or command.
Vocabulary and contracts remain vendor-neutral; no vendor actuator is loaded.

```text
Proposal + independent evidence and policy + scoped approval (when required)
  -> Re-evaluate enterprise policy and action impact
  -> Check stored independent lab controls, emergency stop, scope and state digest
  -> Atomically mutate synthetic state + persist pending receipt + audit
  -> Read back via separate read-only SQLite connection
  -> Finalize verified / needs review receipt
  -> Separate, approved rollback only when exact current state still matches
```

## Quick start: fictional local response

Install the existing pinned requirements from the repository root. No new
dependencies are required. Use the fixed times below; they are synthetic and
not a live clock. Make a new temporary directory to avoid overwriting any
existing database.

```bash
LAB_DIR=$(mktemp -d)
DB="$LAB_DIR/response.db"
python scripts/run_lab_response.py init --db "$DB" \
  --state defense/response_examples/state.json \
  --controls defense/response_examples/controls.json \
  --at 2026-12-25T12:00:30Z > "$LAB_DIR/initial.json"

EXPECTED=$(python -c 'import json,sys; print(json.load(open(sys.argv[1]))["state_digest"])' "$LAB_DIR/initial.json")

python scripts/run_lab_response.py execute --db "$DB" \
  --proposal defense/examples/low-impact-proposal.json \
  --context defense/examples/context.json \
  --policy defense/examples/policy.json \
  --snapshot defense/response_examples/low-impact-snapshot.json \
  --profile defense/enterprise_examples/profile.json \
  --expected-state-digest "$EXPECTED" \
  --at 2026-12-25T12:00:30Z
```

The synthetic review marker changes from false to true; revision increases
from 0 to 1. The output is a `verified` **lab receipt**, not a live decision.
Repeat the same command with the same input digests and time to observe a
historical receipt with `replayed: true` and no second mutation. For a distinct
request, independently read the current state using `audit` and supply its
digest as the precondition; an old digest cannot authorize another write.

To exercise approval and rollback, use a **different fresh DB** initialized
as above (do not run the low-impact example in this DB). Define the shell
arguments below for readability; no environment credentials are used.

```bash
LAB_DIR=$(mktemp -d)
DB="$LAB_DIR/response.db"
python scripts/run_lab_response.py init --db "$DB" \
  --state defense/response_examples/state.json \
  --controls defense/response_examples/controls.json \
  --at 2026-12-25T12:00:30Z > "$LAB_DIR/initial.json"
EXPECTED=$(python -c 'import json,sys; print(json.load(open(sys.argv[1]))["state_digest"])' "$LAB_DIR/initial.json")
COMMON=(--db "$DB" --context defense/examples/context.json
  --policy defense/examples/policy.json
  --snapshot defense/enterprise_examples/snapshot.json
  --profile defense/enterprise_examples/profile.json)

# No approval: approval_required, no mutation.
python scripts/run_lab_response.py execute "${COMMON[@]}" \
  --proposal defense/examples/high-impact-proposal.json \
  --expected-state-digest "$EXPECTED" --at 2026-12-25T12:00:30Z

# The existing exact-bound synthetic enterprise approval allows lab isolation.
python scripts/run_lab_response.py execute "${COMMON[@]}" \
  --proposal defense/examples/high-impact-proposal.json \
  --expected-state-digest "$EXPECTED" \
  --approval defense/enterprise_examples/synthetic-enterprise-approval.json \
  --at 2026-12-25T12:00:31Z

# Separate fixture bound to that exact verified receipt and current controls/state.
python scripts/run_lab_response.py rollback "${COMMON[@]}" \
  --approval defense/response_examples/synthetic-rollback-approval.json \
  --at 2026-12-25T12:00:33Z

# Persist emergency stop; the sequence-1 control record can never supersede it.
python scripts/run_lab_response.py controls --db "$DB" \
  --controls defense/response_examples/stop-controls.json \
  --at 2026-12-25T12:00:40Z
python scripts/run_lab_response.py audit --db "$DB"
```

The rollback restores active status only in the mock database and increases
revision to 2. The approval fixture is valid only for exactly those fictional
inputs, receipt, state, controls and times. Do not reuse or manufacture
approval files for real systems.

## Versioned adapter and control contract

See [lab-response-v1 schema](schemas/lab-response-v1.json). The one-target
database holds an explicit state (`scope`, integer `revision`, logical
`status`, `review_tag`), separately administered controls, operation receipts
and a bounded hash-chained audit journal. Tenant/target IDs must be lab or
synthetic-prefixed. No free-form commands, addresses, credentials, arbitrary
plugins or actuator URLs are accepted.

| Action | Synthetic adapter transition | Eligibility | Rollback |
|---|---|---|---|
| Recommend investigation | No state change | Recommendation only | None |
| Tag for review | Review marker true | Explicit allowlist and effective action risk low for automatic lab execution; otherwise approval | Separate approved compare-and-swap restore |
| Isolate endpoint | Active to isolated | Exact scope/type, independent enterprise approval; never automatic | Separately approved release in lab only |
| Revoke session | Active to revoked | Exact scope/type, independent enterprise approval; never automatic | Irreversible; never recreate credentials or a session |

The transition function is deliberately closed over these action kinds.
Future vendor adapters must implement only typed, exactly scoped actions
(including authoritative precondition and idempotency checks), return evidence
and an operation receipt, and expose a separate, read-only verifier. Vendor
permission models, timeouts and reconciliation of uncertain outcomes must be
tested before enabling any operational pilot.

### Enforcement

- **Independent administration:** controls are stored before dispatch, not
  supplied as part of a proposal. Their scope, allowlisted actions,
  controller/executor/verifier role labels, approved rollback actions/reviewers,
  bounded mutation rate and short issuance/expiry window are checked. Roles
  are distinct from each other, current requester and applicable approver.
  Updates must use the next sequence, preserve controller identity and scope,
  and cannot move the lab clock backward. A stop denies forward and rollback
  mutations. It does not undo a previously committed mutation or prevent
  read-only inspection/reconciliation.
- **Recheck policy:** enterprise triage/decision is recomputed immediately
  before lab dispatch; deny, approval-required, recommendation-only, stale
  context, prohibited actions, protected assets and even partial PR27
  intelligence snapshots cannot dispatch a mutation. The independent
  controls can narrow, never broaden, the enterprise policy. Threat priority
  is not permission to act.
- **Preconditions and replay:** an independently read state digest must match
  inside the writer transaction. A key derived from exact scope and proposal
  ID identifies an operation; the receipt binds exact proposal/context/
  policy/snapshot/profile/approval and state-precondition content. Retry of
  the same authorized request returns the historical receipt, while altered
  inputs for a consumed key are refused. Failed or approval-required
  attempts do not consume the key. Different request IDs with already-desired
  review marker are no-ops. Mutation budget counts forward and rollback
  state changes over a rolling 60 synthetic seconds.
- **Transaction and independent readback:** mock state, pending receipt and
  audit commitment are written in one SQLite transaction under a writer lock.
  Readback occurs after commit using a separate read-only connection; state
  and exact revision must match the receipt, including at finalization. Only
  then is status `verified`. Mismatch/unavailable verification becomes
  `needs_review`, never success; further mutations are blocked. A crash
  between commit and verification leaves a durable pending receipt. An exact
  still-authorized retry may read back without remutation, or the designated
  verifier can run `verify --db DB --operation-id HASH --verifier-id ID --at TIME`
  even during stop or control expiry, without permission to change target
  state. A verifier-role change or unresolved discrepancy requires review;
  the lab provides no bypass/reset for unresolved outcomes.
- **Explicit rollback:** a distinct short-lived rollback approval binds the
  verified original receipt, expected current state, controls and reviewed
  current context/policy/snapshot/profile digests. Its reviewer must be
  independently attributed and allowlisted by both policy and controls.
  Approval cannot predate original verification or the reviewed context.
  Recheck current policy/stop/allowlist/protection/freshness/coverage;
  restore the exact prior synthetic state only if the current revision and
  full state still match the verified result. A revision change, expiry,
  unverified result, changed control or context, duplicate modified request,
  or irreversible action refuses restoration. Rollback receives its own
  receipt and readback; it is never automatic.
- **Audit:** each event contains sequence, synthetic timestamp, kind,
  content commitments and previous/current SHA-256 hash. Validate the chain,
  journal commitments against current state/controls/receipts and monotonic
  event times before any state-changing operation. An audit command returns
  a checkpoint (`anchor`) for separate storage; `audit --anchor path.json`
  checks a previously retained checkpoint against the history. Never give
  an executor write permission to an actual independent audit sink.

## Boundaries and failure handling

This lab uses a local SQLite database, not production infrastructure,
durable independent audit storage or independently authenticated services.
Control and approval records are supplied by an adopter-controlled process;
role names are **labels, not authentication**. The reader is a separate
read-only connection, not a separately secured enterprise service. Hashes
and a local journal are tamper-evident consistency checks, not signatures or
tamper-proof storage. A writer with database access could rewrite the entire
history; an externally protected checkpoint detects conflicting history up
to that checkpoint, not an unanchored suffix. The operating system must
protect the lab file and trusted inputs. No external anchor is created or
saved automatically. The executor and verifier do not obtain real privileges.

The test clock is explicit and monotonic, not wall-clock authorization.
A state digest is a precondition and not a signature; the existing enterprise
approval binds the enterprise risk inputs, not an independently attested
runtime state. A real execution grant must bind independently authenticated
authorization to actual versioned target state, scope, actuator capabilities,
policy and expiry. Review-only lab outputs cannot establish that requirement.

The audit/operation ledger is limited to 4096 events; exhaustion or database
errors fail closed for new mutations. Failed readback remains blocked until
adopter investigation, not automatic retry of the write. If storage or clock
failure prevents recording final verification, the prior pending receipt
remains durable. A kill switch cannot reverse an already committed write.
SQLite locking/transactions and local checkpoints are reference mechanisms,
not distributed exactly-once delivery, production durability certification
or a production-wide emergency stop.

Malformed requests and storage/contract errors exit 2. Valid denial,
approval-required, recommendation, no-change and lab verification outcomes
are JSON with exit 0; inspect status, never infer authorization from exit
code or an old receipt. All outputs mark live authorization false. Use only
the synthetic example fixtures. Do not deploy any of this code as a live
actuator.

## Validation and next gates

Run `python -m unittest discover -s tests -p 'test_lab_response.py' -v`.
The regression suite covers policy and scope, current-state and approval
binding, audit atomicity and verification failures, durable replay and
concurrent dispatch, separately approved rollback, irreversible session
revocation, emergency stop, rate limits and tamper-evident checkpoint checks.
Existing decision and intelligence contracts stay unchanged.

Next integrate a separately secured authorization/approval service,
least-privilege credentialed adapter in a controlled sandbox, externally
protected audit sink, independently authenticated outcome verification,
and rehearsal of rollback/error/kill-switch paths before any real pilot.
