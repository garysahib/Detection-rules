# Continuous governed learning feedback

Experimental, advisory feedback intake: run the compiler repeatedly over chronologically ordered, independently bound enterprise risk cases. It recomputes both risk assessments from original evidence, classifies changed/new/not-observed scenarios, and retains unresolved high-attention scenarios. Review topics identify context, telemetry delivery, controls, detection mapping and exposure questions. Disappearance and absence of signals are not closure, ground truth or negative training labels.

Optional local execution feedback is acquired through independent read-only ledger readback, never a caller-supplied success assertion. Future actions or withdrawals cannot enter an earlier feedback window. The local action remains a review subject, not verified production correction.

A separate tenant-scoped, pinned review policy defines a producer identity, independent Ed25519 reviewer keys and allowed candidate kinds. Reviewer subjects and keys cannot coincide with the originating proposer or signed approver for staged repairs. High-risk legacy records missing original signer metadata are rejected. A random expiring challenge binds the exact recomputed candidate, queue and policy. The reviewer signs a domain-separated canonical JSON envelope with `signing_message`. Acceptance recomputes the evidence and rejects changed queues, stale challenges, unknown signers, out-of-scope keys, duplicate decisions and replay. SQLite retains the exact signed receipt; one adjudication is allowed per candidate ID in the ledger. Key custody, identity proof and database access protection are external responsibilities.

Review dispositions:
- `manual_replay`: eligible for manual independent replay and evaluation; not a labeled example.
- `review_only`: investigation, no candidate promotion.
- `reject`: retain adjudication, no promotion.

For any potential baseline change use the existing [adaptive learning](adaptive-learning.md) evaluation, independent held-out replay, and [learning registry](learning-registry.md) governance separately. For rule/mitigation ideas use the [review candidate](review-candidates.md) pipeline separately. No feedback receipt bypasses those admission/promotion gates. There is no automatic training, model weight update, policy change, detection deployment, remediation, or confirmed closure.

Use `python scripts/run_continuous_learning.py --help`: provide previous/current full risk case inputs; optionally the local execution ledger/policy and selected execution IDs. Issue/accept require a distinct feedback ledger and policy. Review receipts are recorded via the signed gate; CLI time is the real UTC clock, so dated synthetic cases cannot be approved as fresh today. Keep raw telemetry and private key material outside this compiler.
