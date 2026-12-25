# Governed adaptive learning (experimental offline reference)

This reference compares a frozen champion and a new candidate on three
separately attributed, chronologically ordered datasets. It observes windowed
counts and generates a review candidate, never changes the detector catalog,
response policy, deployment or authorization.

```bash
python scripts/run_learning_evaluation.py \
  --champion defense/learning_examples/champion_training.json \
  --candidate defense/learning_examples/candidate_training.json \
  --evaluation defense/learning_examples/evaluation.json \
  --policy defense/learning_examples/policy.json --at 2026-12-25T12:00:00Z
```

The fictional example lowers false positives from one to zero while preserving
two true positives. It is a small replay, not evidence of real-world efficacy.

## Input and model

[Learning v1 contract](schemas/learning-v1.json) supports a single scoped
tenant/target/feature series: identity authentication failures, endpoint novel
commands, sensitive cloud API calls or sensitive AI tool calls. The adopter
aggregates and independently reviews complete contiguous aligned five-minute
windows, including zero-count windows only when collection coverage is known.
No raw commands, prompts, arguments, identities of individuals or event
payloads are needed. Each window binds its source, independent reviewer,
sample/evidence ID, value and benign/threat/unknown label. Source and reviewer
allowlists must be disjoint; labels are attributed claims, not authentication.

Fit uses the lower median and lower median absolute deviation (MAD), with a
scale floor of one; upper-tail alert when count exceeds median + configured
multiple of scale. This is an illustrative robust, univariate count model,
not a language model, universal anomaly detector or zero-day diagnosis.
Independent held-out evaluation records true/false positives/negatives and
unknown labels, and compares observed median drift against the champion.
Unknown labels are never treated as benign.

Duplicate IDs, windows, cross-dataset evidence reuse, overlapping time splits,
unsourced labels, unreviewed/threat training records, missing coverage/gaps,
out-of-bounds values and undersized datasets fail closed. Candidate review
requires both labeled classes, no unknown evaluation labels, no false-positive
or false-negative regression, configured error limits and bounded median/
threshold shifts. These gates mitigate some poisoning and drift risks but do
not establish labels are accurate or defend against coordinated/majority
poisoning. Validated collector identities, independent adjudication, adequate
representative holdouts, one-use evaluation and external provenance are
adopter responsibilities. Never automatically train on alerts or response
success. A candidate with an adverse gate stays review-required.

All source records are bounded, versioned JSON; digest bindings are content
identifiers, not attestations. Evaluation produces exact model and dataset
commitments, metrics and minimized sample IDs; no automatic promotion,
scheduler, model registry or independent authentication exists in this PR.
The result always marks live authorization false.
