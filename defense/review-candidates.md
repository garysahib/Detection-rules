# Model-assisted detection and mitigation drafts (experimental)

The [model reasoning interface](security-reasoning.md) may nominate a
review candidate, but deterministic code compiles its semantics from
independently recomputed learning and enterprise triage. It emits review-only
JSON, not arbitrary model-authored queries, commands, policy or authorization.

For a detection draft:

```bash
python scripts/run_review_candidates.py detection \
  --champion defense/learning_examples/champion_training.json \
  --candidate defense/learning_examples/candidate_training.json \
  --evaluation defense/learning_examples/evaluation.json \
  --policy defense/learning_examples/policy.json \
  --replay defense/reasoning_examples/learning-reply.json \
  --at 2026-12-25T12:00:00Z
```

The fictional example creates an upper-tail behavioral count-window draft
whose threshold is derived from the robust baseline, not chosen by the
language model. A failed learning gate cannot generate a candidate even if
the model nominates one. Drafts specify scope, feature, complete coverage,
five-minute window, exact predicate, baseline/evaluation digests, observed
holdout counts, and review gates. Stable draft ID binds all content. The
holdout metrics are replayed evidence, not independent proof of efficacy.
An adopter needs additional unseen replay, independent review, telemetry
mapping and backend runtime verification before catalog onboarding.

The result is a typed **behavioral detection draft**, not a Sigma YAML rule:
a windowed aggregate cannot be faithfully represented by a plain single-event
predicate. No governed catalog entry, Sigma file, executable query or deployed
detector is created.

The mitigation mode takes `--snapshot`, `--profile`, `--at` and either
`--replay` or explicit `--local-model`. Select valid recommendation codes
using the reasoner's minimized exposure packet; deterministic code maps the
opaque fact back to the exact independently triaged exposure, and generates
only review work (investigation, patch validation, compensating controls,
incident escalation, inventory or applicability review). Suspected zero-days
without an assigned CVE stay unassigned. Coverage and conflicting evidence
require review. There is no patch, containment, scan, command, execution or
automatic proposal to the response executor. A real action still requires
a separately scoped proposal, independent assessment and authorization.

All output remains experimental and review-required. No model inference is
required in CI. Model output can omit useful work; it cannot prove an asset
is safe. No automatic deployment, rule mutation, vendor adapter or production
compatibility is implemented in this stage.
