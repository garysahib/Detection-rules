# Enterprise context and vulnerability-aware risk (experimental v1)

Wardlattice can assess a **single exact tenant/type/target** before a detection arrives, and can use that target's independently supplied enterprise context to make a more conservative defense simulation decision. This is an offline, vendor-neutral reference. It does not scan networks, discover or exploit vulnerabilities, retrieve live feeds, apply patches, change defenses, or authenticate approval identities.

## Two workflows

1. **Proactive exposure triage:** independently supplied inventory/component matching, advisory/threat intelligence, and observed behavior → prioritized exposure records, explicit data gaps, defensive recommendations. A detection finding or response proposal is not required.
2. **Detection-driven defense:** existing v1 finding and proposal → enterprise context/evidence correlation and exposure triage → separate action-impact assessment → existing deterministic policy/approval boundary → simulation only. A vulnerability score is never authority to change a real system.

### Run synthetic exposure triage

From the repository root, install the existing `requirements-ci.txt` dependencies in a virtual environment. Use the fixture evaluation clock:

```bash
python scripts/run_enterprise_risk.py triage \
  --snapshot defense/enterprise_examples/snapshot.json \
  --profile defense/enterprise_examples/profile.json \
  --at 2026-12-25T12:00:30Z
```

The example has two intentionally fictional cases for one target: an unassigned suspected zero-day and a published-CVE-shaped n-day exposure. The CVE-shaped ID, components, evidence, CVSS/EPSS/KEV values and sources are synthetic; they are **not real CVE intelligence**. The first receives behavior investigation, incident review, advisory monitoring and compensating-control review recommendations; the second receives incident review and patch-validation prioritization. Neither performs a change.

### Run the enriched defense decision

```bash
python scripts/run_enterprise_risk.py decide \
  --proposal defense/examples/high-impact-proposal.json \
  --context defense/examples/context.json \
  --policy defense/examples/policy.json \
  --snapshot defense/enterprise_examples/snapshot.json \
  --profile defense/enterprise_examples/profile.json \
  --at 2026-12-25T12:00:30Z
```

The example requires independent approval. Re-run with the additional argument `--approval defense/enterprise_examples/synthetic-enterprise-approval.json` to exercise an exactly bound synthetic approval. The result is a simulated plan; its embedded defense v1 record reports `not_executed`, `live_authorization=false`, and `not_performed` verification. A v1-only approval for the same proposal will be denied by the enriched flow because it is not bound to the enterprise context.

A successful command exits 0 with a structured result, including valid denials and review-required results; exit 0 never means permission to act. Malformed records and mismatched proposal/snapshot scope exit 2 with a generic error and no output plan.

## Separate contracts and independent inputs

[Enterprise risk v1](schemas/enterprise-risk-v1.json) adds JSON Schema records without changing the [defense decision contract v1](schemas/decision-contract-v1.json). The schema registry resolves the embedded v1 result from the checked-in local file, not a remote endpoint.

| Contract | Contents and expected source |
|---|---|
| Enterprise snapshot | Independently controlled, pre-normalized inventory record, scope, capture time, coverage, component exposure mappings and scoped behavioral/control signals. |
| Risk profile | Separately administered reference policy for allowlisted sources, maximum input ages and distinct-source correlation thresholds. |
| Enterprise triage | Sorted exposure assessments with evidence references, disclosure age, risk contributions, CVSS/EPSS/KEV inputs, gaps, recommendations and review state. Null score means unassessed/not applicable, not zero risk. |
| Enterprise decision | Original proposal/policy/context digests, snapshot/profile and approval digests, effective context digest, triage, contextual risk and the unchanged v1 policy decision. The nested decision is revalidated against v1. |

Each asset, signal, exposure match and intelligence record has an attributed source ID, evidence ID and observation timestamp. An operator must obtain them independently of a proposal or model output and authenticate the source, target and component mapping externally. Source allowlists and distinct IDs do not establish integrity or genuine independence by themselves. The standalone triage interface is intended for trusted operators; it is not a multi-tenant authorization service.

Each exposure references a specific component on the scoped target. Its source must record the affected/not-affected determination using a trusted inventory, SBOM, version/advisory match, vulnerability management record or other reviewed evidence. The engine does not itself perform software version matching, interpret VEX documents, validate SBOMs or establish exploitability. Separate CVSS reference type/ID (CVE or advisory) and EPSS/KEV CVE identifiers must match the exposure record; cross-scope or mismatched intelligence is rejected.

## Zero-day and n-day treatment

A suspected zero-day may have no assigned CVE, no public disclosure and no patch; it can also have a CVE or advisory. The record uses an internal exposure ID rather than inventing a CVE. Unknown software behavior, anomalies, or a low-confidence detection alone do **not** confirm a zero-day or compromise; classification and evidence must be supplied by a trusted source. Local exploitation observations require separately referenced evidence and remain claims requiring investigation.

As intelligence evolves, keep the same internal exposure ID for a matched component/vulnerability and publish a newly reviewed snapshot with the advisory, CVE, disclosure and patch information when available. Changed snapshots rebind approval; do not automatically promote an unconfirmed suspicion or silently replace its provenance.

A known/disclosed vulnerability (n-day) may have a CVE or advisory identifier, disclosure date, and optional CVSS, EPSS and KEV records. Disclosure age and patch availability are separate; a disclosed vulnerability does not necessarily have an available fix, and age is not a safety signal. A patch marked applied or a mitigation marked verified does not independently prove remediation or lower the illustrative exposure score. An affected component with an applied patch receives an explicit verification recommendation.

| Signal/context | Why it matters |
|---|---|
| Applicability and exact component matching | A global advisory is not proof that a particular target is affected. Unknown applicability requires review; a source-backed not-affected record is unscored. |
| CVSS base score and version | Intrinsic vulnerability severity, not complete enterprise risk; stored in tenths (72 = 7.2). |
| EPSS | Estimated likelihood of exploitation activity being observed over the next 30 days; stored in basis points (3000 = 30%). Missing is distinct from zero. It is not the chance that this particular enterprise is compromised. |
| CISA KEV | An authoritative input for CVEs known to have been exploited in the wild. Not listed does not establish no exploitation or safety; no CVE means no linked EPSS/KEV data. |
| Local or reported exploitation evidence | Elevates priority and incident review; a supplied observation is not independently verified by this reference. |
| Exposure, criticality, dependencies and patch status | Prioritize exposed or consequential systems, prioritize patch validation when available, or review temporary compensating controls when unavailable. |

References for source semantics (no feed contents are imported in this change):

- [FIRST CVSS v4.0 user guide](https://www.first.org/cvss/v4.0/user-guide)
- [FIRST EPSS FAQ](https://www.first.org/epss/faq)
- [CISA Known Exploited Vulnerabilities Catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)

## Illustrative scores and governance

All scores are bounded 0–100 heuristics, uncalibrated and not probabilities. They are reproducible, not self-learning. The version `enterprise-risk-v1` identifies the fixed model; a model-semantic change requires a new version and approval binding. No raw scores from the proposal are trusted.

- Affected/suspected-affected exposure score: maximum of applicability floor 40, CVSS base score scaled to 0–100 (if available), local exploitation floor 95, reported exploitation floor 85, KEV-listed floor 85, suspected-zero-day floor 80; add bounded EPSS points (10 for at least 10%, 20 for at least 50%, otherwise 0), internet exposure 10, and asset/dependency criticality points (0/5/10/15), cap at 100. These deliberately conservative example thresholds are **not** industry-standard risk equations. Missing CVSS/EPSS/KEV remain null/gaps, not inferred negatives. Unknown applicability has no score and triggers review. Not affected has no score, and local exploitation conflicting with that determination triggers review.
- Multiple exposures are sorted by score; the maximum applicable score represents the exposure priority floor, not the sum of vulnerabilities or a combined probability. No applicable scored exposure yields null, never an inferred zero-risk finding.
- For defense decisions, the effective target criticality is the highest of the original context, independently supplied asset criticality and dependency impact. Privilege and protection are combined conservatively (never downgraded). The unchanged v1 engine computes its action-impact score over this context.
- Correlation selects fresh, allowlisted exploit-like behavior, suspicious activity and control-failure signals above the profile's confidence threshold. Duplicate signal/evidence IDs are rejected; existing base finding, inventory, exposure and intelligence evidence references are excluded from correlation to reduce double counting. Multiple events from one source do not count as independent sources. At least the configured number of distinct attributed sources (minimum two) is required. The conservative bonus is 10 points for meeting the requirement, plus 5 for each additional source, capped at 20.
- Enterprise triage priority = maximum of effective v1 threat score + 10 for internet exposure, and maximum applicable exposure score, then add bounded correlation points, cap at 100. The exposure score already includes internet exposure; it is not added twice. This prioritizes review; it does not alter the independent action-risk floor.
- Low action-risk simulation is possible only if the original v1 policy explicitly permits it. Medium/high/critical action risk requires independent approval even under critical threat or KEV priority. Original hard denials, policy stop, confidence threshold, protected target, action restrictions and all v1 checks remain controlling.

The effective context ID is derived from the model version and exact hashes of base context, enterprise snapshot and risk profile. Its digest covers the raw v1 context plus these input bindings, so any change to intelligence, source attribution, asset/dependency data, profile or base context invalidates a previous approval. The v1 approval also binds the exact proposal and policy and must be fresh and independently attributed. To obtain approval in the future, the reviewer must inspect the full immutable inputs and decision, then use the emitted effective context digest; hashes are not signatures or proof of human identity.

## Fail-closed behavior, limitations and next steps

- Reject unallowlisted sources, duplicate signal IDs/evidence, duplicate component + CVE/advisory mappings, cross-target signals/exposures, mismatched intelligence identities, unknown asset context, future timestamps and stale input relative to the independently supplied profile. Stale provided intelligence is not interpreted as zero risk. Observation timestamps must not follow snapshot capture; disclosure cannot be in the future. Exposure metadata ages do not replace actual disclosure dates.
- Partial/unknown coverage, unknown applicability, conflicting locally observed activity on a not-affected component, or conflicting exploitation status require review. A fresh exposure review may still include prioritized rows for investigation, but the enriched decision emits no provisional base plan. A base policy denial returns no enterprise exposure details.
- A reviewed empty snapshot means no exposure record was provided in that bounded review, not proof of absence of vulnerabilities. Optional global feeds may legitimately be missing (notably for a suspected zero-day); that does not prevent behavior-driven triage. The reference requires reliable source/context data, not a specific SIEM, scanner, CMDB or cloud vendor.
- No production source identities, signatures, immutable audit sink, vulnerability scanners, feed polling, CVE/NVD/KEV/EPSS ingestion adapter, VEX/SBOM matcher, virtual patch, endpoint action, patch manager, service graph or live verifier is implemented. All evidence is synthetic, scores uncalibrated, and the operator is responsible for trustworthy and appropriately scoped source datasets.
- Future work: independently authenticated context/approval services and scheduled vendor-neutral inventory, SBOM/VEX, advisory and threat-intelligence adapters; validate applicability and data freshness in a controlled environment. Extend defensive response contracts with change-managed patching, reversible compensating controls, containment, verification of exposure closure and rollback. Preserve independent approval, least privilege and audit controls before any live action.

Run the new and existing defense tests:

```bash
python -m unittest discover -s tests -p 'test_enterprise_risk.py' -v
python -m unittest discover -s tests -p 'test_defense_simulation.py' -v
```

These are synthetic tests and offline reference outputs; they do not establish real vulnerability detection recall, confirmed zero-day diagnosis, SIEM parity, live authorization, patch success or production risk calibration.
