# Behavioral telemetry validation for adopters

This guide defines the evidence required to validate behavioral detectors against real source telemetry. It does not require maintainers to receive raw customer events or SIEM credentials.

## 1. Establish the source contract

Document the producer, product, agent/connector version, event family, collection configuration, and normalized contract version. Verify that process execution is collected continuously for the intended population. Alert summaries, sampled records, and shell-history snapshots are not substitutes for complete process-execution telemetry.

For the Linux command-frequency detector, verify:

- `@timestamp` is event time, timezone-aware, and not merely ingestion time.
- `event.id` is stable across retries/replays where available.
- `user.name` resolves consistently across UID/name changes and service accounts.
- `host.name` is stable across reimages, containers, and ephemeral hosts; document identity scope.
- `process.name` or `process.executable` represents the executed image, not a parent process or alert label.
- Collection loss, agent outages, filtering, and known exclusions are measurable.

## 2. Sanitize without destroying semantics

Keep original evidence in the adopter's governed environment. Produce a minimized validation export containing only fields needed by the detector and provenance metadata. Remove usernames, hostnames, arguments, tokens, secrets, customer data, and unrelated payloads; replace identities with stable pseudonyms within the validation set. Do not remove or rewrite timestamps, event IDs, executable basenames, parent/child relationships, or result fields when those semantics are under test.

Never commit raw production events, secrets, customer identifiers, or SIEM credentials to this repository. Share aggregate results and a manifest, not raw event payloads.

## 3. Govern the baseline

- Select a documented training interval that represents normal operations and expected workload cycles.
- Exclude known incidents, red-team exercises, onboarding bursts, maintenance windows, and untrusted periods; record exclusions.
- Have the data owner approve the training dataset and its provenance.
- Freeze the training snapshot for each evaluation run; evaluation events must not feed back into the same baseline.
- Version the detector, adapter, normalized contract, baseline snapshot, and evaluation period together.
- Rebuild or approve a new baseline through change control; never silently update it online.

The reference engine does not prove a baseline is clean or poisoning-resistant. Baseline quality is an adopter-owned control.

## 4. Run representative validation

Use disjoint training and evaluation periods. Include business cycles (weekday/weekend, scheduled jobs, patching, deployments, backup, incident response) and representative user/host classes. Evaluate cold-start entities separately. Measure precision, alert volume, false positives per user/host-day, detection latency, and coverage gaps. Test retries, duplicate IDs, late arrivals, clock skew, missing identity, and telemetry outages.

Do not promote based only on synthetic replay or a short, quiet sample.

## 5. Record adopter evidence

For each run, retain internally:

- source and adapter identity/version;
- contract and detector version;
- training/evaluation time ranges and event counts;
- collection coverage and known exclusions;
- baseline approval reference and immutable snapshot digest;
- deduplication rate, late-event rate, and malformed-event count;
- finding counts by signal and severity;
- analyst-reviewed true/false-positive sample and methodology;
- privacy/retention approval and target-backend execution evidence.

Publish only sanitized aggregate evidence and non-sensitive references through the existing adopter conformance process. The repository validator checks evidence structure; it cannot independently attest to the adopter's source data or SIEM execution.

## 6. Promotion gate

Keep the detector experimental until source semantics, collection completeness, baseline governance, representative false-positive performance, privacy controls, replay behavior, and target-backend execution have been reviewed and approved. Record residual gaps explicitly. No CI result or synthetic fixture alone is production approval.
