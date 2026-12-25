# Detection-as-Code

A vendor-neutral detection engineering library designed to make high-quality detections reusable across telemetry sources and SIEM platforms.

[Adopt this project](docs/adoption/README.md) · [Entra ID audit mapping](docs/adoption/entra-id-identity-audit-mapping.md) · [CloudTrail event fidelity](docs/adoption/aws-cloudtrail-event-fidelity.md) · [Add a source](docs/adoption/add-a-source.md) · [Add a backend](docs/adoption/add-a-backend.md) · [Architecture](docs/architecture/interoperability.md) · [Backend conformance](docs/architecture/backend-conformance.md) · [Adopter SIEM testing](docs/architecture/adopter-siem-conformance.md) · [Detection catalog](catalog/README.md) · [Cross-domain detection starter pack](docs/detection-packs/cross-domain-starter-pack.md) · [Detection quality coverage phase 1](docs/detection-packs/detection-quality-coverage-phase1.md) · [Identity, cloud, and endpoint coverage phase 2](docs/detection-packs/identity-cloud-endpoint-phase2.md) · [Real telemetry fidelity](docs/detection-packs/real-telemetry-fidelity-phase1.md) · [Quality and evidence standard](docs/detection-quality-standard.md) · [Detection testing](docs/detection-testing.md) · [Contributing](CONTRIBUTING.md) · [License](LICENSE)

## Core model

- **Sigma** is the preferred portable source for event-pattern detections; **behavioral detectors** handle stateful baselines, frequency analysis, and sequences.
- **OCSF** is the preferred normalized event model, not a mandatory source wire format.
- **Source adapters** onboard producer telemetry and preserve raw evidence, provenance, and coverage semantics.
- **SIEM backends** project normalized fields and compile/deploy detections for platform-specific engines.
- **The governed detection catalog** tracks ownership, lifecycle, telemetry prerequisites, evidence maturity, and backend compatibility independently of rule logic.
- **Backend-native detections** are supported when portable Sigma cannot express the required semantics.

## Stateful behavioral analytics\n\nBehavioral detections are first-class catalog entries alongside Sigma. The initial offline Linux command-frequency reference engine consumes normalized process-execution events, uses separate training and evaluation datasets, and emits privacy-minimized findings. See [behavioral detection architecture](docs/architecture/behavioral-detections.md) and [framework guide](behavioral/README.md).\n\n## Quality over rule count

Every detection is expected to document its hypothesis, telemetry prerequisites, required field semantics, positive and negative evidence, false-positive guidance, lifecycle, and backend limitations. Synthetic fixtures prove deterministic logic only; they do not prove production telemetry coverage or live SIEM compatibility. CI checks repository consistency, not runtime enforcement.

## Reference implementations

The initial reference path is CrowdStrike Falcon → OCSF → ECS compatibility projection → Elastic Security 9.5. AWS CloudTrail management API activity provides a second source example, and Splunk CIM provides a second backend reference. These examples are not platform dependencies and do not imply production validation.

## License

Original project contributions are licensed under the [Apache License 2.0](LICENSE). Third-party rules, datasets, schemas, trademarks, and other imported materials may be subject to separate terms; their provenance and applicable license must be reviewed and retained. Do not assume this repository's license overrides upstream terms.

See [interoperability architecture](docs/architecture/interoperability.md), [backend conformance](docs/architecture/backend-conformance.md), [source adapter guidance](sources/README.md), and the [contribution guide](CONTRIBUTING.md).


## Behavioral detection packs

- [Cross-domain behavioral starter pack](docs/detection-packs/cross-domain-behavioral-starter-pack.md) — experimental Windows, identity, cloud, and AI-agent behavioral examples.
