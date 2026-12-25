# Detection-as-Code

A vendor-neutral detection engineering library designed to make high-quality detections reusable across telemetry sources and SIEM platforms.

## Core model

- **Sigma** is the preferred portable detection source.
- **OCSF** is the preferred normalized event model, not a mandatory source wire format.
- **Source adapters** onboard producer telemetry and preserve raw evidence, provenance, and coverage semantics.
- **SIEM backends** project normalized fields and compile/deploy detections for platform-specific engines.
- **The governed detection catalog** tracks ownership, lifecycle, telemetry prerequisites, evidence maturity, and backend compatibility independently of rule logic.
- **Backend-native detections** are supported when portable Sigma cannot express the required semantics.

The repository's initial reference path is CrowdStrike Falcon → OCSF → ECS compatibility projection → Elastic Security 9.5. This is an example implementation, not a platform dependency.

See [the interoperability architecture](docs/architecture/interoperability.md), [the detection catalog](catalog/README.md), [source adapter guidance](sources/README.md), and [the contribution guide](CONTRIBUTING.md).
