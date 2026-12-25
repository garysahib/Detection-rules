# Repository architecture

Organize by **technology domain → platform/product → detection category**. This repository taxonomy is not a replacement for Sigma `logsource` taxonomy.

- Sigma YAML is the portable source of truth.
- Elastic EQL, ES|QL, KQL, exceptions, and deployment assets are maintained separately under `elastic/`.
- Keep atomic detections in domain folders; multi-event logic in `correlations/`.
- Version tests and sanitized fixtures alongside the repository.
- CI validates syntax, schema, IDs, tests, and conversion.
- Generated artifacts belong in build/deployment output, not hand-authored source folders.

Deploy through controlled stages with field mapping checks, approvals, enablement verification, and rollback.
