# Backend conformance

- `conformance.yaml`: pinned converter versions, detection-to-target matrix, and required query-field checks.
- `../scripts/validate_backend_conformance.py`: compiles declared Sigma rules and emits CI query artifacts.
- `../requirements-backend-ci.txt`: isolated, pinned conversion toolchain.

Add a target only after its pySigma backend is pinned and its required field semantics are documented. Keep backend-native rules and deployment assets in their existing backend directories.
