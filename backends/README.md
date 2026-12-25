# Backend compatibility

The `compatibility.yaml` manifest records per-detection backend support and
runtime evidence. The initial conformance job compiles eligible Sigma rules
using pinned Elasticsearch and Splunk pySigma plugins.

See [backend conformance](../docs/backend-conformance.md). Compilation is not
runtime validation; do not mark a backend supported without named-version
field-mapping and positive/negative execution evidence.
