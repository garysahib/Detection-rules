# Continuous read-only collection intake (experimental runtime)

This is the first operational intake boundary, not a live API collector or production control plane. Independently controlled collectors publish atomic, sanitized JSON files into a dedicated local inbox. The poller reads them without following final-component symlinks, normalizes inventory pages through [inventory adapters](inventory-adapters.md), reconciles the graph, derives expected signals and evaluates independently supplied [delivery receipts](telemetry-assurance.md). It never invokes a defense action, subprocess, cloud API, or modifies input files.

Each cycle declares one tenant, unique cycle ID, explicit evaluation time, inventory export and nullable receipt bundle. The monitor must bind real delivery evidence to the exact planned graph ID and telemetry profile digest; with no receipt bundle, the runtime reports no delivery evidence rather than fabricating zero events. The separate configuration contains the discovery profile, inventory bindings, telemetry profile, monitor policy, bounded ingestion delay and retained-cycle capacity. The real clock controls accepted cycle age; future and out-of-order cycles fail closed. Polls sort by cycle evaluation time and preserve rejected filenames and reason codes. A repeat with identical content is idempotent; reusing a cycle ID or inventory export ID with other content is denied. An independent upstream collector must still authenticate sources and establish actual scope and capture integrity.

Run on Linux with an independently administered, access-controlled inbox and SQLite path:

```bash
python scripts/run_collection_runtime.py \
  --config defense/runtime_examples/config.json \
  --inbox /path/to/collector-inbox \
  --database /path/to/wardlattice-runtime.db \
  --polls 120 --interval 30
```

The historical fixture is intentionally too old for real-clock CLI acceptance. Run the focused unit tests for explicit synthetic times instead. Use atomic rename after writing a complete cycle; remove/rotate consumed inputs via a separately authorized producer process. The poller never deletes files. The inbox accepts at most 512 JSON paths per poll; cycles are bounded to 8 MiB, stored reports to 32 MiB, and configured retained cycles to 10,000. Capacity exhaustion is explicit, not silent eviction. Supply one database per tenant and exact pinned configuration. A restart with a changed configuration is denied; version migration and secure retention/backup procedures remain future work.

The local transactional ledger stores normalized graph/assurance reports and content digests, not raw credentials/logs. A content digest detects ordinary inconsistencies, not malicious database modification. Secure directory ownership, permissions, disk quota, monitoring, authenticated producer identity, HA, durable checkpointing and independent immutable audit remain adopter responsibilities. An empty inbox does not indicate healthy telemetry. This service is continuous file polling under a supervisor, not event-bus integration, live provider compatibility, real telemetry acquisition, verified enterprise completeness or real authorization.
