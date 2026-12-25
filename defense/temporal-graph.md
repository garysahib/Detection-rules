# Persistent temporal enterprise graph (experimental)

The [collection runtime](collection-runtime.md) stores local cycle reports in a tenant- and configuration-bound SQLite ledger. This read-only query reconstructs the graph over retained cycles, independently recomputes each stored graph from its normalized bundle, checks row/report digests and ordering, and presents an as-of view. It does not use an asserted coverage percentage or silently delete missing assets.

```bash
python scripts/run_temporal_graph.py --config defense/runtime_examples/config.json \
  --database /path/to/wardlattice-runtime.db --as-of 2026-12-25T12:02:30Z
```

Each asset and relationship retains first and last observed cycle, last fresh observation cycle, latest captured record/provenance, meaningful status/context transitions, and its current as-of record or explicit missing status. **First seen is a discovery observation, not creation time.** A missing asset/edge remains in historical knowledge as not observed, requiring review. Reappearance is recorded, not treated as a different identity or a proven retirement. The most recent eligible normalized bundle is re-evaluated at as-of time, allowing evidence to age without inventing a new collection. Future cycles are excluded. Empty history does not mean empty enterprise.

The initial reference uses read-only SQLite snapshot queries, not a distributed graph database, continuous event bus, full historical identity resolution, or independently protected audit log. It fails explicitly above 1,000 cycle rows or 32,768 total asset/relationship sightings per query; no silent partial history. Runtime config is pinned; compaction, streaming query indexes, secure retention/migration and HA remain future work. A recomputed graph and content hashes cannot prove authenticity of the original source or protect against an attacker with database write access. All output is advisory, never live authorization. Tests use fictional data and a temporary ledger; no production systems are contacted.
