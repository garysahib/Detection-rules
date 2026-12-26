# GitHub change monitoring

Use a dedicated GitHub Cloud App, one configured installation per route, a unique strong webhook secret (at least 32 bytes), and a protected ledger per binding. Start with [the inventory config](github_examples/config.json) and replace all example IDs. Keep the metadata-only inventory option for organizations that only need polling. For webhook monitoring, subscribe to repository, push and pull_request with read access to Metadata, Contents and Pull requests respectively. This expands App permissions. The inventory installation token remains restricted to metadata reads. The webhook receiver needs only the secret, configuration and ledger. Keep the App JWT and key out of its process.

Expose the WSGI factory `scripts.github_changes:create_app()` on POST /github behind an operator-managed HTTPS gateway and WSGI server. Set WARDLATTICE_GITHUB_CONFIG, WARDLATTICE_GITHUB_DB and WARDLATTICE_WEBHOOK_SECRET in that process. Use application/json, preserve the exact raw body, reject repeated security headers at ingress and enforce time, size and concurrency limits. Example with a separately installed Gunicorn server:

```sh
gunicorn --bind 127.0.0.1:8000 'scripts.github_changes:create_app()'
```

The receiver checks X-Hub-Signature-256 before decoding, matches the installation and owner in the signed body, binds PRs to the base repository, and commits before acknowledging. The signature covers the body. Headers alone cannot authenticate source or freshness. Separate App secrets and trusted routing matter. The ledger deduplicates both delivery GUID and raw body hash across restarts. A repeated GUID with different content is denied. Identical bodies under distinct GUIDs are coalesced. Ping is acknowledged without producing a change. Supported actions are listed in defense/github_changes.py. Invalid or unsupported events return 400. Review failed deliveries. No raw webhook, source, author, PR text or ref name is stored. IDs, commit hashes and repository metadata still require access controls.

## Scheduled repair and consumption

Run the following command under an external scheduler with a fresh WARDLATTICE_GITHUB_APP_JWT in a separate trusted process. Use the receiver's config and local SQLite database. The JWT can read App-wide delivery summaries, so dedicate the App to the intended scope. Only matching installation records are retained.

```sh
python scripts/github_changes.py --config config.json --database feed.db --reconcile "cycle-$(date +%s)"
python scripts/github_changes.py --config config.json --database feed.db --after 0
```

The first complete collection establishes a baseline and queues newly observed repositories. Only complete snapshots advance inventory. Absence requests review. Reconciliation reads up to 20 pages of 100 delivery summaries, including failed deliveries. A missing delivery produces a review linked to the same repository asset ID. A later signed redelivery can still supply the details. Gaps cannot reconstruct missing code or guarantee coverage beyond GitHub's retained history. Monitor nonzero exit status for incomplete inventory or history. No automated redelivery is requested.

Consumers read up to 100 records, persist next_after only after processing, and deduplicate by change_id. The topics indicate which inventory, telemetry, threat model and risk reviews to run. Events never approve or execute repairs. Keep the database on protected local storage. The 100,000-entry capacity fails closed. Archive and migrate with replay keys intact before reaching it. Checksums detect inconsistent records but provide no protection against a database administrator. Use one writer host and independently protected audit storage in a pilot.

[GitHub signature validation](https://docs.github.com/en/webhooks/using-webhooks/validating-webhook-deliveries) · [Events and permissions](https://docs.github.com/en/webhooks/webhook-events-and-payloads) · [App delivery API](https://docs.github.com/en/rest/apps/webhooks)
