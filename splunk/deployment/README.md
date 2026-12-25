# Splunk deployment controls

This repository intentionally contains no credentials, Splunk REST deployment automation, or auto-enable workflow.

## Promotion sequence

1. Package reviewed SPL and mapping assets in a versioned Splunk app or controlled content bundle.
2. Validate index/sourcetype scope, field extractions, CIM aliases, permissions, and target Splunk version.
3. Run in a non-production search tier with the rule disabled or as an ad-hoc search.
4. Execute positive, negative, boundary, and missing-field tests against sanitized representative events.
5. Measure search runtime, scanned volume, scheduler concurrency, and data-model acceleration impact.
6. Obtain detection-owner and platform-owner approval; deploy with alert actions disabled initially.
7. Enable only after monitored validation, with documented rollback to the prior app/content version.

Use a dedicated service identity with least privilege for any future deployment automation. Separate content publication from alert enablement. Require audit logs for changes and retain the deployed artifact digest and source commit.

## CIM requirements

If the CIM search is used, confirm the Processes data model is populated, field aliases are correct, and acceleration is sized and healthy. The example uses `summariesonly=false` so it can return results without relying exclusively on accelerated summaries, but it may be more expensive. Tune only after validating data completeness and latency.
