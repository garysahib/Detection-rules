# Elastic deployment lifecycle

Deployment is intentionally not automatic in this foundation. A validated source rule must not be deployed merely because a pull request merged.

1. Validate source YAML and repository metadata.
2. Convert with a pinned Sigma CLI and pinned Elastic backend compatible with the target Elastic version.
3. Review the generated query and confirm index/data-view coverage.
4. Run positive and negative fixtures against representative events.
5. Publish to a non-production Elastic space using a dedicated service identity with least privilege.
6. Verify rule enabled state, schedule, look-back window, suppression, risk score, and response actions.
7. Require an approved production promotion with an auditable change record.
8. Monitor execution errors, alert volume, and false positives; provide rollback to the prior rule revision.

Store credentials only as GitHub environment secrets or an approved secret manager integration. Never store API keys in repository files, workflow logs, fixtures, or rule metadata. Production deployment should use a protected GitHub environment with required reviewers.
