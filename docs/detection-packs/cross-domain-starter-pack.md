# Cross-domain detection starter pack

This pack adds eight experimental detections across identity, cloud, network, edge, application, database, containers, and AI. Fixtures are synthetic and test only the declared rule logic under the repository replay evaluator.

| Domain | Rule | Required source semantics |
|---|---|---|
| Identity | MFA factor disabled | Identity-provider audit action normalized to `event.action` |
| Cloud | AWS AdministratorAccess policy attached | Native CloudTrail IAM management events and requestParameters.policyArn |
| Network | Dynamic-DNS namespace queried | DNS query telemetry with `dns.question.name`; maintain a reviewed current namespace list |
| Edge | WAF exploit signature blocked | WAF action and matched-rule category normalized to `event.action` and `waf.rule.category` |
| Application | Web server spawned shell | Complete process lineage with ECS-compatible process fields |
| Database | PostgreSQL privileged role granted | pgAudit/equivalent statement audit mapped to `db.statement` |
| Containers | Kubernetes privileged workload created | Kubernetes audit adapter inspects all containers and emits the derived boolean |
| AI | High-risk agent tool invoked | Agent/MCP audit adapter emits a governed tool-risk classification |

## Limitations

- These are starter detections, not complete coverage for any domain.
- Identity, WAF, Kubernetes, and AI fields require explicit adapter contracts; they are not asserted to be universal standards.
- The dynamic-DNS list is illustrative and must be maintained from current intelligence and local allowlists.
- PostgreSQL GRANT detection is broad; production use requires parsing/classifying target role and privilege scope.
- Synthetic replay does not validate real event shapes, collection completeness, Sigma backend semantics, or runtime behavior in Elastic/Splunk.
- Backend compatibility remains `not-tested` until adopters provide reviewed execution evidence.
