# Detection taxonomy

Top-level domains: endpoint, network, edge, cloud, containers, identity, application, database, ai, data, devsecops, correlations, hunting, emerging-threats, compliance, filters, elastic, pipelines, tests, and docs.

Use domain → provider/product → behavior. Examples: `cloud/aws/iam/`, `endpoint/windows/`, `ai/mcp/`, `database/postgresql/`. Use standard Sigma logsource values where available. Do not force repository paths into Sigma `category`, `product`, or `service`; document custom taxonomy and conversion mappings where needed.
