# Detection taxonomy

The controlled domain and subdomain vocabulary lives in [domains.yaml](../../taxonomy/domains.yaml). It defines the repository organization, not the Sigma `logsource` taxonomy.

Use **technology domain → platform/product → behavior**. Examples include `cloud/aws/iam/`, `endpoint/windows/process_creation/`, `ai/agents/`, and `database/postgresql/`.

The taxonomy is intentionally extensible. Add a domain or subdomain through review when it represents a durable technology area. Avoid creating a new top-level domain for a single rule or vendor. Keep provider/product names and behavior paths descriptive and stable. Do not force repository paths into Sigma `category`, `product`, or `service`; document custom taxonomy and conversion mappings where needed.

The machine-readable taxonomy is consumed by the governed detection catalog validator. Each Sigma rule must have one matching catalog record.
