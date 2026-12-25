# Naming conventions

Use lowercase kebab-case directories and filenames. Name files for behavior, not severity. Keep one primary detection per Sigma file. Use a stable UUID for Sigma `id`; never derive IDs from filenames. Use consistent tags such as `attack.txxxx`, `detection_domain.cloud`, and `data_source.aws.cloudtrail`. Keep lifecycle in Sigma `status` and operational state in deployment configuration.
