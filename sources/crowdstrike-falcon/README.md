# CrowdStrike Falcon source adapter (reference)

This directory documents the first source integration. The repository currently has a synthetic OCSF Process Activity Launch fixture and an illustrative Elastic ECS projection.

**Not yet production-verified:** no sanitized event export from the deployed custom pipeline has been committed. Confirm event family, OCSF version, field paths, types, timestamps, and reduction behavior against representative sanitized Falcon events before treating this mapping as authoritative.

Contributors adding another source should create a separate `sources/<producer>/<integration>/` directory rather than extending Falcon-specific assumptions into shared validators or policies.
