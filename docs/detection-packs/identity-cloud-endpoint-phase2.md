# Detection coverage — phase 2

This pack adds six experimental detections across identity, AWS cloud control-plane, and Windows endpoint activity. It prioritizes high-impact administrative changes and persistence mechanisms with explicit telemetry contracts.

## New detections

| Domain | Detection | Required telemetry | Important limitation |
|---|---|---|---|
| Identity | High-privilege OAuth consent | IdP audit event mapped to `oauth_consent_granted` plus normalized individual `oauth.scope` values | Scope names differ by provider; validate grant semantics and publisher/actor context. |
| Identity | Service-principal credential added | IdP audit event mapped to `service_principal_credential_added` and target identity type | Distinguish credential addition from rotation, renewal, and generic app updates. |
| Cloud / AWS | IAM access key created | Complete CloudTrail IAM management events | Creation alone is not compromise; correlate target principal and subsequent key use. |
| Cloud / AWS | Security-group ingress opened to the internet | CloudTrail ingress changes plus derived CIDR across every permission range | Adapter must inspect all IPv4/IPv6 ranges; verify actual resource reachability and ports. |
| Endpoint / Windows | Scheduled task creation request | Complete process creation with command line; task registration telemetry preferred for confirmation | Command-line intent is not proof that task registration succeeded. |
| Endpoint / Windows | Service creation request via sc.exe | Complete process creation with command line; correlate service-installation telemetry | Command-line intent is not proof that service creation succeeded. |

## Adapter requirements

Identity rules use a deliberately small normalized audit vocabulary. Each identity-provider adapter must document native event types, action mapping, scope parsing, actor/target identities, credential types, and whether the operation succeeded. Do not map a generic application update to a credential-add or consent-grant action.

The AWS ingress rule depends on a derived field, `cloud.network.security_group.ingress.cidr`. The adapter must inspect all ingress permission entries and preserve native CloudTrail request parameters. A partial mapping that only inspects the first range can miss exposures. The access-key rule uses native CloudTrail fields.

The Windows rules identify process command-line requests. They do not prove the resulting task or service exists. Correlate with task registration or service-installation event telemetry when available.

## Evidence and rollout

All twelve replay fixtures are synthetic and cover positive and negative behavior for the documented rule predicates only. They do not validate vendor event coverage, provider-specific scope semantics, CloudTrail adapter correctness, Windows command-line capture, Sigma engine equivalence, or SIEM runtime parity.

All six detections remain `experimental`; Elastic and Splunk are `not-tested`. Validate against sanitized source events and controlled non-production SIEM execution before considering lifecycle or compatibility promotion. No deployment or production enablement is included.
