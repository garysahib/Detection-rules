# Microsoft Entra ID identity audit mapping

This guide documents a conservative source mapping for the repository's normalized identity detections. It is a mapping proposal, not a claim that every Entra tenant, connector, or export uses identical event detail.

## Source and evidence

Use Microsoft Graph directory audit records (or an equivalent export that preserves their fields). Retain the complete source record, including at minimum:

- `activityDateTime`, `activityDisplayName`, `category`, `result`, `resultReason`, and `correlationId`
- `initiatedBy` (user and/or app identity)
- `targetResources` and each target's `id`, `type`, and `modifiedProperties`
- Tenant identity, ingestion timestamp, connector version, and original record reference

Do not treat a display-name string alone as proof of a successful change. Require a successful result according to the source schema and inspect target resources and modified properties.

## Candidate mappings

| Repository action | Candidate Entra audit activity | Required verification |
|---|---|---|
| `oauth_consent_granted` | Application consent activity (often displayed as `Consent to application`) | Confirm the event represents a grant, parse the actual granted permission values from modified properties, and distinguish delegated scopes from application roles. |
| `service_principal_credential_added` | Service-principal credential addition activity (often displayed as `Add service principal credentials`) | Confirm the target resource is a service principal and the modified property represents a newly added credential, not removal, rotation, or unrelated update. |

Display names are mutable/localized and should not be the sole production key. Build a versioned mapping using stable source identifiers where available, preserve the original display name, and maintain sanitized examples from the tenant's actual export.

## Normalization contract

- Set `event.action` only after reviewed event classification and successful-result validation.
- For consent, emit one normalized `oauth.scope` value per granted permission; preserve the native modified-property payload and distinguish delegated scopes from application permissions.
- For credentials, set `identity.type: service_principal` only when the target resource type confirms it. Record actor, target object ID, credential type, key identifier (never secret material), validity window, and operation outcome.
- Keep actor and target identities separate. Do not infer the actor from the target resource.
- Never place client secrets, private keys, access tokens, or credential values in normalized events or fixtures.

## Validation checklist

1. Capture sanitized records for successful and failed consent operations.
2. Capture add, remove, and rotate credential operations separately.
3. Verify exact native activity identifiers and target-resource types in the tenant.
4. Confirm permission parsing for both delegated scopes and application roles.
5. Verify connector completeness, delayed delivery, duplicate handling, and tenant provenance.
6. Replay sanitized events through the adapter and both positive/negative detection cases.
7. Keep detections experimental until source mapping and non-production SIEM execution evidence are reviewed.

Synthetic fixtures in this repository validate only the rule predicates. They are not Entra ID production examples and do not establish connector coverage.
