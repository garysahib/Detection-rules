# AWS CloudTrail event fidelity for identity and network detections

This guide defines the native CloudTrail evidence that source adapters should preserve before deriving normalized detection fields.

## CreateAccessKey

For `eventSource=iam.amazonaws.com` and `eventName=CreateAccessKey`, preserve:

- `eventID`, `eventTime`, `awsRegion`, `recipientAccountId`
- `userIdentity` (caller), `requestParameters.userName` (target user)
- `responseElements.accessKey` metadata when present, including status and creation time; never collect or expose secret access-key material
- `errorCode` and `errorMessage`

A successful API operation should be distinguished from a failed attempt. A detection that alerts on every API attempt should be named and documented as an attempt detection; this repository's CreateAccessKey rule currently matches the operation and requires follow-up validation of success semantics before production use.

## AuthorizeSecurityGroupIngress

The raw CloudTrail request can contain multiple permission entries and multiple IPv4 and IPv6 ranges. Inspect all of:

- `requestParameters.ipPermissions.items[].ipRanges.items[].cidrIp`
- `requestParameters.ipPermissions.items[].ipv6Ranges.items[].cidrIpv6`
- Protocol and from/to port values for every permission
- `groupId`, caller identity, account, region, event ID, error outcome

Derive one normalized value per observed CIDR (not just the first range). Preserve the raw request and permission-to-CIDR relationship. Treat an operation with an error as an unsuccessful attempt; retain it separately if attempt detections are desired. The current Sigma rule uses the derived field `cloud.network.security_group.ingress.cidr` and must be fed all derived CIDRs.

## Fidelity requirements

- Validate `eventVersion` independently of OCSF schema version.
- Preserve native event ID and caller/target identities.
- Distinguish event time from observation/ingestion time.
- Handle duplicate IDs, delayed delivery, unsupported versions, partial records, and failed API calls.
- Test IPv4 and IPv6, multiple ranges, multiple permissions, empty ranges, failed calls, and unrelated operations.
- Do not infer success from the absence of an error field unless the source schema and event family guarantee that interpretation.

No runtime adapter is implemented by this document. Use sanitized records from the adopter's own account to verify exact event shape and connector coverage.
