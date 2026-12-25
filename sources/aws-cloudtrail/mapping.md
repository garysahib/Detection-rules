# CloudTrail management event mapping

## Scope and classification

The initial reference mapping handles general CloudTrail management API events as OCSF API Activity (category_uid 6, class_uid 6003). This is not a blanket mapping for all CloudTrail records.

Explicitly route or quarantine event families requiring different semantics. In particular, do not classify ConsoleLogin as generic API Activity, and do not assume IAM-specific operations are fully represented by the generic API Activity class. Add separately reviewed OCSF Authentication and IAM Change mappings before claiming coverage for those families.

## Field mapping

| CloudTrail field | OCSF field | Mapping rule |
|---|---|---|
| eventTime | time | Parse RFC 3339 timestamp and convert to epoch milliseconds; reject invalid timestamps. |
| eventID | metadata.uid | Preserve as source event identifier. |
| eventSource | api.service.name | Preserve exact AWS service endpoint name. |
| eventName | api.operation | Preserve exact API operation name; do not infer CRUD semantics from name alone. |
| awsRegion | cloud.region | Preserve AWS region. |
| recipientAccountId or userIdentity.accountId | cloud.account.uid | Prefer recipient account when present; retain both source values in original event. |
| sourceIPAddress | src_endpoint.ip | Preserve observed source address; do not silently rewrite proxies or forwarded addresses. |
| userAgent | http_request.user_agent | Preserve original user-agent string. |
| userIdentity.principalId | actor.user.uid | Preserve exact principal identifier. |
| userIdentity.arn / userIdentity.userName | actor.user.name | Prefer userName when present, otherwise ARN; preserve both in original event. |
| errorCode / errorMessage | status, status_id, status_detail | Failure when errorCode is present; otherwise success only where source semantics support it. |
| Complete input record | unmapped.cloudtrail or immutable raw-event reference | Preserve original evidence and fields not mapped above. |

activity_id and type_uid must be produced from a versioned, reviewed eventName mapping table. Do not infer Create/Read/Update/Delete from string prefixes or HTTP methods. Until a reviewed mapping exists, use OCSF Unknown activity/type or an explicit Other value as appropriate.

## Operational requirements

- Validate CloudTrail eventVersion separately from OCSF metadata.version.
- Preserve event time and ingestion/observation time as distinct timestamps.
- Record account, region, trail, delivery location, adapter version, mapping version, and pipeline version in provenance.
- Detect delivery gaps, duplicate eventID values, delayed delivery, malformed records, and unsupported event versions.
- Keep original events and normalized events linked by stable identifiers.
- Do not sample or drop before the detection-complete stream. Use a separate analytics projection for cost reduction.
- Treat requestParameters and responseElements as potentially sensitive. Apply approved field-level protection without destroying retained original evidence.
