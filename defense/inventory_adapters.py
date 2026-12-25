"""Read-only normalization of sanitized inventory export pages, not API collectors."""
from copy import deepcopy
from defense.discovery import reconcile, validate, require
from defense.engine import digest, timestamp

MAX_PAGES = 512
MAX_ROWS = 4096
ADAPTERS = {
    "aws_ec2_projection_v1": ("cloud_control_plane", {"cloud_compute"}),
    "kubernetes_list_projection_v1": ("kubernetes_api", {"workload", "service", "namespace"}),
    "generic_inventory_projection_v1": (None, None),
    "github_repository_projection_v1": ("cicd", {"source_repository"}),
}
UNKNOWN = {"lifecycle": "unknown", "environment": "unknown", "network_exposure": "unknown", "criticality": "unknown"}

def exact(value, fields, reason):
    require(isinstance(value, dict) and set(value) == set(fields.split()), reason)

def sequence(value, limit, reason):
    require(isinstance(value, list) and len(value) <= limit, reason)

def identifier(value, kind="id"):
    validate(kind, value)
    return value

def scope_value(adapter, value):
    if adapter == "aws_ec2_projection_v1":
        exact(value, "account_id region", "invalid_aws_projection_scope")
        require(isinstance(value["account_id"], str) and len(value["account_id"]) == 12
                and value["account_id"].isascii() and value["account_id"].isdigit(), "invalid_aws_account")
        identifier(value["region"])
    elif adapter == "kubernetes_list_projection_v1":
        exact(value, "cluster_uid resource_kind", "invalid_kubernetes_projection_scope")
        identifier(value["cluster_uid"], "native_id")
        require(value["resource_kind"] in ("Pod", "Deployment", "StatefulSet", "DaemonSet", "Job", "CronJob", "Service", "Namespace"),
                "unsupported_kubernetes_kind")
    elif adapter == "github_repository_projection_v1":
        exact(value,"installation_id app_id owner_id repository_selection","invalid_github_projection_scope")
        for k in ("installation_id","app_id","owner_id"):
            require(isinstance(value[k],str) and 1<=len(value[k])<=20 and value[k].isascii() and value[k].isdigit() and value[k][0]!="0","invalid_github_scope_id")
        require(value["repository_selection"] in ("all","selected"),"invalid_github_selection")
    else:
        exact(value, "authority_id", "invalid_generic_projection_scope")
        identifier(value["authority_id"])

def _row(adapter, scope, row, kind):
    attrs = deepcopy(UNKNOWN)
    if adapter == "aws_ec2_projection_v1":
        exact(row, "instance_id state", "invalid_ec2_projection_row")
        iid = identifier(row["instance_id"], "native_id")
        require(iid.startswith("i-") and len(iid) in (10, 19)
                and all(c in "0123456789abcdef" for c in iid[2:]), "invalid_instance_id")
        state = row["state"]
        require(state in ("pending", "running", "stopping", "stopped", "shutting-down", "terminated"), "invalid_instance_state")
        attrs["lifecycle"] = {"running": "active", "stopped": "inactive", "terminated": "retirement_reported"}.get(state, "unknown")
        return iid, attrs
    if adapter == "kubernetes_list_projection_v1":
        exact(row, "uid resource_kind", "invalid_kubernetes_projection_row")
        require(row["resource_kind"] == scope["resource_kind"], "kubernetes_resource_kind_mismatch")
        expected = {"Service": "service", "Namespace": "namespace"}.get(row["resource_kind"], "workload")
        require(expected == kind, "kubernetes_asset_kind_mismatch")
        # UID rather than name; the mere presence of an object is not readiness.
        return identifier(row["uid"], "native_id"), attrs
    if adapter=="github_repository_projection_v1":
        validate("repository_metadata",row)
        require(kind=="source_repository" and row["owner_id"]==scope["owner_id"],"github_repository_scope_mismatch")
        # Repository access and archived status do not establish application runtime state.
        attrs["lifecycle"]="inactive" if row["archived"] or row["disabled"] else "unknown"
        return "github.com/repository/"+row["repository_id"],attrs
    exact(row, "native_id attributes", "invalid_generic_projection_row")
    validate("attributes", row["attributes"])
    return identifier(row["native_id"], "native_id"), deepcopy(row["attributes"])

def normalize(exports, bindings, profile, evaluated_at):
    """Return a validated v1 bundle; source claims never establish real completeness."""
    validate("profile", profile)
    timestamp(evaluated_at)
    exact(bindings, "record_type contract_version tenant_id bindings", "invalid_inventory_bindings")
    exact(exports, "record_type contract_version tenant_id export_id exports", "invalid_inventory_exports")
    require(bindings["record_type"] == "inventory_bindings" and exports["record_type"] == "inventory_exports"
            and bindings["contract_version"] == exports["contract_version"] == "1.0", "invalid_inventory_contract")
    tenant = profile["tenant_id"]
    require(bindings["tenant_id"] == exports["tenant_id"] == tenant, "inventory_tenant_mismatch")
    identifier(exports["export_id"])
    sequence(bindings["bindings"], 512, "inventory_binding_limit")
    sequence(exports["exports"], 512, "inventory_export_limit")
    source_kinds = {s["source_id"]: s["source_kind"] for s in profile["sources"]}
    authorized, scopes, used = {}, set(), set()
    for b in bindings["bindings"]:
        exact(b, "binding_id source_id slice adapter scope", "invalid_inventory_binding")
        identifier(b["binding_id"])
        identifier(b["source_id"])
        validate("slice", b["slice"])
        adapter = b["adapter"]
        require(isinstance(adapter, str) and adapter in ADAPTERS, "unsupported_inventory_adapter")
        source, kinds = ADAPTERS[adapter]
        require(b["source_id"] in source_kinds and (source is None or source_kinds[b["source_id"]] == source),
                "inventory_source_kind_mismatch")
        require(kinds is None or b["slice"]["kind"] in kinds, "inventory_adapter_kind_mismatch")
        require(any(s["source_id"] == b["source_id"] and b["slice"] in s["expected_slices"]
                    for s in profile["sources"]), "inventory_binding_outside_profile")
        scope_value(adapter, b["scope"])
        if adapter == "kubernetes_list_projection_v1":
            resource_kind = b["scope"]["resource_kind"]
            require(b["slice"]["kind"] == {"Service":"service", "Namespace":"namespace"}.get(resource_kind, "workload"), "kubernetes_asset_kind_mismatch")
        # One binding per source slice; never join arbitrary identity namespaces.
        slot = (b["source_id"], b["slice"]["namespace"], b["slice"]["kind"])
        require(b["binding_id"] not in authorized and slot not in scopes, "duplicate_inventory_binding")
        authorized[b["binding_id"]] = b
        scopes.add(slot)
    batches, total, pages_total = [], 0, 0
    for export in exports["exports"]:
        exact(export, "binding_id scope collected_at collection_status pages", "invalid_inventory_export")
        bid = identifier(export["binding_id"])
        require(bid in authorized and bid not in used, "unknown_or_duplicate_inventory_export")
        used.add(bid)
        b = authorized[bid]
        require(export["scope"] == b["scope"], "inventory_scope_mismatch")
        collected = export["collected_at"]
        require(timestamp(collected) <= timestamp(evaluated_at), "inventory_future_collection")
        status = export["collection_status"]
        require(status in ("complete", "partial", "unknown"), "invalid_inventory_collection_status")
        sequence(export["pages"], MAX_PAGES, "inventory_page_limit")
        pages_total += len(export["pages"])
        require(pages_total <= MAX_PAGES, "inventory_page_limit")
        require(export["pages"] or status != "complete", "complete_inventory_requires_page")
        predecessor, seen, observations = None, set(), []
        evidence = "export-" + digest([exports["export_id"], b, export])
        for index, page in enumerate(export["pages"]):
            exact(page, "cursor_in cursor_out declared_count rows", "invalid_inventory_page")
            for cursor in (page["cursor_in"], page["cursor_out"]):
                if cursor is not None:
                    identifier(cursor)
            require(page["cursor_in"] == predecessor and (index == 0 or predecessor is not None),
                    "inventory_cursor_chain_broken")
            successor = page["cursor_out"]
            require(successor is None or successor not in seen, "inventory_cursor_cycle")
            seen.add(successor)
            predecessor = successor
            sequence(page["rows"], MAX_ROWS, "inventory_row_limit")
            require(type(page["declared_count"]) is int and page["declared_count"] == len(page["rows"]),
                    "inventory_page_count_mismatch")
            total += len(page["rows"])
            require(total <= MAX_ROWS, "inventory_row_limit")
            for row_index, row in enumerate(page["rows"]):
                native, attrs = _row(b["adapter"], b["scope"], row, b["slice"]["kind"])
                observations.append({"asset": {"tenant_id": tenant, **b["slice"], "native_id": native},
                                     "evidence_id": "row-" + digest([evidence, index, row_index, row]),
                                     "observed_at": collected, "attributes": attrs})
                if b["adapter"]=="github_repository_projection_v1":
                    observations[-1]["repository_metadata"]=deepcopy(row)
        # An incomplete cursor chain can never claim complete; an explicit
        # complete declaration with an open continuation is contradictory.
        require(status != "complete" or predecessor is None, "inventory_unfinished_pagination")
        batches.append({"batch_id": evidence, "tenant_id": tenant, "source_id": b["source_id"],
                        "slice": deepcopy(b["slice"]), "collected_at": collected, "coverage": status,
                        "coverage_evidence_id": "coverage-" + digest([evidence, status]),
                        "asset_count": len(observations), "relationship_count": 0,
                        "observations": observations, "relationships": []})
    bundle = {"record_type": "discovery_bundle", "contract_version": "1.0", "tenant_id": tenant,
              "bundle_id": "bundle-" + digest([exports, bindings]), "batches": batches}
    reconcile(bundle, profile, evaluated_at)
    return bundle
