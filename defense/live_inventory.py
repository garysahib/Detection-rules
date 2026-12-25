"""Read-only AWS EC2 and Kubernetes collectors for independently scoped projections.

Clients are injected; no credentials are stored or logged. No provider calls
are made by import, tests, or the core graph runtime.
"""
from defense.engine import ContractError,digest,timestamp
from defense.discovery import require
from defense.inventory_adapters import normalize, _row, identifier
from defense.collection_runtime import config_check,utc_now

MAX_PAGE_ROWS=100
MAX_PAGES=512
MAX_ROWS=4096
KUBE_LIST={
 "Pod":("core","list_pod_for_all_namespaces"),"Service":("core","list_service_for_all_namespaces"),
 "Namespace":("core","list_namespace"),"Deployment":("apps","list_deployment_for_all_namespaces"),
 "StatefulSet":("apps","list_stateful_set_for_all_namespaces"),"DaemonSet":("apps","list_daemon_set_for_all_namespaces"),
 "Job":("batch","list_job_for_all_namespaces"),"CronJob":("batch","list_cron_job_for_all_namespaces"),
}
def _cursor(binding,token):
    return None if token is None else "cursor-"+digest([binding["binding_id"],token])
def _check_token(token):
    require(token is None or isinstance(token,str) and 0<len(token)<=16384,"invalid_provider_cursor")
    return token
def _aws_scope(sts,ec2,scope):
    r=sts.get_caller_identity()
    require(isinstance(r,dict) and r.get("Account")==scope["account_id"] and ec2.meta.region_name==scope["region"],"provider_scope_mismatch")
def _aws_page(ec2,scope,token):
    args={"MaxResults":MAX_PAGE_ROWS,"IncludeManagedResources":True}
    if token is not None:args["NextToken"]=token
    r=ec2.describe_instances(**args)
    require(isinstance(r,dict) and isinstance(r.get("Reservations"),list),"invalid_aws_response")
    rows=[]
    for reservation in r["Reservations"]:
        require(isinstance(reservation,dict) and reservation.get("OwnerId")==scope["account_id"] and isinstance(reservation.get("Instances"),list),"provider_scope_mismatch")
        for instance in reservation["Instances"]:
            require(isinstance(instance,dict) and isinstance(instance.get("State"),dict),"invalid_aws_instance")
            rows.append({"instance_id":instance.get("InstanceId"),"state":instance["State"].get("Name")})
    return rows,_check_token(r.get("NextToken")),None
def _kube_scope(clients,scope):
    # The kube-system Namespace UID is an operator-selected stable cluster identity marker.
    marker=clients["core"].read_namespace("kube-system",_request_timeout=(5,20))
    require(marker.metadata.uid==scope["cluster_uid"],"provider_scope_mismatch")
def _kube_page(clients,scope,token,version):
    api,method=KUBE_LIST[scope["resource_kind"]]
    args={"limit":MAX_PAGE_ROWS,"_request_timeout":(5,30)}
    if token is not None:args["_continue"]=token
    r=getattr(clients[api],method)(**args)
    require(isinstance(r.items,list) and isinstance(r.metadata.resource_version,str) and bool(r.metadata.resource_version),"invalid_kubernetes_response")
    require(version is None or r.metadata.resource_version==version,"kubernetes_snapshot_changed")
    rows=[]
    for item in r.items:
        # The selected list operation determines the resource kind. If the API
        # explicitly reports a different kind, refuse the page.
        require(getattr(item,"kind",None) in (None,scope["resource_kind"]),"provider_kind_mismatch")
        rows.append({"uid":item.metadata.uid,"resource_kind":scope["resource_kind"]})
    return rows,_check_token(getattr(r.metadata,"_continue",None) or None),r.metadata.resource_version

def collect(config,cycle_id,aws_clients=None,kube_clients=None,clock=utc_now,max_pages=MAX_PAGES,max_rows=MAX_ROWS,github_client=None):
    """Collect enabled binding scopes; failures remain partial/unknown, never zero."""
    tenant=config_check(config);identifier(cycle_id)
    require(type(max_pages) is int and 1<=max_pages<=MAX_PAGES and type(max_rows) is int and 1<=max_rows<=MAX_ROWS,"live_collection_bounds")
    started=clock();timestamp(started)
    profile=config["discovery_profile"];bindings=config["inventory_bindings"]
    export_id="live-"+digest([tenant,cycle_id,started])
    envelope={"record_type":"inventory_exports","contract_version":"1.0","tenant_id":tenant,"export_id":export_id,"exports":[]}
    # Validate independently supplied bindings before any provider API call.
    normalize(envelope,bindings,profile,started)
    reports=[];pages_used=rows_used=0
    for binding in bindings["bindings"]:
        adapter=binding["adapter"];scope=binding["scope"]
        if adapter=="aws_ec2_projection_v1" and aws_clients is not None:
            def verify():_aws_scope(aws_clients[0],aws_clients[1][scope["region"]],scope)
            def page(token,version):return _aws_page(aws_clients[1][scope["region"]],scope,token)
        elif adapter=="kubernetes_list_projection_v1" and kube_clients is not None:
            def verify():_kube_scope(kube_clients,scope)
            def page(token,version):return _kube_page(kube_clients,scope,token,version)
        elif adapter=="github_repository_projection_v1" and github_client is not None:
            session=github_client.session(scope)
            def verify():session.verify()
            def page(token,version):return session.page(token,version)
        else:continue
        pages=[];tokens=set();seen_rows=set();token=None;version=None;reason=None
        try:
            verify()
            while True:
                if pages_used>=max_pages or rows_used>=max_rows:
                    reason="collection_capacity";break
                rows,nxt,version=page(token,version)
                require(nxt is None or nxt not in tokens,"provider_cursor_cycle")
                require(len(rows)<=max_rows-rows_used,"collection_row_limit")
                keys=[]
                for row in rows:
                    native,_=_row(adapter,scope,row,binding["slice"]["kind"]);keys.append(native)
                require(len(keys)==len(set(keys)) and not set(keys)&seen_rows,"duplicate_provider_asset")
                seen_rows.update(keys)
                pages.append({"cursor_in":_cursor(binding,token),"cursor_out":_cursor(binding,nxt),"declared_count":len(rows),"rows":rows})
                pages_used+=1;rows_used+=len(rows)
                if nxt is None:break
                tokens.add(nxt);token=nxt
            # Recheck authority after collection. A mismatch invalidates all positive claims.
            try:verify()
            except Exception:
                pages=[];reason="provider_scope_unverified"
        except ContractError as exc:
            reason=str(exc)
            if reason=="provider_scope_mismatch":pages=[]
        except Exception:
            # A vendor/transport exception may contain credentials or URLs; never expose it.
            reason="provider_collection_failed"
        # Even a partial GitHub page sequence must still belong to the bound
        # installation at the end of this collection attempt.
        if adapter=="github_repository_projection_v1" and reason is not None and pages:
            try:verify()
            except Exception:pages=[];reason="provider_scope_unverified"
        status="complete" if pages and reason is None else "partial" if pages else "unknown"
        envelope["exports"].append({"binding_id":binding["binding_id"],"scope":scope,"collected_at":started,
                                   "collection_status":status,"pages":pages})
        reports.append({"binding_id":binding["binding_id"],"status":status,"reason":reason})
    ended=clock();require(timestamp(ended)>=timestamp(started),"collector_clock_regressed")
    normalize(envelope,bindings,profile,ended)
    return {"record_type":"collection_cycle","contract_version":"1.0","tenant_id":tenant,"cycle_id":cycle_id,
            "evaluated_at":ended,"inventory_exports":envelope,"delivery_evidence":None},reports
