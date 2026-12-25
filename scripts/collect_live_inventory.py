#!/usr/bin/env python3
"""Explicit read-only provider inventory collection; writes a sanitized cycle to stdout."""
import argparse,json,os,sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from defense.collection_runtime import read_cycle
from defense.engine import ContractError
from defense.inventory_adapters import identifier
from defense.live_inventory import collect
def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--config",type=Path,required=True);p.add_argument("--cycle-id",required=True)
    p.add_argument("--aws",action="store_true");p.add_argument("--aws-profile");p.add_argument("--github",action="store_true",help="use metadata-only GitHub App inventory; JWT supplied externally via WARDLATTICE_GITHUB_APP_JWT")
    kube=p.add_mutually_exclusive_group();kube.add_argument("--kube-context");kube.add_argument("--kube-in-cluster",action="store_true")
    a=p.parse_args()
    if not (a.aws or a.kube_context or a.kube_in_cluster or a.github):p.error("explicitly enable at least one collector")
    if a.aws_profile and not a.aws:p.error("--aws-profile requires --aws")
    try:
        config=read_cycle(a.config);identifier(a.cycle_id)
        aws=None;k8s=None;github=None
        if a.aws:
            import boto3
            from botocore.config import Config
            session=boto3.Session(profile_name=a.aws_profile)
            settings=Config(connect_timeout=5,read_timeout=30,retries={"max_attempts":2,"mode":"standard"})
            regions={b["scope"]["region"] for b in config["inventory_bindings"]["bindings"] if b["adapter"]=="aws_ec2_projection_v1"}
            if not regions:raise ContractError("no_aws_binding")
            aws=(session.client("sts",region_name=sorted(regions)[0],config=settings),{r:session.client("ec2",region_name=r,config=settings) for r in regions})
        if a.kube_context or a.kube_in_cluster:
            from kubernetes import client,config as kubeconfig
            conf=client.Configuration()
            if a.kube_context:kubeconfig.load_kube_config(context=a.kube_context,client_configuration=conf)
            else:kubeconfig.load_incluster_config(client_configuration=conf)
            if not conf.verify_ssl:raise ContractError("kubernetes_tls_verification_required")
            api=client.ApiClient(conf)
            k8s={"core":client.CoreV1Api(api),"apps":client.AppsV1Api(api),"batch":client.BatchV1Api(api)}
        if a.github:
            from defense.github_inventory import GitHubCloudClient
            if not any(b["adapter"]=="github_repository_projection_v1" for b in config["inventory_bindings"]["bindings"]):raise ContractError("no_github_binding")
            github=GitHubCloudClient(os.environ.get("WARDLATTICE_GITHUB_APP_JWT"))
        cycle,report=collect(config,a.cycle_id,aws,k8s,github_client=github)
    except ContractError as exc:print("DENIED: "+str(exc),file=sys.stderr);return 2
    except Exception:print("DENIED: provider_configuration_or_dependency_error",file=sys.stderr);return 2
    print(json.dumps({"collection":report},sort_keys=True),file=sys.stderr)
    print(json.dumps(cycle,indent=2,sort_keys=True))
    return 0
if __name__=="__main__":sys.exit(main())
