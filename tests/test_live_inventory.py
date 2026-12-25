from copy import deepcopy
from pathlib import Path
from types import SimpleNamespace as N
import unittest,json
from defense.collection_runtime import read_cycle,evaluate_cycle
from defense.live_inventory import collect
from defense.engine import ContractError
P=Path(__file__).resolve().parents[1]/"defense/runtime_examples/config.json"
AT="2026-12-25T12:00:30Z"
class STS:
    def __init__(self,account="000000000000"):self.account=account
    def get_caller_identity(self):return {"Account":self.account}
class EC2:
    meta=N(region_name="us-west-2")
    def __init__(self,pages):self.pages=list(pages);self.calls=[]
    def describe_instances(self,**kw):
        self.calls.append(kw)
        r=self.pages.pop(0)
        if isinstance(r,Exception):raise r
        return r
def page(ids,token=None,owner="000000000000"):
    r={"Reservations":[{"OwnerId":owner,"Instances":[{"InstanceId":i,"State":{"Name":"running"},"SecretTag":"never-export"} for i in ids]}]}
    if token:r["NextToken"]=token
    return r
class Kube:
    def __init__(self,marker="synthetic-cluster-a",changed=False):self.marker=marker;self.changed=changed;self.calls=[]
    def read_namespace(self,*a,**kw):return N(metadata=N(uid=self.marker))
    def list_deployment_for_all_namespaces(self,**kw):
        self.calls.append(kw)
        if "_continue" not in kw:return N(items=[N(metadata=N(uid="uid-1"),kind="Deployment")],metadata=N(resource_version="1",_continue="secret-token"))
        return N(items=[N(metadata=N(uid="uid-2"),kind="Deployment")],metadata=N(resource_version="2" if self.changed else "1",_continue=None))
    def list_service_for_all_namespaces(self,**kw):return N(items=[],metadata=N(resource_version="2",_continue=None))
class CollectorTests(unittest.TestCase):
    def setUp(self):self.c=read_cycle(P)
    def go(self,ec2=None,sts=None,kube=None,**kw):
        return collect(self.c,"cycle-live",(sts or STS(),{"us-west-2":ec2}) if ec2 else None,{"core":kube,"apps":kube,"batch":kube} if kube else None,clock=lambda:AT,**kw)
    def test_project_ec2_and_kube(self):
        ec2=EC2([page(["i-00000000000000001"],"secret-aws-token"),page(["i-00000000000000002"])])
        kube=Kube();cycle,r=self.go(ec2,kube=kube)
        self.assertEqual([x["status"] for x in r],["complete","complete","complete"])
        self.assertEqual(evaluate_cycle(self.c,cycle)["graph"]["summary"]["observed_assets"],4)
        raw=json.dumps(cycle);self.assertNotIn("secret-aws-token",raw);self.assertNotIn("secret-token",raw);self.assertNotIn("SecretTag",raw)
        self.assertEqual(ec2.calls[1]["NextToken"],"secret-aws-token")
        self.assertTrue(ec2.calls[0]["IncludeManagedResources"]);self.assertNotIn("Filters",ec2.calls[0]);self.assertNotIn("label_selector",kube.calls[0])
    def test_scope_mismatch_zero_positive_claims(self):
        c,r=self.go(EC2([page(["i-00000000000000001"])]),sts=STS("111111111111"))
        self.assertEqual(r[0]["status"],"unknown");self.assertEqual(c["inventory_exports"]["exports"][0]["pages"],[])
    def test_wrong_reservation_owner_invalidates_previous(self):
        c,r=self.go(EC2([page(["i-00000000000000001"],"x"),page(["i-00000000000000002"],owner="111111111111")]))
        self.assertEqual(r[0]["status"],"unknown");self.assertEqual(c["inventory_exports"]["exports"][0]["pages"],[])
    def test_partial_failure_preserves_prior_page(self):
        c,r=self.go(EC2([page(["i-00000000000000001"],"next"),RuntimeError("secret-credential")]))
        self.assertEqual(r[0]["status"],"partial");self.assertEqual(len(c["inventory_exports"]["exports"][0]["pages"]),1)
        self.assertNotIn("secret-credential",json.dumps(r))
    def test_cursor_cycle_and_duplicate(self):
        for second in [page(["i-00000000000000002"],"next"),page(["i-00000000000000001"])]:
            _,r=self.go(EC2([page(["i-00000000000000001"],"next"),second]));self.assertEqual(r[0]["status"],"partial")
    def test_page_budget(self):
        _,r=self.go(EC2([page(["i-00000000000000001"],"next")]),max_pages=1)
        self.assertEqual(r[0]["reason"],"collection_capacity")
    def test_kube_snapshot_change_and_wrong_marker(self):
        _,r=self.go(kube=Kube(changed=True));self.assertEqual(r[0]["status"],"partial")
        c,r=self.go(kube=Kube(marker="wrong"));self.assertTrue(all(x["status"]=="unknown" for x in r))
        self.assertEqual(evaluate_cycle(self.c,c)["graph"]["summary"]["observed_assets"],0)
    def test_scope_validation_before_read(self):
        self.c["inventory_bindings"]["bindings"][0]["slice"]["namespace"]="wrong"
        ec2=EC2([])
        with self.assertRaises(ContractError):self.go(ec2)
        self.assertEqual(ec2.calls,[])
