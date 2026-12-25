from copy import deepcopy
import json,tempfile,unittest
from pathlib import Path
from unittest.mock import patch
from defense.collection_runtime import read_cycle,evaluate_cycle,CycleStore
from defense.discovery import compare,reconcile
from defense.engine import ContractError
from defense.github_inventory import GitHubCloudClient,_next,_transport
from defense.live_inventory import collect
from defense.temporal_graph import historical_graph
from defense.threat_model import model

CONFIG=Path(__file__).resolve().parents[1]/"defense/github_examples/config.json"
AT="2026-12-25T12:00:30Z";LATER="2026-12-25T12:01:30Z"
JWT="synthetic.jwt.value";TOKEN="synthetic-installation-token"
def repo(id=1,name="orders",**kw):
    x={"id":id,"name":name,"full_name":"lab-org/"+name,"owner":{"id":300,"type":"Organization","login":"lab-org"},
       "default_branch":"main","visibility":"private","archived":False,"disabled":False,
       "description":"sensitive-description","clone_url":"https://example.invalid/do-not-export","permissions":{"admin":True}}
    x.update(kw);return x
def page(rows,total=None,link=None):
    return {"total_count":len(rows) if total is None else total,"repositories":rows},link
def link(n=2,host="api.github.com"):
    return f'<https://{host}/installation/repositories?page={n}&per_page=100>; rel="next"'
class API:
    def __init__(self,pages,installation_overrides=None,permissions=None,post_verify_overrides=None):
        self.pages=list(pages);self.calls=[];self.verify_count=0;self.installation=installation_overrides or {};self.permissions=permissions or {"metadata":"read"}
        self.post_verify=post_verify_overrides or {}
    def __call__(self,method,path,token,body=None):
        self.calls.append((method,path,token,body))
        if path=="/app/installations/100":
            self.verify_count+=1
            x={"id":100,"app_id":200,"account":{"id":300,"type":"Organization"},"target_type":"Organization","repository_selection":"selected","suspended_at":None}
            x.update(self.installation)
            if self.verify_count>1:x.update(self.post_verify)
            return x,None
        if method=="POST":return {"token":TOKEN,"permissions":self.permissions,"expires_at":"2026-12-25T12:50:00Z"},None
        x=self.pages.pop(0)
        if isinstance(x,Exception):raise x
        return x
class GithubInventoryTests(unittest.TestCase):
    def setUp(self):self.c=read_cycle(CONFIG)
    def go(self,api,at=AT,cycle="github-one",**kw):
        return collect(self.c,cycle,clock=lambda:at,github_client=GitHubCloudClient(JWT,api,clock=lambda:at),**kw)
    def test_paginated_read_only_inventory_graph_and_signal_expectations(self):
        api=API([page([repo(1)],2,link()),page([repo(2,"billing",visibility="public")],2)])
        cycle,r=self.go(api);self.assertEqual(r[0]["status"],"complete")
        g=evaluate_cycle(self.c,cycle)
        self.assertEqual(len(g["graph"]["assets"]),2);self.assertEqual(len(g["assurance"]["results"]),8)
        self.assertFalse(g["delivery_evidence_supplied"])
        for a in g["graph"]["assets"]:
            self.assertEqual(a["key"]["kind"],"source_repository")
            self.assertEqual(a["attributes"]["network_exposure"]["status"],"unknown")
            self.assertEqual(a["attributes"]["environment"]["status"],"unknown")
            self.assertIn("repository_metadata",a["claims"][0])
        self.assertEqual(api.calls[1],("POST","/app/installations/100/access_tokens",JWT,{"permissions":{"metadata":"read"}}))
        self.assertEqual(api.calls[2][1],"/installation/repositories?per_page=100&page=1")
        self.assertEqual(api.calls[3][1],"/installation/repositories?per_page=100&page=2")
        self.assertEqual(api.calls[2][2],TOKEN);self.assertEqual(api.verify_count,2)
        raw=json.dumps([cycle,r,g])
        for secret in (TOKEN,JWT,"sensitive-description","clone_url","permissions"):self.assertNotIn(secret,raw)
    def test_stable_identity_renames_and_temporal_history(self):
        a,_=self.go(API([page([repo(123)])]))
        b,_=self.go(API([page([repo(123,"orders-v2",default_branch="release/main",visibility="internal"),repo(456,"new-service")])]),LATER,"github-two")
        aa=evaluate_cycle(self.c,a);bb=evaluate_cycle(self.c,b)
        d=compare(aa["bundle"],AT,bb["bundle"],self.c["discovery_profile"],LATER)
        statuses={x["key"]["native_id"]:x["status"] for x in d["asset_changes"]}
        self.assertEqual(statuses,{"github.com/repository/123":"claims_changed_review","github.com/repository/456":"newly_observed"})
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/"collection.db"
            with CycleStore(path,self.c) as s:s.process(a,AT);s.process(b,LATER)
            hist=historical_graph(path,self.c,LATER)
            target=next(x for x in hist["assets"] if x["last_record"]["key"]["native_id"].endswith("/123"))
            self.assertEqual(len(target["transitions"]),2)
            self.assertEqual(target["last_record"]["claims"][0]["repository_metadata"]["full_name"],"lab-org/orders-v2")
    def test_missing_repo_is_not_retirement(self):
        a,_=self.go(API([page([repo()])]))
        b,_=self.go(API([page([])]),LATER,"github-two")
        aa=evaluate_cycle(self.c,a);bb=evaluate_cycle(self.c,b)
        d=compare(aa["bundle"],AT,bb["bundle"],self.c["discovery_profile"],LATER)
        self.assertEqual(d["asset_changes"][0]["status"],"not_observed_review_required")
        self.assertEqual(len(bb["graph"]["assets"]),0)
    def test_installation_wrong_owner_app_selection_suspension(self):
        for bad in ({"app_id":201},{"id":101},{"account":{"id":999,"type":"Organization"}},{"repository_selection":"all"},{"suspended_at":AT}):
            api=API([],bad)
            cycle,r=self.go(api);self.assertEqual(r[0]["status"],"unknown");self.assertEqual(len(api.calls),1)
            self.assertEqual(cycle["inventory_exports"]["exports"][0]["pages"],[])
    def test_post_collection_scope_and_repo_owner_mismatch_invalidate_earlier_pages(self):
        for api in (
            API([page([repo()])],post_verify_overrides={"suspended_at":AT}),
            API([page([repo()],2,link()),page([repo(2,"bad",owner={"id":999,"type":"Organization","login":"bad"})],2)])
        ):
            cycle,r=self.go(api);self.assertEqual(r[0]["status"],"unknown");self.assertEqual(cycle["inventory_exports"]["exports"][0]["pages"],[])
    def test_refuses_broader_installation_token(self):
        api=API([],permissions={"metadata":"read","contents":"write"})
        cycle,r=self.go(api);self.assertEqual(r[0]["status"],"unknown");self.assertEqual(len(api.calls),2)
        self.assertNotIn(TOKEN,json.dumps([cycle,r]))
    def test_incomplete_changed_counts_and_duplicate_preserve_only_scoped_partial(self):
        for second in (page([repo(2,"other")],3),page([repo()],2),RuntimeError("secret-provider-message")):
            api=API([page([repo()],2,link()),second]);cycle,r=self.go(api)
            self.assertEqual(r[0]["status"],"partial");self.assertEqual(api.verify_count,2)
            self.assertEqual(len(cycle["inventory_exports"]["exports"][0]["pages"]),1)
            self.assertNotIn("secret-provider-message",json.dumps([cycle,r]))
        _,r=self.go(API([page([repo()],2)]));self.assertEqual(r[0]["status"],"unknown")
    def test_pagination_cross_host_and_capacity(self):
        api=API([page([repo()],2,link(host="example.invalid"))])
        _,r=self.go(api);self.assertEqual(r[0]["status"],"unknown");self.assertEqual(len(api.calls),3)
        api=API([page([repo()],2,link())]);_,r=self.go(api,max_pages=1);self.assertEqual(r[0]["status"],"partial")
        for invalid in (link(3),'<https://api.github.com/other?page=2&per_page=100>; rel="next"',link()+", "+link()):
            with self.assertRaises(ContractError):_next(invalid,1)
    def test_http_transport_denies_unapproved_paths_and_methods_before_network(self):
        with patch("defense.github_inventory.build_opener") as op:
            for method,path,body in (("GET","/repos/lab/x/contents",None),("DELETE","/app/installations/100",None),("POST","/app/installations/100/access_tokens",{"permissions":{"contents":"write"}})):
                with self.assertRaises(ContractError):_transport(method,path,JWT,body)
            op.assert_not_called()
    def test_scope_validation_before_network_and_graph_metadata_binding(self):
        api=API([]);bad=deepcopy(self.c)
        self.c["inventory_bindings"]["bindings"][0]["scope"]["owner_id"]="not-id"
        with self.assertRaises(ContractError):self.go(api)
        self.assertEqual(api.calls,[]);self.c=bad
        cycle,_=self.go(API([page([repo()])]))
        out=evaluate_cycle(self.c,cycle);bundle=deepcopy(out["bundle"])
        bundle["batches"][0]["observations"][0]["repository_metadata"]["repository_id"]="999"
        with self.assertRaisesRegex(ContractError,"repository_metadata_scope_mismatch"):reconcile(bundle,self.c["discovery_profile"],AT)
    def test_repo_threat_model_hypotheses_not_findings(self):
        cycle,_=self.go(API([page([repo()])]))
        r=evaluate_cycle(self.c,cycle);tenant=self.c["tenant_id"]
        cpolicy={"record_type":"environment_context_policy","contract_version":"1.0","tenant_id":tenant,"policy_id":"repo-context","zones":[],"sources":[]}
        claims={"record_type":"environment_context_claims","contract_version":"1.0","tenant_id":tenant,"graph_id":r["graph"]["graph_id"],"bundle_id":"repo-context-claims","asset_claims":[],"flow_claims":[]}
        tm=model(r["bundle"],self.c["discovery_profile"],cpolicy,claims,AT)
        self.assertTrue(any(t["template_id"]=="repository-change-integrity" for t in tm["scenarios"]))
        self.assertTrue(all(not t["compromise_established"] for t in tm["scenarios"]))
