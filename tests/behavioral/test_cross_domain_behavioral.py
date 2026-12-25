import json,pathlib,unittest
import jsonschema,yaml
from scripts.run_behavioral_pack import RUNNERS,load
ROOT=pathlib.Path(__file__).resolve().parents[2]
class CrossDomainBehavioralTests(unittest.TestCase):
 @classmethod
 def setUpClass(cls):
  cls.fs=json.loads((ROOT/"behavioral/schemas/cross-domain-finding.schema.json").read_text());cls.ds=json.loads((ROOT/"behavioral/schemas/cross-domain-detector.schema.json").read_text())
 def run_case(self,dp,tp,ep):
  d=yaml.safe_load((ROOT/dp).read_text());jsonschema.validate(d,self.ds);out=RUNNERS[d["id"]](d,load(ROOT/tp),load(ROOT/ep))
  for f in out:jsonschema.validate(f,self.fs);self.assertNotIn("command_line",json.dumps(f))
  return out
 def test_windows_lineage_novelty(self):
  f=self.run_case("behavioral/detectors/endpoint/windows/process_lineage/detector.yaml","tests/behavioral/cross-domain/windows-training.jsonl","tests/behavioral/cross-domain/windows-evaluation.jsonl")
  self.assertEqual("novel_shell_parent_child_pair",f[0]["signal"])
 def test_identity_sequence(self):
  f=self.run_case("behavioral/detectors/identity/service_principal_sequence/detector.yaml","tests/behavioral/cross-domain/empty-training.jsonl","tests/behavioral/cross-domain/identity-evaluation.jsonl")
  self.assertEqual(1080,f[0]["evidence"]["elapsed_seconds"])
 def test_cloud_operation_burst(self):
  f=self.run_case("behavioral/detectors/cloud/api_operation_burst/detector.yaml","tests/behavioral/cross-domain/cloud-training.jsonl","tests/behavioral/cross-domain/cloud-evaluation.jsonl")
  self.assertEqual(10,f[0]["evidence"]["evaluation_operation_count"])
 def test_ai_sensitive_and_novel_tool(self):
  f=self.run_case("behavioral/detectors/ai/agent_tool_behavior/detector.yaml","tests/behavioral/cross-domain/ai-training.jsonl","tests/behavioral/cross-domain/ai-evaluation.jsonl")
  self.assertEqual({"sensitive_tool_invocation","novel_tool_invocation"},{x["signal"] for x in f})
 def test_windows_cold_start_does_not_emit_novelty(self):
  d=yaml.safe_load((ROOT/"behavioral/detectors/endpoint/windows/process_lineage/detector.yaml").read_text())
  training=load(ROOT/"tests/behavioral/cross-domain/windows-training.jsonl")[:10]
  evaluation=load(ROOT/"tests/behavioral/cross-domain/windows-evaluation.jsonl")
  self.assertEqual([],RUNNERS[d["id"]](d,training,evaluation))
 def test_cloud_cold_start_suppresses_burst(self):
  d=yaml.safe_load((ROOT/"behavioral/detectors/cloud/api_operation_burst/detector.yaml").read_text())
  training=load(ROOT/"tests/behavioral/cross-domain/cloud-training.jsonl")[:20]
  evaluation=load(ROOT/"tests/behavioral/cross-domain/cloud-evaluation.jsonl")
  self.assertEqual([],RUNNERS[d["id"]](d,training,evaluation))
 def test_ai_known_safe_tool_is_not_flagged(self):
  d=yaml.safe_load((ROOT/"behavioral/detectors/ai/agent_tool_behavior/detector.yaml").read_text())
  training=load(ROOT/"tests/behavioral/cross-domain/ai-training.jsonl")
  safe=[{"@timestamp":"2026-12-25T11:00:00Z","event":{"id":"safe-1"},"ai":{"agent":{"id":"agent-pseudo-1","tool":{"name":"search","risk":"low"}}}}]
  self.assertEqual([],RUNNERS[d["id"]](d,training,safe))
 def test_identity_correlation_does_not_cross_targets_or_failed_actions(self):
  d=yaml.safe_load((ROOT/"behavioral/detectors/identity/service_principal_sequence/detector.yaml").read_text())
  e=[{"@timestamp":"2026-12-25T10:00:00Z","event":{"id":"x1","outcome":"success","action":"service_principal_credential_added"},"identity":{"target":{"id":"a","type":"service_principal"},"actor":{"id":"actor-a"}}},{"@timestamp":"2026-12-25T10:10:00Z","event":{"id":"x2","outcome":"success","action":"privileged_role_assignment_added"},"identity":{"target":{"id":"b","type":"service_principal"},"actor":{"id":"actor-b"}}}]
  self.assertEqual([],RUNNERS[d["id"]](d,[],e))
 def test_failed_identity_action_does_not_correlate(self):
  d=yaml.safe_load((ROOT/"behavioral/detectors/identity/service_principal_sequence/detector.yaml").read_text())
  e=[{"@timestamp":"2026-12-25T10:00:00Z","event":{"id":"x1","outcome":"failure","action":"service_principal_credential_added"},"identity":{"target":{"id":"a","type":"service_principal"},"actor":{"id":"actor-a"}}},{"@timestamp":"2026-12-25T10:10:00Z","event":{"id":"x2","outcome":"success","action":"privileged_role_assignment_added"},"identity":{"target":{"id":"a","type":"service_principal"},"actor":{"id":"actor-b"}}}]
  self.assertEqual([],RUNNERS[d["id"]](d,[],e))
 def test_event_id_is_mandatory(self):
  d=yaml.safe_load((ROOT/"behavioral/detectors/endpoint/windows/process_lineage/detector.yaml").read_text())
  e={"@timestamp":"2026-12-25T10:00:00Z","user":{"id":"u"},"host":{"id":"h"},"process":{"parent":{"name":"explorer.exe"},"name":"powershell.exe"}}
  with self.assertRaisesRegex(ValueError,"event.id is required"):
   RUNNERS[d["id"]](d,[],[e])
if __name__=="__main__":unittest.main()
