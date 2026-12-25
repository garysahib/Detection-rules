import copy
import json
from pathlib import Path
import unittest
from unittest.mock import patch, MagicMock
from defense.engine import ContractError, load_json, digest
from defense.reasoning import ReplayReasoner, LoopbackReasoner, reason_learning, reason_exposure, MAX_REPLY

D=Path(__file__).resolve().parents[1]/"defense"
AT="2026-12-25T12:00:00Z"
class ReasoningTests(unittest.TestCase):
    def setUp(self):
        self.inputs=[load_json(D/"learning_examples"/(n+".json")) for n in ("champion_training","candidate_training","evaluation","policy")]
        self.answer=load_json(D/"reasoning_examples"/"learning-reply.json")
    def run_model(self, answer=None):
        return reason_learning(*self.inputs,AT,ReplayReasoner(self.answer if answer is None else answer))
    def test_replay_and_packet_privacy(self):
        r=self.run_model()
        self.assertEqual(r,self.run_model())
        self.assertFalse(r["live_authorization"])
        self.assertEqual(r["packet_digest"],digest(r["packet"]))
        contents=json.dumps(r["packet"])
        for forbidden in ("lab-tenant","synthetic-service","lab-telemetry","lab-sample","lab-analyst"):
            self.assertNotIn(forbidden,contents)
    def test_reject_unknown_code(self):
        with self.assertRaisesRegex(ContractError,"ungrounded_model_recommendation"):
            self.run_model({"recommendations":[{"fact_id":"learning-0","code":"execute"}]})
    def test_reject_unknown_fact(self):
        with self.assertRaisesRegex(ContractError,"ungrounded_model_recommendation"):
            self.run_model({"recommendations":[{"fact_id":"invented","code":"review_baseline_candidate"}]})
    def test_reject_raw_commands(self):
        with self.assertRaisesRegex(ContractError,"invalid_reasoning_output"):
            self.run_model({"recommendations":[],"command":"arbitrary"})
    def test_reject_item_with_extra_fields(self):
        self.answer["recommendations"][0]["approval"]=True
        with self.assertRaisesRegex(ContractError,"invalid_reasoning_item"):
            self.run_model()
    def test_duplicate_recommendation(self):
        self.answer["recommendations"].append(copy.deepcopy(self.answer["recommendations"][0]))
        with self.assertRaisesRegex(ContractError,"duplicate_model_recommendation"):
            self.run_model()
    def test_model_cannot_override_failed_gate(self):
        self.inputs[1]["samples"][0]["value"]=100
        for sample in self.inputs[1]["samples"]:
            sample["value"]=50
        with self.assertRaisesRegex(ContractError,"ungrounded_model_recommendation"):
            self.run_model()
    def test_empty_model_review(self):
        self.assertEqual(self.run_model({"recommendations":[]})["recommendations"],[])
    def test_exposure_privacy_and_grounding(self):
        s=load_json(D/"enterprise_examples/snapshot.json")
        p=load_json(D/"enterprise_examples/profile.json")
        r=reason_exposure(s,p,"2026-12-25T12:00:30Z",ReplayReasoner({"recommendations":[]}))
        self.assertTrue(r["packet"]["facts"])
        self.assertNotIn("CVE-",json.dumps(r["packet"]))
        self.assertNotIn("synthetic-host-01",json.dumps(r["packet"]))
    def mocked(self, body, status=200):
        response=MagicMock(status=status)
        response.read.return_value=body
        conn=MagicMock()
        conn.getresponse.return_value=response
        return conn
    def reply(self, **extra):
        return json.dumps({"choices":[{"finish_reason":"stop","message":{"role":"assistant","content":json.dumps(self.answer),**extra}}]}).encode()
    def test_loopback_adapter(self):
        conn=self.mocked(self.reply())
        with patch("defense.reasoning.http.client.HTTPConnection",return_value=conn) as create:
            r=reason_learning(*self.inputs,AT,LoopbackReasoner("local-small",8080))
        create.assert_called_once_with("127.0.0.1",8080,timeout=20)
        self.assertEqual(conn.request.call_args.args[:2],("POST","/v1/chat/completions"))
        self.assertEqual(r["provider"],"loopback_chat")
        conn.close.assert_called_once()
    def test_redirect_not_followed(self):
        with patch("defense.reasoning.http.client.HTTPConnection",return_value=self.mocked(b"",302)):
            with self.assertRaisesRegex(ContractError,"local_model_http_error"):
                reason_learning(*self.inputs,AT,LoopbackReasoner("local-small"))
    def test_oversize_reply(self):
        with patch("defense.reasoning.http.client.HTTPConnection",return_value=self.mocked(b"x"*(MAX_REPLY+1))):
            with self.assertRaisesRegex(ContractError,"local_model_reply_too_large"):
                reason_learning(*self.inputs,AT,LoopbackReasoner("local-small"))
    def test_tool_call_refused(self):
        with patch("defense.reasoning.http.client.HTTPConnection",return_value=self.mocked(self.reply(tool_calls=[{"id":"1"}]))):
            with self.assertRaisesRegex(ContractError,"invalid_model_message"):
                reason_learning(*self.inputs,AT,LoopbackReasoner("local-small"))
    def test_invalid_json(self):
        with patch("defense.reasoning.http.client.HTTPConnection",return_value=self.mocked(b"not json")):
            with self.assertRaisesRegex(ContractError,"local_model_unavailable_or_invalid"):
                reason_learning(*self.inputs,AT,LoopbackReasoner("local-small"))
    def test_model_id_validation(self):
        for name,port in [("https://bad?url",8080),("local",0),("local",True)]:
            with self.assertRaises(ContractError):
                LoopbackReasoner(name,port)
