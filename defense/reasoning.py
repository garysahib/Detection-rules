"""Optional local-model reasoning over minimized, deterministic review facts.

A model can select review recommendations, never supply executable plans,
risk scores, approval, policy, arbitrary rule text or deployment authorization.
"""
from __future__ import annotations
import http.client
import json
import re
from typing import Protocol

from defense.engine import ContractError, digest, _unique_object, _reject_nonfinite
from defense.enterprise import triage
from defense.learning import propose

MAX_REPLY = 64 * 1024
MODEL_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:/-]{0,127}")
INSTRUCTIONS = ("Select only listed recommendation codes and their exact fact IDs. "
                "Return one JSON object with recommendations (array of objects with code and fact_id). "
                "No other keys, no prose, no commands, no authorization. Empty array is allowed.")


def require(condition, reason):
    if not condition:
        raise ContractError(reason)


def _packet(kind, facts, source_digest):
    return {"contract_version": "1.0", "task": kind, "facts": facts, "source_digest": source_digest}


def learning_packet(champion, candidate, evaluation, policy, at):
    report = propose(champion, candidate, evaluation, policy, at)
    codes = ["review_detection_candidate"] if report["candidate_metrics"]["tp"] + report["candidate_metrics"]["fn"] else []
    if report["status"] == "candidate_ready_for_review":
        codes.append("review_baseline_candidate")
    else:
        codes.append("investigate_learning_quality")
    if report["drift"]["absolute_shift"] > policy["max_median_shift"] or any("shift" in r for r in report["review_reasons"]):
        codes.append("investigate_drift")
    fact = {"fact_id": "learning-0", "feature": report["scope"]["feature"],
            "status": report["status"], "champion_metrics": report["champion_metrics"],
            "candidate_metrics": report["candidate_metrics"], "drift": report["drift"],
            "review_reasons": report["review_reasons"], "allowed_codes": sorted(codes)}
    return _packet("learning", [fact], digest(report))


def exposure_packet(snapshot, profile, at):
    report = triage(snapshot, profile, at)
    facts = []
    for i, record in enumerate(report["exposure_assessments"]):
        codes = sorted(set(record["recommendations"]) & {
            "investigate_behavior", "monitor_for_advisory", "prioritize_patch_validation",
            "review_compensating_controls", "escalate_incident_review", "verify_patch_effectiveness",
            "verify_affected_component", "review_intelligence_conflict",
        })
        facts.append({"fact_id": f"exposure-{i}", "classification": record["classification"],
                      "band": record["band"], "applicability": record["applicability"],
                      "patch_status": record["patch_status"], "allowed_codes": codes})
    if report["status"] == "review_required":
        facts.append({"fact_id": "coverage-review", "status": "review_required",
                      "allowed_codes": ["verify_inventory_and_sources"]})
    return _packet("exposure", facts, digest(report))


class Reasoner(Protocol):
    """Provider-neutral model boundary; implementation is trusted adapter code."""
    provider: str
    model_id: str

    def complete(self, packet: dict) -> dict: ...


class ReplayReasoner:
    provider = "offline_replay"
    model_id = "synthetic-model-output"

    def __init__(self, answer):
        self.answer = answer

    def complete(self, packet):
        return self.answer


class LoopbackReasoner:
    """Opt-in OpenAI-compatible local inference. No DNS, redirects or credentials."""
    provider = "loopback_chat"

    def __init__(self, model_id, port=8080, timeout=20):
        require(isinstance(model_id, str) and MODEL_ID.fullmatch(model_id), "invalid_model_id")
        require(type(port) is int and 1 <= port <= 65535, "invalid_model_port")
        require(type(timeout) is int and 1 <= timeout <= 60, "invalid_model_timeout")
        self.model_id, self.port, self.timeout = model_id, port, timeout

    def complete(self, packet):
        payload = {"model": self.model_id, "temperature": 0, "max_tokens": 1024,
                   "stream": False, "messages": [{"role": "system", "content": INSTRUCTIONS},
                   {"role": "user", "content": json.dumps(packet, sort_keys=True, separators=(",", ":"))}]}
        # http.client connects directly to the literal loopback address; no proxy
        # discovery, redirects, caller-supplied URLs, external data or API keys.
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=self.timeout)
        try:
            conn.request("POST", "/v1/chat/completions", json.dumps(payload).encode(),
                         {"Content-Type": "application/json", "Accept": "application/json"})
            response = conn.getresponse()
            require(response.status == 200, "local_model_http_error")
            body = response.read(MAX_REPLY + 1)
            require(len(body) <= MAX_REPLY, "local_model_reply_too_large")
            obj = json.loads(body.decode("utf-8"), object_pairs_hook=_unique_object, parse_constant=_reject_nonfinite)
            require(isinstance(obj, dict) and isinstance(obj.get("choices"), list) and len(obj["choices"]) == 1,
                    "invalid_model_response")
            choice = obj["choices"][0]
            require(isinstance(choice, dict) and choice.get("finish_reason") == "stop", "incomplete_model_response")
            message = choice.get("message")
            require(isinstance(message, dict) and message.get("role") == "assistant"
                    and not message.get("tool_calls") and not message.get("function_call")
                    and isinstance(message.get("content"), str), "invalid_model_message")
            return json.loads(message["content"], object_pairs_hook=_unique_object, parse_constant=_reject_nonfinite)
        except ContractError:
            raise
        except (OSError, ValueError, UnicodeError, http.client.HTTPException, RecursionError):
            raise ContractError("local_model_unavailable_or_invalid") from None
        finally:
            conn.close()


def _select(packet, reasoner):
    # Send no raw event, PII, CVE ID, target ID, source ID, tool arguments or
    # textual advisory content. Model only chooses from deterministic facts.
    answer = reasoner.complete(json.loads(json.dumps(packet)))
    require(isinstance(answer, dict) and set(answer) == {"recommendations"}, "invalid_reasoning_output")
    items = answer["recommendations"]
    require(isinstance(items, list) and len(items) <= 16, "invalid_reasoning_recommendations")
    allowed = {f["fact_id"]: set(f["allowed_codes"]) for f in packet["facts"]}
    seen = set()
    for item in items:
        require(isinstance(item, dict) and set(item) == {"fact_id", "code"} and
                isinstance(item["fact_id"], str) and isinstance(item["code"], str), "invalid_reasoning_item")
        pair = (item["fact_id"], item["code"])
        require(pair[0] in allowed and pair[1] in allowed[pair[0]], "ungrounded_model_recommendation")
        require(pair not in seen, "duplicate_model_recommendation")
        seen.add(pair)
    return {"record_type": "reasoning_review", "contract_version": "1.0", "mode": "advisory_only",
            "provider": reasoner.provider, "model_id": reasoner.model_id, "packet": packet,
            "packet_digest": digest(packet), "recommendations": sorted(items, key=lambda x: (x["fact_id"], x["code"])),
            "status": "review_required", "live_authorization": False}


def reason_learning(champion, candidate, evaluation, policy, at, reasoner):
    return _select(learning_packet(champion, candidate, evaluation, policy, at), reasoner)


def reason_exposure(snapshot, profile, at, reasoner):
    return _select(exposure_packet(snapshot, profile, at), reasoner)
