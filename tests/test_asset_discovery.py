"""Synthetic asset graph, provenance, scope and coverage regression tests."""
from copy import deepcopy
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from jsonschema import Draft202012Validator
from defense.engine import ContractError, digest, load_json
from defense.discovery import SCHEMA, asset_id, compare, reconcile, validate

ROOT = Path(__file__).resolve().parents[1]
FIX = ROOT / "defense" / "discovery_examples"
AT = "2026-12-25T12:00:30Z"
PREVIOUS_AT = "2026-12-25T11:00:30Z"


class DiscoveryTests(unittest.TestCase):
    def setUp(self):
        self.profile, self.bundle, self.previous = [load_json(FIX / (name + ".json"))
                                                   for name in ("profile", "current", "previous")]

    def run_graph(self):
        return reconcile(self.bundle, self.profile, AT)

    def diff(self):
        return compare(self.previous, PREVIOUS_AT, self.bundle, self.profile, AT)

    def batch(self, source, kind):
        return next(b for b in self.bundle["batches"] if b["source_id"] == source and b["slice"]["kind"] == kind)

    def node(self, report, native_id):
        return next(a for a in report["assets"] if a["key"]["native_id"] == native_id)

    def coverage(self, report, source, kind):
        return next(c for c in report["coverage"] if c["source_id"] == source and c["slice"]["kind"] == kind)

    def reject(self, reason):
        with self.assertRaisesRegex(ContractError, reason):
            self.run_graph()

    def test_schema_and_examples(self):
        Draft202012Validator.check_schema(json.loads(SCHEMA.read_text()))
        validate("profile", self.profile)
        validate("bundle", self.bundle)
        validate("graph", self.run_graph())
        validate("comparison", self.diff())

    def test_deterministic_reconciliation(self):
        report = self.run_graph()
        self.assertEqual(report, self.run_graph())
        self.assertEqual(report["summary"]["observed_assets"], 9)
        self.assertEqual(report["summary"]["stale_only_assets"], 1)
        self.assertEqual(report["summary"]["relationships"], 8)
        self.assertEqual(report["summary"]["assets_with_attribute_conflicts"], 1)
        self.assertEqual(report["summary"]["expected_slices"], 14)
        self.assertEqual(report["summary"]["slices_claimed_complete"], 11)
        self.assertEqual(report["summary"]["slices_requiring_review"], 3)
        self.assertEqual(report["summary"]["telemetry_readiness"], "not_assessed")
        self.assertEqual(report["summary"]["enterprise_visibility"], "not_established")
        self.assertFalse(report["live_authorization"])

    def test_inputs_are_not_mutated(self):
        before = deepcopy((self.bundle, self.profile, self.previous))
        self.diff()
        self.assertEqual(before, (self.bundle, self.profile, self.previous))

    def test_stable_id_with_multiple_sources(self):
        graph = self.run_graph()
        n = self.node(graph, "synthetic-deployment-uid-01")
        self.assertEqual(n["asset_id"], asset_id(n["key"]))
        self.assertEqual(n["fresh_source_ids"], ["lab-cnapp", "lab-kube"])
        self.assertEqual(n["corroboration"], "multiple_attributed_groups")
        self.assertEqual(len(n["claims"]), 2)

    def test_mirrored_sources_do_not_inflate_independence(self):
        n = self.node(self.run_graph(), "synthetic-node-01")
        self.assertEqual(len(n["fresh_source_ids"]), 2)
        self.assertEqual(n["attributed_independence_groups"], ["lab-cloud-inventory"])
        self.assertEqual(n["corroboration"], "single_attributed_group")

    def test_conflicting_network_exposure_preserved(self):
        n = self.node(self.run_graph(), "synthetic-service-uid-01")
        self.assertEqual(n["attributes"]["network_exposure"]["status"], "conflicting")
        self.assertIsNone(n["attributes"]["network_exposure"]["value"])
        self.assertEqual(n["attributes"]["network_exposure"]["reported_values"], ["internal_only", "internet_exposed"])
        self.assertIn("attribute_conflict:network_exposure", n["review_reasons"])

    def test_unknown_attributes_do_not_become_low_risk(self):
        n = self.node(self.run_graph(), "synthetic-payments-application")
        self.assertEqual(n["attributes"]["network_exposure"]["status"], "unknown")
        self.assertIsNone(n["attributes"]["network_exposure"]["value"])

    def test_known_and_unknown_claims_do_not_hide_the_unknown(self):
        batch = self.batch("lab-cicd", "service")
        batch["observations"][0]["attributes"]["network_exposure"] = "unknown"
        n = self.node(self.run_graph(), "synthetic-service-uid-01")
        self.assertEqual(n["attributes"]["network_exposure"]["value"], "internet_exposed")
        self.assertEqual(n["attributes"]["network_exposure"]["unknown_source_ids"], ["lab-cicd"])

    def test_stale_tool_claim_is_not_fresh_presence(self):
        n = self.node(self.run_graph(), "synthetic-tool-01")
        self.assertEqual(n["status"], "stale_only")
        self.assertEqual(n["corroboration"], "no_fresh_claim")
        self.assertIsNone(n["attributes"]["lifecycle"]["value"])
        self.assertEqual(n["claims"][0]["attributes"]["lifecycle"], "active")
        self.assertFalse(n["claims"][0]["fresh"])

    def test_stale_positive_does_not_override_fresh_conflicting_claim(self):
        self.batch("lab-cicd", "service")["observations"][0]["observed_at"] = "2026-12-25T10:00:00Z"
        n = self.node(self.run_graph(), "synthetic-service-uid-01")
        self.assertEqual(n["attributes"]["network_exposure"]["value"], "internet_exposed")
        self.assertEqual(n["stale_source_ids"], ["lab-cicd"])
        self.assertEqual(n["corroboration"], "single_attributed_group")

    def test_stale_batch_does_not_make_coverage_complete(self):
        batch = self.batch("lab-cloud", "cloud_compute")
        batch["collected_at"] = "2026-12-25T10:00:00Z"
        batch["observations"][0]["observed_at"] = batch["collected_at"]
        graph = self.run_graph()
        self.assertEqual(self.coverage(graph, "lab-cloud", "cloud_compute")["status"], "stale")
        self.assertEqual(self.node(graph, "synthetic-node-01")["fresh_source_ids"], ["lab-cnapp"])

    def test_fresh_batch_with_stale_record(self):
        graph = self.run_graph()
        c = self.coverage(graph, "lab-ai", "ai_tool")
        self.assertEqual(c["status"], "stale_records_review_required")
        self.assertEqual(c["stale_asset_count"], 1)

    def test_missing_source_not_empty(self):
        c = self.coverage(self.run_graph(), "lab-network", "api")
        self.assertEqual(c["status"], "missing")
        self.assertIsNone(c["asset_count"])
        self.assertIsNone(c["batch_digest"])

    def test_complete_empty_slice_does_not_prove_absence(self):
        batch = self.batch("lab-dns", "domain")
        batch["observations"] = []
        batch["asset_count"] = 0
        graph = self.run_graph()
        c = self.coverage(graph, "lab-dns", "domain")
        self.assertEqual(c["status"], "claimed_complete")
        self.assertEqual(c["asset_count"], 0)
        self.assertEqual(graph["summary"]["enterprise_visibility"], "not_established")

    def test_empty_bundle_explicit_missing_slices(self):
        self.bundle["batches"] = []
        graph = self.run_graph()
        self.assertEqual(graph["assets"], [])
        self.assertEqual(graph["summary"]["slices_requiring_review"], 14)
        self.assertTrue(all(c["status"] == "missing" for c in graph["coverage"]))

    def test_all_slices_claim_complete_still_not_enterprise_visibility(self):
        source = self.profile["sources"][0]
        self.profile["sources"] = [source]
        self.bundle["batches"] = [self.batch("lab-cloud", "cloud_compute")]
        g = self.run_graph()
        self.assertEqual(g["summary"]["configured_coverage"], "all_configured_slices_claim_complete")
        self.assertEqual(g["summary"]["enterprise_visibility"], "not_established")
        self.assertEqual(g["summary"]["telemetry_readiness"], "not_assessed")

    def test_relationship_does_not_manufacture_asset(self):
        g = self.run_graph()
        e = next(x for x in g["relationships"] if x["kind"] == "uses_tool")
        self.assertEqual(e["endpoint_status"]["to"], "not_observed")
        self.assertIn("relationship_endpoint_not_current", e["review_reasons"])
        self.assertNotIn(e["to_asset_id"], {a["asset_id"] for a in g["assets"]})

    def test_graph_application_to_artifact_and_service(self):
        g = self.run_graph()
        aid = self.node(g, "synthetic-payments-application")["asset_id"]
        types = {e["kind"] for e in g["relationships"] if e["from_asset_id"] == aid}
        self.assertEqual(types, {"deployed_from", "depends_on"})
        svc = self.node(g, "synthetic-service-uid-01")
        self.assertIn("routes_to", {e["kind"] for e in g["relationships"] if e["from_asset_id"] == svc["asset_id"]})

    def test_exact_identity_not_native_id_alone(self):
        key = deepcopy(self.batch("lab-cloud", "cloud_compute")["observations"][0]["asset"])
        for field, value in (("tenant_id", "other"), ("namespace", "other"), ("kind", "host"), ("native_id", "Synthetic-node-01")):
            self.assertNotEqual(asset_id(key), asset_id({**key, field: value}))

    def test_provenance_and_graph_digest(self):
        g = self.run_graph()
        self.assertEqual(g["bundle_digest"], digest(self.bundle))
        self.assertEqual(g["profile_digest"], digest(self.profile))
        b = self.batch("lab-cloud", "cloud_compute")
        node = self.node(g, "synthetic-node-01")
        proof = next(c for c in node["claims"] if c["source_id"] == "lab-cloud")
        self.assertEqual(proof["claim_digest"], digest(b["observations"][0]))
        self.assertEqual(self.coverage(g, "lab-cloud", "cloud_compute")["batch_digest"], digest(b))

    def test_retirement_claim_requires_review(self):
        self.batch("lab-cloud", "cloud_compute")["observations"][0]["attributes"]["lifecycle"] = "retirement_reported"
        n = self.node(self.run_graph(), "synthetic-node-01")
        self.assertEqual(n["status"], "observed_current")
        self.assertIn("retirement_requires_independent_verification", n["review_reasons"])

    def test_bundle_tenant_mismatch(self):
        self.bundle["tenant_id"] = "other"
        self.reject("discovery_tenant_mismatch")

    def test_batch_tenant_mismatch(self):
        self.bundle["batches"][0]["tenant_id"] = "other"
        self.reject("discovery_tenant_mismatch")

    def test_asset_tenant_mismatch(self):
        self.bundle["batches"][0]["observations"][0]["asset"]["tenant_id"] = "other"
        self.reject("discovery_tenant_mismatch")

    def test_relationship_target_tenant_mismatch(self):
        self.batch("lab-kube", "workload")["relationships"][0]["to"]["tenant_id"] = "other"
        self.reject("discovery_tenant_mismatch")

    def test_relationship_origin_tenant_mismatch(self):
        self.batch("lab-kube", "workload")["relationships"][0]["from"]["tenant_id"] = "other"
        self.reject("discovery_tenant_mismatch")

    def test_unallowlisted_source(self):
        self.bundle["batches"][0]["source_id"] = "lab-imposter"
        self.reject("discovery_source_not_allowlisted")

    def test_unallowlisted_slice(self):
        self.bundle["batches"][0]["slice"]["namespace"] = "other"
        self.reject("discovery_slice_not_allowlisted")

    def test_observation_outside_slice(self):
        self.bundle["batches"][0]["observations"][0]["asset"]["kind"] = "host"
        self.reject("discovery_observation_outside_slice")

    def test_link_origin_outside_slice(self):
        self.batch("lab-kube", "workload")["relationships"][0]["from"]["kind"] = "service"
        self.reject("discovery_observation_outside_slice")

    def test_link_target_outside_allowlist(self):
        self.batch("lab-kube", "workload")["relationships"][0]["to"]["namespace"] = "other"
        self.reject("discovery_relationship_target_not_allowlisted")

    def test_link_kind_not_allowlisted(self):
        self.batch("lab-kube", "workload")["relationships"][0]["kind"] = "owns" # unsupported schema enum
        self.reject("invalid_discovery_bundle")
        self.batch("lab-kube", "workload")["relationships"][0]["kind"] = "depends_on"
        self.reject("discovery_relationship_not_allowlisted")

    def test_link_invalid_typed_target(self):
        link = self.batch("lab-kube", "workload")["relationships"][0]
        link["kind"] = "authenticates_as"
        self.reject("invalid_relationship_target_kind")

    def test_self_edge(self):
        b = self.batch("lab-kube", "workload")
        b["relationships"][0]["to"] = deepcopy(b["relationships"][0]["from"])
        self.reject("self_relationship_not_supported")

    def test_duplicate_batch_slice(self):
        self.bundle["batches"].append(deepcopy(self.bundle["batches"][0]))
        self.reject("duplicate_discovery_batch_or_slice")

    def test_duplicate_batch_id_different_slice(self):
        self.bundle["batches"][1]["batch_id"] = self.bundle["batches"][0]["batch_id"]
        self.reject("duplicate_discovery_batch_or_slice")

    def test_duplicate_asset_semantic(self):
        b = self.bundle["batches"][0]
        other = deepcopy(b["observations"][0]);other["evidence_id"] = "extra-evidence"
        b["observations"].append(other)
        b["asset_count"] = 2
        self.reject("duplicate_discovery_asset_in_slice")

    def test_duplicate_relationship_semantic(self):
        b = self.batch("lab-kube", "workload")
        other = deepcopy(b["relationships"][0]);other["evidence_id"] = "extra-link"
        b["relationships"].append(other)
        b["relationship_count"] += 1
        self.reject("duplicate_discovery_relationship_in_slice")

    def test_duplicate_evidence_across_sources(self):
        self.bundle["batches"][1]["observations"][0]["evidence_id"] = self.bundle["batches"][0]["observations"][0]["evidence_id"]
        self.reject("duplicate_discovery_evidence")

    def test_coverage_evidence_not_reused_as_asset_evidence(self):
        self.bundle["batches"][0]["observations"][0]["evidence_id"] = self.bundle["batches"][0]["coverage_evidence_id"]
        self.reject("duplicate_discovery_evidence")

    def test_duplicate_source(self):
        s = deepcopy(self.profile["sources"][0]);s["max_age_seconds"] += 1
        self.profile["sources"].append(s)
        self.reject("duplicate_discovery_source")

    def test_asset_count_mismatch(self):
        self.bundle["batches"][0]["asset_count"] = 0
        self.reject("discovery_count_mismatch")

    def test_relationship_count_mismatch(self):
        self.batch("lab-kube", "workload")["relationship_count"] = 0
        self.reject("discovery_count_mismatch")

    def test_future_collection(self):
        self.bundle["batches"][0]["collected_at"] = "2026-12-25T12:01:00Z"
        self.reject("future_or_inconsistent_discovery_timestamp")

    def test_observation_after_collection(self):
        self.bundle["batches"][0]["observations"][0]["observed_at"] = "2026-12-25T12:00:01Z"
        self.reject("future_or_inconsistent_discovery_timestamp")

    def test_relationship_after_collection(self):
        self.batch("lab-kube", "workload")["relationships"][0]["observed_at"] = "2026-12-25T12:00:01Z"
        self.reject("future_or_inconsistent_discovery_timestamp")

    def test_bool_count_and_unknown_extra_fields(self):
        self.bundle["batches"][0]["asset_count"] = True
        self.reject("invalid_discovery_bundle")
        self.bundle["batches"][0]["asset_count"] = 1
        self.bundle["batches"][0]["observations"][0]["raw_event"] = "not retained"
        self.reject("invalid_discovery_bundle")

    def test_global_size_bound_before_schema(self):
        with patch("defense.discovery.MAX_OBSERVATIONS", 1):
            self.reject("too_many_discovery_observations")

    def test_prior_comparison_preserves_missing_asset_identity(self):
        r = self.diff()
        changes = {x["key"]["native_id"]:x for x in r["asset_changes"]}
        self.assertEqual(changes["synthetic-legacy-service-uid"]["status"], "not_observed_review_required")
        self.assertEqual(changes["synthetic-payments-application"]["status"], "newly_observed")
        self.assertEqual(changes["synthetic-tool-01"]["status"], "stale_review_required")
        self.assertFalse(r["absence_is_retirement"])

    def test_previous_relationship_missing_not_closed(self):
        self.batch("lab-ai", "ai_agent")["relationships"] = []
        self.batch("lab-ai", "ai_agent")["relationship_count"] = 0
        self.assertIn("not_observed_review_required", [x["status"] for x in self.diff()["relationship_changes"]])

    def test_prior_scope_and_time(self):
        with self.assertRaisesRegex(ContractError, "discovery_previous_not_older"):
            compare(self.previous, AT, self.bundle, self.profile, AT)
        self.previous["tenant_id"] = "other"
        with self.assertRaisesRegex(ContractError, "discovery_tenant_mismatch"):
            self.diff()

    def test_exact_bundle_replay(self):
        with self.assertRaisesRegex(ContractError, "discovery_bundle_replayed"):
            compare(self.previous, PREVIOUS_AT, self.previous, self.profile, AT)

    def test_cli_json_and_comparison(self):
        process = subprocess.run([sys.executable, str(ROOT/"scripts/run_asset_discovery.py"),
                                  "--bundle",str(FIX/"current.json"),"--profile",str(FIX/"profile.json"),
                                  "--at",AT,"--previous-bundle",str(FIX/"previous.json"),"--previous-at",PREVIOUS_AT],
                                 capture_output=True,text=True)
        self.assertEqual(process.returncode,0,process.stderr)
        self.assertEqual(json.loads(process.stdout),self.diff())

    def test_cli_duplicate_json_key_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)/"bad.json"
            path.write_text('{"record_type":"discovery_bundle","record_type":"other"}')
            p = subprocess.run([sys.executable,str(ROOT/"scripts/run_asset_discovery.py"),"--bundle",str(path),
                                "--profile",str(FIX/"profile.json"),"--at",AT],capture_output=True,text=True)
            self.assertEqual(p.returncode,2)
            self.assertIn("duplicate_json_key",p.stderr)
            self.assertEqual(p.stdout,"")


if __name__ == "__main__":
    unittest.main()
