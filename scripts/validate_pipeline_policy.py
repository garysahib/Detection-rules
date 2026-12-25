"""Validate source- and SIEM-neutral enterprise telemetry policy invariants."""
from pathlib import Path
import sys
import yaml

POLICY = Path(__file__).resolve().parents[1] / "pipelines/policies/telemetry-pipeline-policy-v1.yaml"


def require(condition, message):
    if not condition:
        raise ValueError(message)


def main():
    try:
        data = yaml.safe_load(POLICY.read_text(encoding="utf-8"))
        require(isinstance(data, dict), "policy must be a YAML mapping")
        require(data.get("policy_version"), "policy_version is required")
        require(data.get("mode") == "enforce", "mode must be enforce")
        scope = data.get("scope", {})
        require(scope.get("sources") == ["*"], "baseline scope must be vendor-neutral")
        require(scope.get("normalized_contract_strategy") == "ocsf_preferred_not_mandatory",
                "OCSF must be preferred, not mandatory for every source")
        require(scope.get("siem_projection") == "backend_specific",
                "SIEM projections must remain backend-specific")
        reference = scope.get("reference_backend", {})
        require(reference.get("name") == "elastic" and reference.get("version") == "9.5",
                "Elastic 9.5 must remain a reference backend, not the only backend")
        require(reference.get("projection") == "ecs", "Elastic reference projection must be ECS")
        invariants = {
            "integrity": ["preserve_original_event", "preserve_normalized_event",
                          "record_pipeline_version", "record_schema_version"],
            "filtering": ["security_stream_must_be_complete",
                          "cost_optimization_stream_must_be_separate",
                          "every_exclusion_requires_policy_id_and_reason"],
            "resilience": ["idempotent_processing", "dead_letter_queue", "replay_supported"],
            "observability": ["alert_on_unexplained_event_loss"],
            "deployment": ["require_nonproduction_simulation", "require_mapping_validation",
                           "require_security_owner_approval"],
        }
        for section, keys in invariants.items():
            for key in keys:
                require(data.get(section, {}).get(key) is True, f"{section}.{key} must be true")
        require(data["filtering"].get("pre_detection_sampling") is False,
                "pre-detection sampling must be disabled")
        require(data["filtering"].get("pre_detection_drop") is False,
                "pre-detection dropping must be disabled")
        require(data["enrichment"].get("overwrite_endpoint_observed_values") is False,
                "enrichment must not overwrite endpoint-observed values")
        require(data["deployment"].get("automatic_production_deployment") is False,
                "automatic production deployment must remain disabled")
        metrics = set(data.get("observability", {}).get("required_metrics", []))
        required = {"events_received", "events_normalized", "events_projected",
                    "events_quarantined", "events_dropped", "enrichment_failures",
                    "hydration_failures", "processing_latency", "source_to_detection_lag",
                    "schema_drift_count"}
        require(required.issubset(metrics), "required operational metrics are incomplete")
    except (OSError, yaml.YAMLError, ValueError, TypeError, KeyError) as exc:
        print(f"Pipeline policy validation failed: {exc}", file=sys.stderr)
        return 1
    print("Vendor-neutral enterprise telemetry pipeline policy validation passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
