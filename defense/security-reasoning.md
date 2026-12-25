# Optional language-model security reasoning (experimental)

The model is a **review-only suggestion selector**, not the detector, policy
decision point or executor. Wardlattice functions without a model.

```bash
python scripts/run_security_reasoning.py learning \
  --champion defense/learning_examples/champion_training.json \
  --candidate defense/learning_examples/candidate_training.json \
  --evaluation defense/learning_examples/evaluation.json \
  --policy defense/learning_examples/policy.json \
  --replay defense/reasoning_examples/learning-reply.json --at 2026-12-25T12:00:00Z
```

The fictional replay is the default demonstration of the provider-neutral
`Reasoner` protocol. Independently recompute learning evaluation or enterprise
triage to build a minimized fact packet, then let the model select only
allowed recommendation codes grounded in exact fact IDs. The protocol never
accepts a supplied model risk score, tool call, command, policy, approval,
arbitrary rule text or authorization. Malformed, unsupported, duplicate or
ungrounded selections are rejected. Output is always review-required.

## Optional local small model

For an adopter-managed model server implementing the nonstreaming
OpenAI-compatible chat-completions wire shape, replace `--replay ...` with
`--local-model YOUR_LOCAL_MODEL_ID --local-port 8080`. No specific model
weights, runtime or server are bundled, downloaded or started. The adapter
posts to exactly `http://127.0.0.1:PORT/v1/chat/completions`, does not use
proxies, redirects, DNS or credentials, and bounds response size and socket
timeout. It expects exactly one finished assistant message containing JSON;
no tools or function calls. It accepts no remote URLs. Actual local server
compatibility must be tested by adopters; CI uses replay and mocked HTTP
responses only. Socket timeouts are not an end-to-end wall-time deadline;
isolate and bound the model process independently.

No raw telemetry, command lines, prompt contents, package names, CVE identifiers,
tenant/target IDs or free-text advisory descriptions enter the model packet.
Only enumerated feature/assessment facts and aggregated metrics are sent;
the report binds the deterministic source and packet digests. Even these
coarse metrics may be sensitive — choose an independently controlled local
server and govern retention, network egress, model integrity and access.
Loopback is not authentication or isolation; the server may itself forward
requests. Operator must ensure its actual deployment is private.

The model can omit useful recommendations or make poor selections even
within allowed codes. A human must review; none of these outputs changes
a baseline, detection, response policy or authorization boundary. The
enterprise and lab engines remain unchanged. The reasoning CLI exits 2 on
invalid input/output or unavailable local model; an empty valid recommendation
list is not evidence that risk is absent. No model performance or live system
compatibility is claimed.
