# Cryptographically authenticated approval workflow (experimental local gateway)

This replaces trust in a plain attributed approval record with an independently configured Ed25519 verification boundary for the existing visibility repair **simulation**. It is not a production identity provider, approval UI, human presence attestation or live execution service. The identity broker must actually authenticate a human (including MFA) and independently associate their identity with an authorized signing key. The gateway does not mint a human assertion or hold any private keys.

1. Issue a random, short-lived, tenant-bound request only after independently recomputing an exact proposal requiring approval. It binds the proposal digest, visibility policy, gateway key policy, action, proposer, nonce and issue/expiry.
2. An external trusted identity broker signs a challenge-bound human authentication assertion (subject, issuer, audience, authentication time, expiry, MFA result and request digest).
3. The independently authorized user's Ed25519 key signs a payload containing the request digest, signed assertion digest and exact approval record. The broker and approver keys must be distinct. Approver keys are scoped to subject and explicit high-impact action kinds; the existing visibility policy still must allow that approver.
4. Verify both signatures over deterministic JSON with separate domain prefixes, enforce exact scope, time, key/subject authorization and challenge binding, recompute the original visibility decision and transact one-time acceptance/rejection in a local SQLite ledger. Invalid attempts do not consume a valid pending request; signed rejection does. No approval can override an independent policy denial.
5. Store a digest-bound receipt including the signed artifacts and recomputed simulation decision, not a production authorization token. The database is tenant/key-policy pinned, bounded to 10,000 requests and requires separately administered protection, retention and key rotation. Local digests are not independent audit storage.

Use the optional workflow CLI:

```bash
python scripts/run_signed_approval.py --help
```

Provide independently protected public-key policy, original visibility inputs, ledger, assessment time and exact proposal ID to issue. Pass the request ID and signed identity/approval envelopes to accept. CLI uses the real clock, so the historical synthetic example must be exercised through tests with explicit fixture clock. Key encoding is canonical standard base64 of 32-byte Ed25519 public key and 64-byte signature. Signature message is domain prefix followed by UTF-8-compatible ASCII JSON with sorted keys and compact separators, as implemented in signing_message. Broker and approver must verify request content with an independently trusted UI before signing.

The cryptography dependency is pinned for CI. Tests generate ephemeral keypairs, check valid signatures, tampering, MFA, action/subject separation, challenge replay, expiry, signed rejection and restart. No private key is checked in; no IdP or real human identity integration tested. Operational deployment requires key custody/revocation, authenticated identity provider integration, secure UI, approval service separation and independent audit. All output remains simulation-only, executed false and live authorization false.
