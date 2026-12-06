# Keyfront on your résumé and in interviews

Present it as a personal project, not production work. Every number below was measured on your own
machine (PERFORMANCE.md). Rerun the load test before an interview so you can quote your own figures.

## Projects section

**Keyfront: Multi-DRM License & Device-Trust Service** | Java 21, ECDSA/ECDH, JWT, TOTP, SQL, Cassandra, JFR
*github.com/<you>/keyfront*

- Designed and built a **DRM license server** in Java that delivers content keys for multiple DRM
  systems (W3C EME Clear Key, plus device-sealed keys using ECDH P-256, HKDF and AES-GCM) through one
  pipeline. It enforces subscriptions, rentals, territories, per-track **hardware security levels**
  (UHD only on L1) and concurrent-stream limits.
- Built **device trust and authentication**: device certificates verified against a device CA,
  per-request **ECDSA signatures** with nonce and timestamp replay protection, **TOTP one-time
  passwords** (RFC 6238) for pairing devices to accounts, and **device-bound Ed25519 JWTs** that are
  useless if stolen.
- **Profiled with JFR** under load, found that key sealing took 65% of CPU, and redesigned it to one
  ECDH per license. That raised throughput from about 1,900 to about 3,200 licenses/s (1.65×) and
  halved p99 latency (63 → 34 ms). I also removed a cache that the profile showed added nothing.
- Modeled **relational** entitlements (one-query rights check) and **Cassandra** tables for audit,
  anti-piracy and fleet-wide stream leases (time-bucketed partitions, TWCS and TTLs, LWT
  compare-and-set). Content keys are envelope-encrypted under versioned KEKs with online rotation.
- Found through a longer load test that a threshold-based cache sweep scanned 400k entries per
  request after one minute (p99 34 → 219 ms); replaced it with a time-throttled sweep and verified
  a 120 s run holds 3,158 licenses/s at 34 ms p99.
- 30 tests: RFC test vectors, plus end-to-end HTTP tests for replay, token theft, forged devices,
  OTP brute force, revocation and key rotation.

## Posting coverage

| The posting asks for | Where it is in Keyfront |
|---|---|
| Design and build DRM technologies (FairPlay, PlayReady, Widevine) | `DrmSystem` adapter boundary; Clear Key and sealed-key systems; security levels per track; CENC (AES-CTR) decryption in the demo |
| Verify device signatures | `DeviceCa.verify`, `ProofVerifier` (ECDSA P-256 over method, path, body, nonce and time) |
| Manage device one-time passwords | `Otp` (HOTP/TOTP, RFC vectors), `PairingService` (attempt limit, TTL, single use) |
| Ensure the security of user tokens | `TokenService`: pinned algorithm, key rotation, revocation, device binding (`cnf.jkt`) |
| Measure, profile and tune performance | `LoadTest`, `/metrics`, JFR profile, before/after in PERFORMANCE.md |
| Relational databases and data modeling | `schema.sql`, single-join entitlement query |
| Cassandra / NoSQL | `cassandra/schema.cql`: query-first tables, bucketing, TWCS, LWT |
| End-to-end ownership, ambiguous problems | Threat model, honest scope (README "What is real and what is simulated"), scaling plan |

## Talking points (practice these out loud)

1. **"Walk me through a license request."** Follow the 9 steps in the README. Say *why* each check
   comes in that order: cheap checks first, and the nonce is recorded only after the signature
   verifies so forged requests can't fill the cache.
2. **"Why can't a stolen token be used?"** The token carries the thumbprint of the device's key, and
   every request must be signed by that key. This is the same idea as DPoP (RFC 9449) and Apple's
   App Attest.
3. **"Why both SQL and Cassandra?"** Rights need transactions and immediate consistency. Event and
   lease data is high-volume, append-only and read by known keys, which is Cassandra's strength. Then
   explain the `(user_id, day)` partition and why per-title data is bucketed.
4. **"Tell me about a performance problem."** Use the PERFORMANCE.md story: measured baseline,
   profile, the surprise (sealing at 65%, not the database), the fix, the measured result, and the
   cache you *removed* because the data said it didn't help.
5. **"What would you do differently in production?"** HSM/KMS for the KEKs; vendor SDK adapters;
   Redis or Cassandra for nonces and leases; a token-verification cache (23% of CPU); a native crypto
   provider; mTLS between services.
6. **"What doesn't it do?"** Be direct: the proprietary DRM wire formats need vendor licenses. Being
   clear about scope is a strength in a security interview.
