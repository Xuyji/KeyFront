# Keyfront: a multi-DRM license and device-trust service

[![CI](https://github.com/Xuyji/KeyFront/actions/workflows/ci.yml/badge.svg)](https://github.com/Xuyji/KeyFront/actions/workflows/ci.yml)

Keyfront is the backend that decides whether a device may play a piece of protected media, and if
it may, delivers the content keys in a form only that device can use. It covers what a streaming
service's DRM team owns:

- **License delivery** for several DRM systems behind one pipeline: W3C EME **Clear Key**, plus a
  **sealed** system that encrypts each content key to the device's hardware key, the property that
  FairPlay, Widevine and PlayReady provide.
- **Device trust:** devices carry a certificate from a device CA, and every request is signed by the
  device's private key.
- **One-time-password pairing** of a new device to an account (TOTP, RFC 6238).
- **Device-bound user tokens:** Ed25519 JWTs that are useless without the device's private key.
- **Entitlements and output policy:** subscriptions, purchases, rentals, territories, security levels
  per track (UHD only on hardware DRM) and a concurrent-stream limit.
- **Key management:** envelope encryption of content keys under versioned KEKs, with online rotation.
- **Performance work:** a load generator, Prometheus metrics and JFR profiling. Measured,
  profiled and tuned to 1.65× throughput: see [PERFORMANCE.md](PERFORMANCE.md).

Java 21, no framework: the JDK's HTTP server on virtual threads, the JDK's crypto, Jackson, and H2
for the relational store. 30 tests, including the official RFC test vectors and end-to-end HTTP tests
of every attack the design defends against.

```
mvn test                                          # 30 tests
mvn -q -DskipTests package
java -jar target/keyfront-1.0.0.jar demo          # end-to-end walkthrough, about 2 s
java -jar target/keyfront-1.0.0.jar loadtest      # 500 devices, 64 clients, 20 s
```

## What the demo shows

```
 5. Register a device whose certificate is signed by an unknown CA: HTTP 401 bad_device_cert
 6. TV starts pairing and shows code 705169 (rotates every 30 s)
 7. Alice's phone submits a wrong code: HTTP 401 bad_code
 9. TV completes pairing and gets a device-bound token: HTTP 200
11. TV (L1) asks for a sealed license for title-show-001: HTTP 200, tracks ["SD","HD","AUDIO","UHD"]
12. TV opens the sealed SD key with its private key and decrypts a CENC (AES-CTR) sample: matches the original
13. Laptop (L3) asks for a Clear Key license: HTTP 200, tracks ["SD","AUDIO"] (no HD/UHD keys for software DRM)
14. An attacker replays a captured TV request byte for byte: HTTP 401 replayed_request
15. Laptop presents the TV's stolen token: HTTP 401 token_not_bound
16. Tablet starts a third stream (alice's limit is 2): HTTP 429 too_many_streams
19. Bob plays a US-only song from Canada: HTTP 451 not_in_territory
21. The revoked TV asks again: HTTP 401 device_revoked
22. Revoking freed a stream slot, so the tablet can play: HTTP 200
```

## Architecture

```
 device (TV, phone, browser)                          Keyfront
 ┌──────────────────────────┐   signed request   ┌──────────────────────────────────────────────┐
 │ signing key  (P-256)     │ ─────────────────▶ │ HttpApi  (JDK HttpServer, virtual threads)   │
 │ encryption key (P-256)   │   + bearer token   │   ├─ ProofVerifier   device signature, nonce │
 │ device cert from the CA  │                    │   ├─ TokenService    Ed25519 JWT, cnf.jkt    │
 └──────────────────────────┘ ◀───────────────── │   ├─ DeviceRegistry  cert check, revocation  │
          license: keys sealed to the device     │   ├─ PairingService  TOTP device pairing     │
                                                 │   └─ LicenseService                          │
                                                 │        ├─ Entitlements ── SQL (H2/Postgres)  │
                                                 │        ├─ StreamLeases   concurrency limit   │
                                                 │        ├─ KeyVault       KEK envelope (HSM)  │
                                                 │        ├─ DrmSystem      clearkey | sealed   │
                                                 │        └─ AuditLog ───── Cassandra model     │
                                                 └──────────────────────────────────────────────┘
```

| Package | Responsibility |
|---|---|
| `crypto` | AES-GCM, AES-CTR (CENC), HKDF, ECDSA/Ed25519, ECDH. `KeyVault`: envelope encryption with KEK versions. `SealedBox`: ECIES to a device key. |
| `device` | `DeviceCa`: certificate issue and verify. `DeviceRegistry`. `Otp`: HOTP/TOTP. `PairingService`. |
| `auth` | `TokenService`: JWS with key rotation and revocation. `ProofVerifier`: request signatures and replay protection. |
| `license` | `Entitlements` (SQL), `LicenseService` (the pipeline), `DrmSystem` adapters, `StreamLeases`, `AuditLog`, `KeyRotation`. |
| `http` | Routing, RFC 9457 problem responses, body limits, `Metrics` (Prometheus text), `LatencyHistogram`. |
| `client` | `DeviceClient`: a simulated device used by the demo, the load test and the tests. |

## A license request, step by step

`POST /v1/license/{clearkey|sealed}?title=…`, with a body in the W3C Clear Key request format (`{"kids":[…]}`).

1. **Token.** Verify the Ed25519 signature with the algorithm pinned, then issuer, expiry, revocation and scope.
2. **Device.** Load the device; reject it if revoked or its certificate has expired.
3. **Proof of possession.** Verify the ECDSA signature over `method, path?query, timestamp, nonce, sha256(body)`.
   The timestamp must be within 60 s, and the nonce must be new for this device.
4. **Binding.** The token's `did` and `jkt` (key thumbprint) must match this device, and the device must belong to the token's user.
5. **Rights.** One SQL query joins user, title, subscription, purchase and territory. Possible
   outcomes: 404 unknown title, 451 wrong country, 403 no rights, or the time the rights end.
6. **Output policy.** UHD keys need security level 1 (hardware), HD needs level 2, SD and audio any level.
   Clear Key is capped at level 3 whatever the device is, because its keys travel in the clear.
7. **Stream limit.** Take or renew this device's lease. A full account gets 429.
8. **Keys.** Unwrap each content key from the vault, then hand them to the DRM adapter. The sealed adapter does
   one ephemeral ECDH with the device's encryption key and derives a separate AES-GCM key per kid with HKDF.
9. **Policy and audit.** License lifetime is the earlier of 24 h and the end of the rights, with renewal every 5 min.
   Every decision, issued or denied, goes to the audit log, once a valid token names the account.
   That includes denials before the pipeline (revoked device, replay, stolen token), so they appear
   in the victim's log. Requests with no valid token can't be attributed to an account; they show up
   only in `/metrics`.

## Threats and defenses

| Threat | Defense | Test |
|---|---|---|
| Fake or emulated device | Certificate must chain to the device CA; P-256 keys only | `forgedCertificatesAndChangedKeysAreRejected` |
| Cloned device id with other keys | Registration is bound to the first key pair (409) | same |
| Stolen access token | Token bound to the device key (`cnf.jkt`); the request must be signed by that key | `tokensAreBoundToTheirDevice` |
| Replayed or retargeted request | Signature covers path, query and body hash; 60 s window; per-device nonce cache | `replayStaleAndRetargetedRequestsAreRejected` |
| Brute-forcing the pairing code | 5 attempts, then the pairing is locked; 5 min TTL; single use; constant-time compare | `pairingLocksAfterFiveWrongCodesAndIsSingleUse` |
| Pairing spam from one device | One pairing per device; a new start cancels the old | `startingANewPairingCancelsTheOldOne` |
| Expired device certificate | Checked at registration and on every request | `expiredDeviceCertificatesAreRejected` |
| Attacks leaving no trace | Denials audited on the token's account | `deniedRequestsAreAuditedOnTheTokensAccount` |
| Remote pairing (phished link) | The code is shown only on the device's screen and rotates every 30 s | — |
| Key capture on the network | Sealed keys can only be opened with the device's private key | `sealedLicenseOpensOnlyOnTheRequestingDevice` |
| Premium content on weak DRM | Keys per track, with a minimum security level per track and per DRM system | `outputPolicyFollowsDeviceSecurityLevelAndDrm` |
| Account sharing | Concurrent-stream leases | `streamLimitAndLeaseExpiry` |
| Lost or sold device | Owner revocation; re-pairing moves the device and voids old tokens | `revokedDevicesAreLockedOut`, `repairingMovesADeviceToItsNewOwner` |
| Database leak of content keys | Keys stored only wrapped under a KEK, with the kid as AAD | `vaultUnwrapsAcrossRotationAndBindsTheKid` |
| JWT `alg` confusion / `none` | Algorithm pinned to EdDSA, key chosen by `kid` | `rejectsTamperedPayloadAndAlgNone` |
| Oversized or junk input | 64 KiB body cap, strict JSON, problem responses | `malformedRequestsGetProblemResponses` |

## Data model: relational plus Cassandra

- **Relational** ([schema.sql](src/main/resources/schema.sql)): users, products, subscriptions, titles,
  territories, purchases, content keys and devices. These need foreign keys, constraints and strong
  consistency: a cancelled subscription has to stop licenses immediately. Every query is a point
  lookup, and entitlement is a single join.
- **Cassandra** ([cassandra/schema.cql](cassandra/schema.cql)): the high-volume, append-only data.
  The audit log is partitioned by `(user_id, day)`. Per-title events are split by hour into 16 buckets
  for anti-piracy queries, so a new release's partitions stay small. Fleet-wide stream leases use one
  row per user with a lightweight-transaction compare-and-set. TTLs plus time-window compaction keep
  storage bounded. The running code uses `AuditLog.InMemory`, which has the same partitioning. A
  Cassandra-backed implementation is the next step and is not included.

## What is real and what is simulated

- **Real:** all of the cryptography (JDK providers; HKDF, HOTP and TOTP checked against RFC test
  vectors), the HTTP API, the SQL, the security checks and the performance numbers.
- **Not included:** the FairPlay, Widevine and PlayReady wire formats. They require each vendor's
  licensed SDK and credentials (the FairPlay Streaming key server kit, a Widevine license-proxy
  integration, the PlayReady Server SDK). Each would be a `DrmSystem` adapter behind the same pipeline.
- **Stand-ins:** `KeyVault` stands in for an HSM or KMS. The account token stands in for the
  identity system's sign-in. TLS is assumed to end at the edge. The stream leases and nonce cache
  live in memory, so they hold for a single instance only (see Scaling out).

## Scaling out

The request path is stateless except for two pieces of state:
- the nonce cache, which can move to Redis with a TTL, or be partitioned by device id behind consistent hashing;
- the stream leases, which can move to the Cassandra LWT table.

After that, instances scale horizontally behind a load balancer. Entitlements are read-mostly and
can come from regional read replicas. KEK unwrap goes to a regional HSM, with a short-lived
in-memory cache of unwrapped content keys if the HSM round trip dominates.
