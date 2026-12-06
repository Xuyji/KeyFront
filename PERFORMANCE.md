# Performance: measure, profile, fix, measure again

All numbers below were measured on one machine and are reproducible with the commands shown.
They are not production numbers.

**Setup:** Windows 11, 16 logical cores, JDK 21.0.7. `java -jar target/keyfront-1.0.0.jar loadtest 500 64 20 sealed`:
500 users, each with one paired device (security levels L1/L2/L3 in equal thirds, so 3 keys per license
on average), 64 concurrent clients, closed loop, 20 s after a 5 s warm-up. Every request is a full
license request: device-signed proof, Ed25519 token check, entitlement SQL, stream lease, key unwrap,
sealing to the device. The load generator runs in the same JVM, so its ECDSA signing (about 7% of
CPU) competes with the server.

## 1. Baseline

| Run | Throughput | p50 | p99 | p99.9 |
|---|---|---|---|---|
| baseline, device cache on | 1,950 req/s | 32.6 ms | 61.5 ms | 67.8 ms |
| baseline, device cache off | 1,868 req/s | 34.2 ms | 64.6 ms | 71.2 ms |

## 2. Profile (JFR, `-XX:StartFlightRecording=settings=profile`)

Hot methods were almost all JDK elliptic-curve field arithmetic (`IntegerPolynomialP256.mult`,
`carryReduce`, …: about 95% of samples). Attributing each sample to the first Keyfront frame on its stack:

| Share of CPU | Where |
|---|---|
| **55.5%** | `Crypto.ecdh` from `DrmSystem.Sealed.keyEntry` |
| 13.7% | ECDSA verify of the device proof |
| 12.4% | Ed25519 verify of the access token |
| **9.5%** | ephemeral key generation from `Sealed.keyEntry` |
| 4.1% | client-side request signing (load generator) |
| 1.1% | JDBC / H2 |

Sealing used **65% of CPU**: it generated an ephemeral key pair and ran one ECDH *per content key*,
and a license carries up to four keys (UHD, HD, SD, audio).

## 3. Fixes

1. **One ECDH per license, not per key.** `SealedBox` now does a single ephemeral ECDH and uses HKDF
   with the key id in the `info` input to derive a separate AES-GCM key per content key (the kid is
   also the AAD). Security is unchanged: each content key still gets its own wrapping key, and a
   ciphertext cannot be moved to another kid (tested in `CryptoTest`).
2. **Removed the device cache.** I had cached parsed device records on the assumption that decoding
   two EC public keys per request was expensive. The profile put the whole lookup at about 1%, and the
   cache gained about 4%, within run-to-run noise. Across a fleet the cache would also let a revoked
   device keep playing on instances that missed the invalidation. Deleted.

## 4. After

| Run | Throughput | p50 | p99 | p99.9 |
|---|---|---|---|---|
| after, run 1 | 3,300 req/s | 20.0 ms | 32.6 ms | 37.8 ms |
| after, run 2 | 3,052 req/s | 21.0 ms | 36.0 ms | 41.6 ms |
| Clear Key (no sealing), for reference | 4,660 req/s | 14.2 ms | 22.1 ms | 28.2 ms |

**About 1.65× the throughput and about half the p99 latency**, for the same security guarantees.

The new profile is spread across work that cannot be skipped: ECDH 32.6%, proof verify 24.2%,
token verify 22.7%, client signing 7.5%, ephemeral key generation 5.9%, JDBC 2.1%.

Latencies are seen by the client and include queueing: 64 clients share 16 cores with the server.
The server-side handler p50 (from `/metrics`) is 4.0–4.4 ms.

## 5. Found in review: a slowdown that 20-second runs hid

A review asked what happens on a longer run. The proof verifier swept expired nonces only once its
map held more than 200,000 entries. Nonces stay live for 120 s, so at about 3,000 req/s there are
roughly 400,000 live entries: after the first minute, **every request scanned the whole map**.

| Run | Throughput | p50 | p99 | p99.9 |
|---|---|---|---|---|
| threshold sweep, 90 s | 2,420 req/s | 19.1 ms | 218.6 ms | 356.1 ms |
| time-throttled sweep, 120 s | 3,158 req/s | 20.0 ms | 34.2 ms | 43.7 ms |

Fix: `Throttle` lets the sweep run at most once per second, whatever the map size. The same pattern
was in device pairing (now one pairing per device, which also bounds its memory) and token
revocation. Lesson: run the load test longer than every TTL and cache window in the system.

## 6. Next levers (not done)

- **Token verification cache.** 23% of CPU goes to verifying the same token on every renewal. Caching
  `sha256(token) → claims` until `exp`, bounded in size and with the revocation check still run on
  every request, would remove most of that.
- **Native crypto provider.** Moving P-256 to a native provider (for example Amazon Corretto Crypto
  Provider or BoringSSL via Conscrypt) would roughly halve the cost of each EC operation. That needs
  benchmarking on the target hardware.
- **Horizontal scale.** The service is stateless apart from the stream leases and the nonce cache.
  Moving those to Cassandra (`cassandra/schema.cql`) or Redis lets it scale out behind a load
  balancer.

## Reproduce

```
mvn -q -DskipTests package
java -jar target/keyfront-1.0.0.jar loadtest 500 64 120 sealed      # longer than every TTL in the system
java -XX:StartFlightRecording=filename=rec.jfr,settings=profile -jar target/keyfront-1.0.0.jar loadtest 500 64 20 sealed
jfr view hot-methods rec.jfr        # JDK 21's jfr; older versions have no "view" command
```
