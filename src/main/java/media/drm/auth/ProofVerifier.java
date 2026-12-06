package media.drm.auth;

import media.drm.ApiException;
import media.drm.Throttle;
import media.drm.crypto.Crypto;
import media.drm.crypto.CryptoException;
import media.drm.device.DeviceRegistry.Device;

import java.time.Clock;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Verifies that a request was signed by the device's private key (proof of possession).
 * The signature covers method, path with query, timestamp, a nonce and the body hash, so a
 * captured request cannot be replayed, retargeted to another title, or have its body changed.
 */
public final class ProofVerifier {
    public static final long MAX_SKEW_SEC = 60;

    private final Map<String, Long> seenNonces = new ConcurrentHashMap<>();
    private final Clock clock;
    private final Throttle sweep = new Throttle(1);

    public ProofVerifier(Clock clock) {
        this.clock = clock;
    }

    public static String canonical(String method, String pathAndQuery, String ts, String nonce, byte[] body) {
        return method + "\n" + pathAndQuery + "\n" + ts + "\n" + nonce + "\n" + Crypto.b64(Crypto.sha256(body));
    }

    public void verify(Device device, String method, String pathAndQuery, String ts, String nonce, String proof, byte[] body) {
        if (ts == null || nonce == null || proof == null || nonce.length() < 16 || nonce.length() > 64) {
            throw bad("missing or malformed proof headers");
        }
        long now = clock.instant().getEpochSecond();
        long t;
        try {
            t = Long.parseLong(ts);
        } catch (NumberFormatException e) {
            throw bad("bad timestamp");
        }
        if (Math.abs(now - t) > MAX_SKEW_SEC) throw bad("timestamp outside the allowed window");
        byte[] sig;
        try {
            sig = Crypto.unb64(proof);
        } catch (CryptoException e) {
            throw bad("bad proof encoding");
        }
        if (!Crypto.verify(Crypto.EC_SIG, device.signKey(), Crypto.utf8(canonical(method, pathAndQuery, ts, nonce, body)), sig)) {
            throw bad("proof signature does not verify");
        }
        // Record the nonce only after the signature checks, so forged requests cannot fill the cache.
        if (sweep.tryAcquire(now)) seenNonces.values().removeIf(exp -> exp <= now);
        if (seenNonces.putIfAbsent(device.deviceId() + ":" + nonce, t + 2 * MAX_SKEW_SEC) != null) {
            throw new ApiException(401, "replayed_request", "nonce already used");
        }
    }

    private static ApiException bad(String why) {
        return new ApiException(401, "invalid_proof", why);
    }
}
