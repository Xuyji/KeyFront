package media.drm.device;

import media.drm.ApiException;
import media.drm.Throttle;
import media.drm.crypto.Crypto;

import java.time.Clock;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Pairs a new device (say, a TV) with a user's account using a one-time password.
 * <ol>
 *   <li>The device starts a pairing (signed with its device key) and gets a TOTP secret.</li>
 *   <li>It shows a QR code with the pairing id plus a 6-digit code that rotates every 30 s.</li>
 *   <li>The user, signed in on their phone, scans the QR and types the code: that proves they can
 *       see the screen, which defeats a phished or forwarded pairing link.</li>
 *   <li>The device completes the pairing and receives a device-bound access token.</li>
 * </ol>
 * Pairings expire after 5 minutes, allow 5 code attempts, and are single use. A device has at
 * most one pairing: starting a new one cancels the old, so memory is bounded by the device count.
 */
public final class PairingService {
    public static final String ALG = "HmacSHA256";
    public static final int PERIOD = 30, DIGITS = 6, WINDOW = 1, MAX_ATTEMPTS = 5;
    public static final long TTL_SEC = 300;

    public record Started(String pairingId, String secret, String alg, int period, int digits, long expiresAt) {}

    private static final class Pairing {
        final String id, deviceId;
        final byte[] secret;
        final long expiresAt;
        int attempts;
        String userId;

        Pairing(String id, String deviceId, byte[] secret, long expiresAt) {
            this.id = id;
            this.deviceId = deviceId;
            this.secret = secret;
            this.expiresAt = expiresAt;
        }
    }

    private final Map<String, Pairing> pairings = new ConcurrentHashMap<>();
    private final Map<String, String> pairingByDevice = new ConcurrentHashMap<>();
    private final Throttle sweep = new Throttle(1);
    private final Clock clock;

    public PairingService(Clock clock) {
        this.clock = clock;
    }

    public Started start(String deviceId) {
        long now = clock.instant().getEpochSecond();
        if (sweep.tryAcquire(now)) pairings.values().forEach(p -> { if (p.expiresAt <= now) drop(p); });
        Pairing p = new Pairing(Crypto.b64(Crypto.random(16)), deviceId, Crypto.random(32), now + TTL_SEC);
        pairings.put(p.id, p);
        String previous = pairingByDevice.put(deviceId, p.id);
        if (previous != null) pairings.remove(previous);
        return new Started(p.id, Crypto.b64(p.secret), ALG, PERIOD, DIGITS, p.expiresAt);
    }

    /** Called by the signed-in user who typed the code shown on the device. */
    public void confirm(String userId, String pairingId, String code) {
        Pairing p = live(pairingId);
        synchronized (p) {
            if (p.userId != null) throw new ApiException(409, "already_confirmed", "pairing already confirmed");
            if (++p.attempts > MAX_ATTEMPTS) {
                drop(p);
                throw new ApiException(429, "too_many_attempts", "pairing locked; start again on the device");
            }
            long now = clock.instant().getEpochSecond();
            if (Otp.verify(ALG, p.secret, code, now, PERIOD, DIGITS, WINDOW) < 0) {
                throw new ApiException(401, "bad_code", "wrong or expired code");
            }
            p.userId = userId;
        }
    }

    /** Called by the device. Returns the confirmed user id and ends the pairing. */
    public String complete(String deviceId, String pairingId) {
        Pairing p = live(pairingId);
        if (!p.deviceId.equals(deviceId)) throw new ApiException(403, "not_your_pairing", "pairing belongs to another device");
        synchronized (p) {
            if (p.userId == null) throw new ApiException(409, "pairing_pending", "waiting for the user to enter the code");
            if (!drop(p)) throw new ApiException(404, "unknown_pairing", "pairing already used");
            return p.userId;
        }
    }

    /** Removes the pairing; returns false if it was already gone. */
    private boolean drop(Pairing p) {
        pairingByDevice.remove(p.deviceId, p.id);
        return pairings.remove(p.id) != null;
    }

    private Pairing live(String pairingId) {
        Pairing p = pairingId == null ? null : pairings.get(pairingId);
        if (p == null || p.expiresAt <= clock.instant().getEpochSecond()) {
            if (p != null) drop(p);
            throw new ApiException(404, "unknown_pairing", "pairing not found or expired");
        }
        return p;
    }
}
