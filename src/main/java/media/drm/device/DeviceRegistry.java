package media.drm.device;

import media.drm.ApiException;
import media.drm.crypto.Crypto;
import media.drm.store.Db;

import java.security.PublicKey;
import java.time.Clock;

/**
 * Registered devices. A device registers with its CA-signed certificate; after pairing it is bound
 * to one user. Not cached: profiling put the lookup at ~1% of CPU (PERFORMANCE.md), and a
 * cache would let a revoked device keep playing on instances that missed the invalidation.
 */
public final class DeviceRegistry {
    public record Device(String deviceId, String userId, String model, int securityLevel,
                         PublicKey signKey, PublicKey encKey, String thumbprint, long notAfter, boolean revoked) {}

    private final Db db;
    private final PublicKey caKey;
    private final Clock clock;

    public DeviceRegistry(Db db, PublicKey caKey, Clock clock) {
        this.db = db;
        this.caKey = caKey;
        this.clock = clock;
    }

    public Device register(DeviceCert cert) {
        long now = clock.instant().getEpochSecond();
        DeviceCa.verify(caKey, cert, now);
        Device existing = get(cert.deviceId());
        if (existing != null) return sameKeys(existing, cert);
        try {
            db.update("INSERT INTO devices(device_id, model, security_level, sign_key, enc_key, not_after, registered_at) "
                            + "VALUES (?, ?, ?, ?, ?, ?, ?)",
                    cert.deviceId(), cert.model(), cert.securityLevel(), cert.signKey(), cert.encKey(), cert.notAfter(), now);
        } catch (Db.DbException e) {
            if (!e.isConstraintViolation()) throw e;
            return sameKeys(get(cert.deviceId()), cert); // lost a race with a concurrent register
        }
        return get(cert.deviceId());
    }

    private static Device sameKeys(Device existing, DeviceCert cert) {
        if (!Crypto.b64(existing.signKey().getEncoded()).equals(cert.signKey())) {
            throw new ApiException(409, "device_exists", "device id already registered with other keys");
        }
        return existing;
    }

    /** Returns the device, or null if it is not registered. */
    public Device get(String deviceId) {
        if (deviceId == null) return null;
        return db.one("SELECT device_id, user_id, model, security_level, sign_key, enc_key, not_after, revoked_at "
                + "FROM devices WHERE device_id = ?", rs -> {
            PublicKey sign = Crypto.ecPublicKey(Crypto.unb64(rs.getString("sign_key")));
            return new Device(rs.getString("device_id"), rs.getString("user_id"), rs.getString("model"),
                    rs.getInt("security_level"), sign, Crypto.ecPublicKey(Crypto.unb64(rs.getString("enc_key"))),
                    Crypto.thumbprint(sign), rs.getLong("not_after"), rs.getObject("revoked_at") != null);
        }, deviceId);
    }

    /** Binds the device to a user. A device sold on and re-paired moves to its new owner. */
    public void bindUser(String deviceId, String userId) {
        db.update("UPDATE devices SET user_id = ? WHERE device_id = ?", userId, deviceId);
    }

    public void revoke(String deviceId) {
        db.update("UPDATE devices SET revoked_at = ? WHERE device_id = ?", clock.instant().getEpochSecond(), deviceId);
    }
}
