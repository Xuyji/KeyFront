package media.drm.license;

import media.drm.ApiException;
import media.drm.auth.TokenService.Claims;
import media.drm.crypto.KeyVault;
import media.drm.device.DeviceRegistry.Device;

import java.time.Clock;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/** The license pipeline shared by every DRM system: rights, output policy, stream limit, keys, audit. */
public final class LicenseService {
    public static final long LICENSE_TTL_SEC = 24 * 3600;
    public static final long RENEW_AFTER_SEC = 300;
    public static final long LEASE_TTL_SEC = RENEW_AFTER_SEC + 60;

    private final Entitlements entitlements;
    private final KeyVault vault;
    private final StreamLeases leases;
    private final AuditLog audit;
    private final Clock clock;

    public LicenseService(Entitlements entitlements, KeyVault vault, StreamLeases leases, AuditLog audit, Clock clock) {
        this.entitlements = entitlements;
        this.vault = vault;
        this.leases = leases;
        this.audit = audit;
        this.clock = clock;
    }

    /** Lowest (best) device security level allowed to receive a track's key. */
    static int requiredLevel(String track) {
        return switch (track) {
            case "UHD" -> 1;
            case "HD" -> 2;
            default -> 3;
        };
    }

    /** @param requestedKids key ids the player asked for; empty means every key it may have */
    public Map<String, Object> issue(DrmSystem drm, String titleId, Set<String> requestedKids, Claims claims, Device device) {
        long now = clock.instant().getEpochSecond();
        try {
            Entitlements.Rights rights = entitlements.check(claims.sub(), titleId, now);
            int level = Math.max(device.securityLevel(), drm.levelFloor());
            List<Entitlements.ContentKey> eligible = new ArrayList<>();
            for (Entitlements.ContentKey k : entitlements.keys(titleId)) {
                if ((requestedKids.isEmpty() || requestedKids.contains(k.kid())) && level <= requiredLevel(k.track())) {
                    eligible.add(k);
                }
            }
            if (eligible.isEmpty()) {
                throw new ApiException(403, "insufficient_security_level", "no requested track is allowed at security level " + level);
            }
            if (!leases.acquire(claims.sub(), device.deviceId(), rights.maxStreams(), now, LEASE_TTL_SEC)) {
                throw new ApiException(429, "too_many_streams", "stream limit of " + rights.maxStreams() + " reached");
            }
            Map<String, byte[]> keys = new LinkedHashMap<>();
            List<String> tracks = new ArrayList<>();
            for (Entitlements.ContentKey k : eligible) {
                keys.put(k.kid(), vault.unwrap(k.kid(), k.wrapped()));
                tracks.add(k.track());
            }
            long expiresAt = Math.min(rights.rightsExpireAt(), now + LICENSE_TTL_SEC);
            Map<String, Object> policy = new LinkedHashMap<>();
            policy.put("expiresAt", expiresAt);
            policy.put("renewAfterSec", RENEW_AFTER_SEC);
            policy.put("tracks", tracks);
            Map<String, Object> license = new LinkedHashMap<>();
            license.put("type", "temporary");
            license.putAll(drm.keySection(keys, device));
            license.put("policy", policy);
            audit.record(new AuditLog.Event(claims.sub(), now, device.deviceId(), titleId, drm.id(), "issued", String.join(",", tracks)));
            return license;
        } catch (ApiException e) {
            audit.record(new AuditLog.Event(claims.sub(), now, device.deviceId(), titleId, drm.id(), "denied", e.code));
            throw e;
        }
    }
}
