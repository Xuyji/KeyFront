package media.drm.license;

import java.util.HashMap;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Concurrent-stream limit per account. Each license (and each renewal) holds a lease on the
 * device's stream slot; a slot frees up when its lease runs out without renewal.
 * shortcut: in-memory, so the limit is per instance; across a fleet, keep leases in a shared store
 * with compare-and-set (Cassandra LWT or Redis), see README "Scaling out".
 */
public final class StreamLeases {
    private final Map<String, Map<String, Long>> byUser = new ConcurrentHashMap<>();

    public boolean acquire(String userId, String deviceId, int maxStreams, long now, long ttlSec) {
        boolean[] granted = {false};
        byUser.compute(userId, (u, leases) -> {
            Map<String, Long> m = leases == null ? new HashMap<>() : leases;
            m.values().removeIf(exp -> exp <= now);
            if (m.containsKey(deviceId) || m.size() < maxStreams) {
                m.put(deviceId, now + ttlSec);
                granted[0] = true;
            }
            return m.isEmpty() ? null : m;
        });
        return granted[0];
    }

    public void release(String userId, String deviceId) {
        byUser.computeIfPresent(userId, (u, m) -> {
            m.remove(deviceId);
            return m.isEmpty() ? null : m;
        });
    }
}
