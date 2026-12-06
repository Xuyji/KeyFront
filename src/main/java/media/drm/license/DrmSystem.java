package media.drm.license;

import media.drm.crypto.Crypto;
import media.drm.crypto.SealedBox;
import media.drm.device.DeviceRegistry.Device;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * The boundary between the shared license pipeline (auth, entitlement, policy, keys) and one
 * DRM's key-delivery format. FairPlay, Widevine and PlayReady adapters belong here: each needs
 * the vendor's licensed SDK and provisioning credentials, so they are not part of this repo.
 */
public interface DrmSystem {
    String id();

    /**
     * Worst security level whose keys this system may carry. Clear Key sends keys in the clear
     * (TLS only), so it is treated as software DRM whatever the device says.
     */
    int levelFloor();

    /** The license's key fields, built from (kid, content key) pairs in order. */
    Map<String, Object> keySection(Map<String, byte[]> contentKeysByKid, Device device);

    /** W3C EME Clear Key: a JSON Web Key set, the format browsers accept natively. */
    final class ClearKey implements DrmSystem {
        public String id() { return "clearkey"; }

        public int levelFloor() { return 3; }

        public Map<String, Object> keySection(Map<String, byte[]> keys, Device device) {
            List<Map<String, Object>> jwks = new ArrayList<>();
            keys.forEach((kid, key) -> {
                Map<String, Object> m = new LinkedHashMap<>();
                m.put("kty", "oct");
                m.put("kid", kid);
                m.put("k", Crypto.b64(key));
                jwks.add(m);
            });
            return Map.of("keys", jwks);
        }
    }

    /** Keys sealed to the device's encryption key (ECDH P-256 + HKDF + AES-GCM). */
    final class Sealed implements DrmSystem {
        public String id() { return "sealed"; }

        public int levelFloor() { return 1; }

        public Map<String, Object> keySection(Map<String, byte[]> keys, Device device) {
            SealedBox.Sealed box = SealedBox.seal(device.encKey(), keys);
            List<Map<String, Object>> entries = new ArrayList<>();
            box.ciphertextByKid().forEach((kid, ct) -> {
                Map<String, Object> m = new LinkedHashMap<>();
                m.put("kty", "sealed-p256");
                m.put("kid", kid);
                m.put("ct", ct);
                entries.add(m);
            });
            Map<String, Object> section = new LinkedHashMap<>();
            section.put("epk", box.epk());
            section.put("keys", entries);
            return section;
        }
    }
}
