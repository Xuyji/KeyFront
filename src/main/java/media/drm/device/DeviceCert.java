package media.drm.device;

import media.drm.crypto.Crypto;

/**
 * A device certificate issued at manufacture by the device CA. It binds the device id, model and
 * hardware security level to two P-256 public keys: one for signing requests, one for receiving
 * sealed content keys. (A compact format instead of X.509 keeps the signed bytes easy to audit.)
 *
 * @param securityLevel 1 = hardware TEE, 2 = hardened software, 3 = plain software
 */
public record DeviceCert(String deviceId, String model, int securityLevel,
                         String signKey, String encKey, long notAfter, String sig) {

    /** The bytes the CA signs. Fields are validated not to contain the separator. */
    public byte[] tbs() {
        return Crypto.utf8(String.join("|", "dc1", deviceId, model, Integer.toString(securityLevel),
                signKey, encKey, Long.toString(notAfter)));
    }
}
