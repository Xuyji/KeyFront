package media.drm.device;

import media.drm.ApiException;
import media.drm.crypto.Crypto;
import media.drm.crypto.CryptoException;

import java.security.KeyPair;
import java.security.PublicKey;
import java.util.regex.Pattern;

/**
 * The device certificate authority. {@link #issue} runs at the factory (it holds the private key);
 * the license service only ever calls {@link #verify} with the CA's public key.
 */
public final class DeviceCa {
    private static final Pattern ID = Pattern.compile("[A-Za-z0-9._-]{1,64}");

    private final KeyPair keyPair;

    public DeviceCa(KeyPair keyPair) {
        this.keyPair = keyPair;
    }

    public static DeviceCa create() {
        return new DeviceCa(Crypto.generate("EC"));
    }

    public PublicKey publicKey() {
        return keyPair.getPublic();
    }

    public DeviceCert issue(String deviceId, String model, int securityLevel,
                            PublicKey signKey, PublicKey encKey, long notAfterEpochSec) {
        DeviceCert unsigned = new DeviceCert(deviceId, model, securityLevel,
                Crypto.b64(signKey.getEncoded()), Crypto.b64(encKey.getEncoded()), notAfterEpochSec, null);
        checkFields(unsigned);
        String sig = Crypto.b64(Crypto.sign(Crypto.EC_SIG, keyPair.getPrivate(), unsigned.tbs()));
        return new DeviceCert(deviceId, model, securityLevel, unsigned.signKey(), unsigned.encKey(), notAfterEpochSec, sig);
    }

    /** Throws unless the certificate is well formed, unexpired and signed by this CA. */
    public static void verify(PublicKey caKey, DeviceCert c, long now) {
        if (c == null) throw new ApiException(400, "bad_device_cert", "missing certificate");
        checkFields(c);
        if (c.notAfter() <= now) throw new ApiException(401, "device_cert_expired", "device certificate expired");
        try {
            if (!Crypto.verify(Crypto.EC_SIG, caKey, c.tbs(), Crypto.unb64(c.sig()))) {
                throw new ApiException(401, "bad_device_cert", "certificate signature does not verify");
            }
            Crypto.ecPublicKey(Crypto.unb64(c.signKey()));
            Crypto.ecPublicKey(Crypto.unb64(c.encKey()));
        } catch (CryptoException e) {
            throw new ApiException(400, "bad_device_cert", e.getMessage());
        }
    }

    private static void checkFields(DeviceCert c) {
        if (c.deviceId() == null || !ID.matcher(c.deviceId()).matches()
                || c.model() == null || !ID.matcher(c.model()).matches()) {
            throw new ApiException(400, "bad_device_cert", "device id and model must match " + ID);
        }
        if (c.securityLevel() < 1 || c.securityLevel() > 3) {
            throw new ApiException(400, "bad_device_cert", "security level must be 1..3");
        }
        if (c.signKey() == null || c.encKey() == null) {
            throw new ApiException(400, "bad_device_cert", "missing public key");
        }
    }
}
