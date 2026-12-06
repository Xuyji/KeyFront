package media.drm.crypto;

import java.security.KeyPair;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * ECIES-style sealing of content keys to one device: one ephemeral ECDH on P-256 per license, then
 * HKDF-SHA256 derives a separate AES-GCM key per key id (the kid is also the AAD, so a ciphertext
 * cannot be moved to another kid). Only the holder of the device's encryption private key (in a
 * real device, inside its TEE) can open it, so content keys never cross the network in the clear.
 * FairPlay, Widevine and PlayReady give the same property with proprietary formats.
 *
 * One ECDH per license instead of one per key: profiling showed sealing at 65% of CPU with four
 * keys per license (PERFORMANCE.md).
 */
public final class SealedBox {
    public record Sealed(String epk, Map<String, String> ciphertextByKid) {}

    private SealedBox() {}

    public static Sealed seal(PublicKey deviceEncKey, Map<String, byte[]> contentKeysByKid) {
        KeyPair eph = Crypto.generate("EC");
        byte[] epk = eph.getPublic().getEncoded();
        byte[] shared = Crypto.ecdh(eph.getPrivate(), deviceEncKey);
        Map<String, String> out = new LinkedHashMap<>();
        contentKeysByKid.forEach((kid, key) ->
                out.put(kid, Crypto.b64(Crypto.seal(derive(shared, epk, kid), key, Crypto.utf8(kid)))));
        return new Sealed(Crypto.b64(epk), out);
    }

    public static byte[] open(PrivateKey deviceEncPrivate, String epkB64, String kid, String ctB64) {
        byte[] epk = Crypto.unb64(epkB64);
        byte[] shared = Crypto.ecdh(deviceEncPrivate, Crypto.ecPublicKey(epk));
        return Crypto.open(derive(shared, epk, kid), Crypto.unb64(ctB64), Crypto.utf8(kid));
    }

    private static byte[] derive(byte[] sharedSecret, byte[] epk, String kid) {
        return Crypto.hkdf(sharedSecret, epk, Crypto.utf8("keyfront-seal|" + kid), 32);
    }
}
