package media.drm.crypto;

import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Envelope encryption for content keys. Content keys are stored only wrapped (AES-256-GCM) under a
 * versioned key-encryption key (KEK); the key id is bound in as AAD so a wrapped key cannot be
 * swapped onto another kid. In production the KEKs live in an HSM or cloud KMS and wrap/unwrap are
 * remote calls; this in-process vault keeps the same interface.
 */
public final class KeyVault {
    public record Wrapped(int kekVersion, byte[] blob) {}

    private final Map<Integer, byte[]> keks = new ConcurrentHashMap<>();
    private volatile int current;

    public KeyVault() {
        rotate();
    }

    public int currentVersion() {
        return current;
    }

    /** Adds a new KEK and makes it current. Old versions stay available for unwrapping. */
    public synchronized int rotate() {
        int v = current + 1;
        keks.put(v, Crypto.random(32));
        current = v;
        return v;
    }

    public Wrapped wrap(String kid, byte[] contentKey) {
        int v = current;
        return new Wrapped(v, Crypto.seal(keks.get(v), contentKey, aad(kid)));
    }

    public byte[] unwrap(String kid, Wrapped w) {
        byte[] kek = keks.get(w.kekVersion());
        if (kek == null) throw new CryptoException("unknown KEK version " + w.kekVersion(), null);
        return Crypto.open(kek, w.blob(), aad(kid));
    }

    /** Re-encrypts under the current KEK (used by the rotation job). */
    public Wrapped rewrap(String kid, Wrapped w) {
        return wrap(kid, unwrap(kid, w));
    }

    private static byte[] aad(String kid) {
        return Crypto.utf8("content-key|" + kid);
    }
}
